//! Bounded producer for complete RDP framebuffer transfers.
//!
//! The source frame and the encoded CMRF payload have separate retained
//! credits. The source credit remains with the acknowledged baseline; encoded
//! credits move with the transfer payload and are released by TransferRegistry.

use std::sync::Arc;
use std::time::Instant;

use cm_core::{SessionId, StagingCredit, StreamStagingBudget, session::FrameUpdate};
use cm_web_protocol::{
    CMRF_END_BYTES, CMRF_HEADER_BYTES, CMRF_RECT_HEADER_BYTES, MAX_RDP_FRAME_BYTES, RdpFrameHeader,
    RdpPngTile, RdpResyncReasonDto, TransferPayload, encode_rdp_frame,
};

use super::StreamError;
use super::state::{
    AckResult, BoundedPrepareOutcome, FrameAck, FrameState, OfferResult, ResyncOutcome,
    StreamOutput,
};

const MAX_WIDTH: u16 = cm_web_protocol::MAX_RDP_WIDTH;
const MAX_HEIGHT: u16 = cm_web_protocol::MAX_RDP_HEIGHT;
const MAX_RDP_TILE_COUNT: usize = 30 * 17;
const MAX_PNG_BYTES: usize = MAX_RDP_FRAME_BYTES
    - CMRF_HEADER_BYTES
    - CMRF_END_BYTES
    - MAX_RDP_TILE_COUNT * CMRF_RECT_HEADER_BYTES;

/// Metadata for a CMRF payload returned by [`RdpFrameProducer::prepare_next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RdpFrameMetadata {
    pub(crate) session_id: SessionId,
    pub(crate) generation: u64,
    pub(crate) epoch: u64,
    pub(crate) sequence: u64,
    pub(crate) base_sequence: Option<u64>,
    pub(crate) width: u16,
    pub(crate) height: u16,
    pub(crate) tile_count: usize,
}

/// Move-only encoded frame. Move `payload` into the transfer registry without
/// extracting or copying its bytes; its opaque retention owns codec and CMRF
/// staging credits plus the frame-state payload lease.
pub(crate) struct RdpFrameTransfer {
    pub(crate) metadata: RdpFrameMetadata,
    pub(crate) payload: TransferPayload,
}

impl std::fmt::Debug for RdpFrameTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpFrameTransfer")
            .field("metadata", &self.metadata)
            .field("payload_len", &self.payload.as_bytes().len())
            .finish()
    }
}

impl RdpFrameTransfer {
    /// Move the payload and its retention guard into TransferRegistry.
    pub(crate) fn into_payload(self) -> TransferPayload {
        self.payload
    }
}

/// One-session keyframe/delta producer. Call `acknowledge` only after the
/// transfer registry validates an exact browser ACK.
pub(crate) struct RdpFrameProducer {
    session_id: SessionId,
    generation: u64,
    budget: StreamStagingBudget,
    state: FrameState,
}

impl RdpFrameProducer {
    pub(crate) fn new(session_id: SessionId, generation: u64, budget: StreamStagingBudget) -> Self {
        Self {
            session_id,
            generation,
            budget,
            state: FrameState::new(generation),
        }
    }

    /// Offer a shared native frame without cloning its RGBA allocation. The
    /// caller supplies the credit attached to that exact frame allocation.
    pub(crate) fn offer(
        &mut self,
        generation: u64,
        frame: Arc<FrameUpdate>,
        source_credit: Option<StagingCredit>,
        now: Instant,
    ) -> Result<RdpOfferResult, RdpStreamError> {
        if generation != self.generation {
            return Err(RdpStreamError::StaleGeneration);
        }
        let source_credit = source_credit.ok_or(RdpStreamError::BudgetMismatch)?;
        if !source_credit.belongs_to(&self.budget) {
            return Err(RdpStreamError::BudgetMismatch);
        }
        let minimum_source_credit = std::mem::size_of::<FrameUpdate>()
            .checked_add(2 * std::mem::size_of::<usize>())
            .and_then(|bytes| bytes.checked_add(frame.rgba.capacity()))
            .ok_or(RdpStreamError::ResourceLimit)?;
        if source_credit.bytes() < minimum_source_credit {
            return Err(RdpStreamError::BudgetMismatch);
        }
        self.state
            .offer_shared(frame, source_credit, now, MAX_WIDTH, MAX_HEIGHT)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Prepare one bounded full CMRF v1 frame. The returned payload retains all
    /// allocations needed until the transfer ends. A later prepare is blocked
    /// until that payload lease is released and an ACK establishes its baseline.
    pub(crate) fn prepare_next(
        &mut self,
        now: Instant,
    ) -> Result<RdpPrepareOutcome, RdpStreamError> {
        let prepared = self
            .state
            .prepare_next_bounded_outcome(now, &self.budget, MAX_PNG_BYTES)?;
        let prepared = match prepared {
            BoundedPrepareOutcome::Prepared(prepared) => prepared,
            BoundedPrepareOutcome::Idle => return Ok(RdpPrepareOutcome::Idle),
            BoundedPrepareOutcome::Deferred => return Ok(RdpPrepareOutcome::Deferred),
            BoundedPrepareOutcome::Unchanged => return Ok(RdpPrepareOutcome::Unchanged),
        };

        match self.encode_prepared(prepared) {
            Ok(transfer) => Ok(RdpPrepareOutcome::Prepared(transfer)),
            Err(error) => {
                // A candidate was installed by prepare_next_bounded. Clear it
                // back to a forced keyframe so a local resource/codec failure
                // cannot strand the producer awaiting an ACK never sent.
                let _ = self
                    .state
                    .abort_and_resync(super::state::ResyncReason::Explicit);
                Err(error)
            }
        }
    }

    /// Start the browser ACK timeout only after the final transfer chunk has
    /// been successfully written and committed by the connection owner.
    pub(crate) fn mark_transfer_sent(
        &mut self,
        metadata: RdpFrameMetadata,
        now: Instant,
    ) -> Result<(), RdpStreamError> {
        if metadata.session_id != self.session_id || metadata.generation != self.generation {
            return Err(RdpStreamError::StaleGeneration);
        }
        self.state
            .mark_transfer_sent(metadata.epoch, metadata.sequence, now)
            .map_err(Into::into)
    }

    pub(crate) fn acknowledge(
        &mut self,
        metadata: RdpFrameMetadata,
        now: Instant,
    ) -> Result<RdpAckResult, RdpStreamError> {
        if metadata.session_id != self.session_id || metadata.generation != self.generation {
            return Err(RdpStreamError::StaleGeneration);
        }
        self.state
            .acknowledge(
                FrameAck {
                    generation: metadata.generation,
                    epoch: metadata.epoch,
                    sequence: metadata.sequence,
                },
                now,
            )
            .map(Into::into)
            .map_err(Into::into)
    }

    pub(crate) fn reset_for_reconnect(&mut self) -> Result<(), RdpStreamError> {
        self.state.reset_for_reconnect().map_err(Into::into)
    }

    pub(crate) fn can_reset_for_reconnect(&self) -> bool {
        self.state.can_reset_for_reconnect()
    }

    /// Request a keyframe for the exact currently offered epoch/sequence.
    /// Mismatched or superseded tuples are stale and leave producer state
    /// untouched; duplicate requests share the already queued keyframe.
    pub(crate) fn request_keyframe(
        &mut self,
        epoch: u64,
        sequence: u64,
        _reason: RdpResyncReasonDto,
        now: Instant,
    ) -> Result<RdpResyncOutcome, RdpStreamError> {
        self.state
            .request_keyframe(epoch, sequence, now)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub(crate) fn timeout(&mut self, now: Instant) -> Result<RdpStreamOutput, RdpStreamError> {
        self.state.timeout(now).map(Into::into).map_err(Into::into)
    }

    fn encode_prepared(
        &self,
        prepared: super::state::PreparedFrame,
    ) -> Result<RdpFrameTransfer, RdpStreamError> {
        let prepared_metadata = prepared.metadata();
        let count = prepared_metadata.tile_count;
        if count == 0 || count > MAX_RDP_TILE_COUNT {
            return Err(RdpStreamError::CodecFailure);
        }
        let total_bound = CMRF_HEADER_BYTES
            .checked_add(
                count
                    .checked_mul(CMRF_RECT_HEADER_BYTES)
                    .ok_or(RdpStreamError::ResourceLimit)?,
            )
            .and_then(|n| n.checked_add(prepared.png_payload().len()))
            .and_then(|n| n.checked_add(CMRF_END_BYTES))
            .filter(|n| *n <= MAX_RDP_FRAME_BYTES)
            .ok_or(RdpStreamError::ResourceLimit)?;
        let tile_metadata_bytes = count
            .checked_mul(std::mem::size_of::<RdpPngTile<'static>>())
            .ok_or(RdpStreamError::ResourceLimit)?;
        let transfer_metadata_bytes =
            std::mem::size_of::<RdpFrameTransfer>() + std::mem::size_of::<TransferRetention>();
        let output_bound = MAX_RDP_FRAME_BYTES
            .checked_add(transfer_metadata_bytes)
            .ok_or(RdpStreamError::ResourceLimit)?;
        let mut output_reservation = self
            .budget
            .try_reserve(output_bound)
            .map_err(|_| RdpStreamError::ResourceLimit)?;
        let mut tile_reservation = self
            .budget
            .try_reserve(tile_metadata_bytes)
            .map_err(|_| RdpStreamError::ResourceLimit)?;

        let (metadata, plans, png_payload) = prepared.into_parts();
        let png_bytes = png_payload.as_slice();
        let mut tiles = Vec::new();
        tiles
            .try_reserve_exact(count)
            .map_err(|_| RdpStreamError::ResourceLimit)?;
        for plan in &plans {
            let start =
                usize::try_from(plan.payload_offset).map_err(|_| RdpStreamError::CodecFailure)?;
            let end = start
                .checked_add(
                    usize::try_from(plan.png_len).map_err(|_| RdpStreamError::CodecFailure)?,
                )
                .filter(|end| *end <= png_bytes.len())
                .ok_or(RdpStreamError::CodecFailure)?;
            tiles.push(RdpPngTile {
                x: plan.x,
                y: plan.y,
                width: plan.width,
                height: plan.height,
                png: &png_bytes[start..end],
            });
        }

        let cmrf = encode_rdp_frame(
            RdpFrameHeader {
                stream_epoch: metadata.epoch,
                frame_sequence: metadata.sequence,
                base_sequence: metadata.base_sequence,
                width: metadata.width,
                height: metadata.height,
            },
            &tiles,
        )
        .map_err(|_| RdpStreamError::CodecFailure)?;
        if cmrf.len() != total_bound {
            return Err(RdpStreamError::CodecFailure);
        }
        if cmrf.len() > MAX_RDP_FRAME_BYTES || cmrf.capacity() > MAX_RDP_FRAME_BYTES {
            return Err(RdpStreamError::ResourceLimit);
        }
        let actual_output = cmrf
            .capacity()
            .checked_add(transfer_metadata_bytes)
            .ok_or(RdpStreamError::ResourceLimit)?;
        output_reservation
            .reconcile(actual_output)
            .map_err(|_| RdpStreamError::ResourceLimit)?;
        let actual_tiles = tiles
            .capacity()
            .checked_mul(std::mem::size_of::<RdpPngTile<'static>>())
            .ok_or(RdpStreamError::ResourceLimit)?;
        tile_reservation
            .reconcile(actual_tiles)
            .map_err(|_| RdpStreamError::ResourceLimit)?;
        let cmrf_credit = output_reservation.commit();
        drop(tiles);
        drop(plans);
        let (png_bytes, lease, png_credit) = png_payload.into_parts();
        drop(png_bytes);
        drop(png_credit);
        drop(tile_reservation);
        let payload = TransferPayload::new_with_retention(
            cmrf,
            Box::new(TransferRetention {
                _payload_lease: lease,
                _cmrf_credit: cmrf_credit,
            }),
        );
        Ok(RdpFrameTransfer {
            metadata: RdpFrameMetadata {
                session_id: self.session_id,
                generation: self.generation,
                epoch: metadata.epoch,
                sequence: metadata.sequence,
                base_sequence: metadata.base_sequence,
                width: metadata.width,
                height: metadata.height,
                tile_count: metadata.tile_count,
            },
            payload,
        })
    }
}

struct TransferRetention {
    _payload_lease: Arc<super::state::PayloadLease>,
    _cmrf_credit: StagingCredit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RdpOfferResult {
    StoredLatest { replaced: bool },
    RateLimited,
    AwaitingAck,
}

#[derive(Debug)]
pub(crate) enum RdpPrepareOutcome {
    Prepared(RdpFrameTransfer),
    Unchanged,
    Deferred,
    Idle,
}

impl From<OfferResult> for RdpOfferResult {
    fn from(value: OfferResult) -> Self {
        match value {
            OfferResult::StoredLatest { replaced } => Self::StoredLatest { replaced },
            OfferResult::RateLimited => Self::RateLimited,
            OfferResult::AwaitingAck => Self::AwaitingAck,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RdpAckResult {
    Accepted,
    Duplicate,
    Stale,
    TimedOut { output: RdpStreamOutput },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RdpResyncOutcome {
    KeyframeQueued,
    AlreadyPending,
    Stale,
}

impl From<ResyncOutcome> for RdpResyncOutcome {
    fn from(value: ResyncOutcome) -> Self {
        match value {
            ResyncOutcome::KeyframeQueued => Self::KeyframeQueued,
            ResyncOutcome::AlreadyPending => Self::AlreadyPending,
            ResyncOutcome::Stale => Self::Stale,
        }
    }
}

impl From<AckResult> for RdpAckResult {
    fn from(value: AckResult) -> Self {
        match value {
            AckResult::Accepted => Self::Accepted,
            AckResult::Duplicate => Self::Duplicate,
            AckResult::Stale => Self::Stale,
            AckResult::TimedOut { output } => Self::TimedOut {
                output: output.into(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RdpStreamOutput {
    Noop,
    Abort { epoch: u64, sequence: u64 },
    Closed,
}

impl From<StreamOutput> for RdpStreamOutput {
    fn from(value: StreamOutput) -> Self {
        match value {
            StreamOutput::Noop => Self::Noop,
            StreamOutput::Abort { epoch, sequence } => Self::Abort { epoch, sequence },
            StreamOutput::Closed(_) => Self::Closed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RdpStreamError {
    InvalidDimensions,
    InvalidRgbaLength,
    FrameTooLarge,
    ResourceLimit,
    SequenceExhausted,
    EpochExhausted,
    StaleGeneration,
    InvalidAck,
    ResyncFailures,
    Closed,
    CodecFailure,
    BudgetMismatch,
}

impl From<StreamError> for RdpStreamError {
    fn from(value: StreamError) -> Self {
        match value {
            StreamError::InvalidDimensions => Self::InvalidDimensions,
            StreamError::InvalidRgbaLength => Self::InvalidRgbaLength,
            StreamError::FrameTooLarge => Self::FrameTooLarge,
            StreamError::ResourceLimit
            | StreamError::PngTileTooLarge
            | StreamError::EncodedFrameTooLarge => Self::ResourceLimit,
            StreamError::SequenceExhausted => Self::SequenceExhausted,
            StreamError::EpochExhausted => Self::EpochExhausted,
            #[cfg(test)]
            StreamError::StaleGeneration => Self::StaleGeneration,
            StreamError::InvalidAck => Self::InvalidAck,
            StreamError::ResyncFailures => Self::ResyncFailures,
            StreamError::Closed => Self::Closed,
            StreamError::CodecFailure => Self::CodecFailure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_web_protocol::parse_rdp_frame;
    use std::io::Cursor;

    fn frame(fill: u8) -> Arc<FrameUpdate> {
        Arc::new(FrameUpdate {
            width: 64,
            height: 64,
            rgba: vec![fill; 64 * 64 * 4],
        })
    }

    fn source_credit(budget: &StreamStagingBudget, frame: &FrameUpdate) -> StagingCredit {
        let bytes = std::mem::size_of::<FrameUpdate>()
            + 2 * std::mem::size_of::<usize>()
            + frame.rgba.capacity();
        budget.try_reserve(bytes).unwrap().commit()
    }

    fn request_keyframe(
        producer: &mut RdpFrameProducer,
        epoch: u64,
        sequence: u64,
        now: Instant,
    ) -> Result<RdpResyncOutcome, RdpStreamError> {
        producer.request_keyframe(epoch, sequence, RdpResyncReasonDto::DecodeFailure, now)
    }

    fn prepared(producer: &mut RdpFrameProducer, now: Instant) -> RdpFrameTransfer {
        match producer.prepare_next(now).unwrap() {
            RdpPrepareOutcome::Prepared(transfer) => {
                producer.mark_transfer_sent(transfer.metadata, now).unwrap();
                transfer
            }
            other => panic!("expected prepared RDP transfer, got {other:?}"),
        }
    }

    #[test]
    fn transfer_is_canonical_keyframe_then_delta_after_exact_ack() {
        let budget = StreamStagingBudget::with_limit(40 * 1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(9), 4, budget.clone());
        let now = Instant::now();
        let first = frame(0);
        let first_credit = source_credit(&budget, &first);
        let first_charge = first_credit.bytes();
        producer
            .offer(4, Arc::clone(&first), Some(first_credit), now)
            .unwrap();
        assert_eq!(budget.used_bytes(), first_charge);
        assert_eq!(
            Arc::strong_count(&first),
            2,
            "source Arc moved into latest slot"
        );
        drop(first);
        let keyframe = prepared(&mut producer, now);
        assert!(budget.used_bytes() > first_charge);
        let parsed = parse_rdp_frame(keyframe.payload.as_bytes()).unwrap();
        assert_eq!(parsed.header().stream_epoch, 1);
        assert_eq!(parsed.header().frame_sequence, 1);
        assert_eq!(parsed.header().base_sequence, None);
        assert_eq!((parsed.header().width, parsed.header().height), (64, 64));
        assert_eq!(parsed.rectangle_count(), 1);
        let rect = parsed.rectangles().next().unwrap();
        let mut decoder = png::Decoder::new(Cursor::new(rect.png));
        decoder.set_transformations(png::Transformations::IDENTITY);
        let mut reader = decoder.read_info().unwrap();
        let mut decoded = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut decoded).unwrap();
        assert_eq!((info.width, info.height), (64, 64));
        assert!(decoded.chunks_exact(4).all(|pixel| pixel == [0, 0, 0, 255]));
        assert!(matches!(
            producer.prepare_next(now).unwrap(),
            RdpPrepareOutcome::Idle
        ));
        assert_eq!(
            producer.acknowledge(keyframe.metadata, now).unwrap(),
            RdpAckResult::Accepted
        );
        // The encoded payload's lease keeps preparation blocked until the
        // transfer owner drops it, even though ACK has updated the baseline.
        assert!(matches!(
            producer.prepare_next(now).unwrap(),
            RdpPrepareOutcome::Idle
        ));
        drop(keyframe);
        assert_eq!(budget.used_bytes(), first_charge);

        let later = now + std::time::Duration::from_millis(34);
        let second = frame(1);
        let second_credit = source_credit(&budget, &second);
        let second_charge = second_credit.bytes();
        producer
            .offer(4, Arc::clone(&second), Some(second_credit), later)
            .unwrap();
        drop(second);
        let delta = prepared(&mut producer, later);
        let parsed = parse_rdp_frame(delta.payload.as_bytes()).unwrap();
        assert_eq!(parsed.header().stream_epoch, 1);
        assert_eq!(parsed.header().frame_sequence, 2);
        assert_eq!(parsed.header().base_sequence, Some(1));
        assert_eq!(
            producer.acknowledge(delta.metadata, later).unwrap(),
            RdpAckResult::Accepted
        );
        drop(delta);
        assert_eq!(budget.used_bytes(), second_charge);
    }

    #[test]
    fn rejects_wrong_ledger_or_undercharged_source_before_offer() {
        let budget = StreamStagingBudget::with_limit(40 * 1024 * 1024);
        let other = StreamStagingBudget::with_limit(1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(1), 2, budget.clone());
        let source = frame(0);
        assert_eq!(
            producer.offer(
                2,
                Arc::clone(&source),
                Some(source_credit(&other, &source)),
                Instant::now()
            ),
            Err(RdpStreamError::BudgetMismatch)
        );
        let too_small = budget
            .try_reserve(std::mem::size_of::<FrameUpdate>() + 2 * std::mem::size_of::<usize>())
            .unwrap()
            .commit();
        assert_eq!(
            producer.offer(2, source, Some(too_small), Instant::now()),
            Err(RdpStreamError::BudgetMismatch)
        );
    }

    #[test]
    fn missing_source_credit_is_a_typed_failure() {
        let budget = StreamStagingBudget::with_limit(1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(1), 2, budget);
        assert_eq!(
            producer.offer(2, frame(0), None, Instant::now()),
            Err(RdpStreamError::BudgetMismatch)
        );
    }

    #[test]
    fn bounded_encoder_rejects_when_shared_path_has_no_codec_headroom() {
        let source = frame(0);
        let source_bytes = std::mem::size_of::<FrameUpdate>()
            + 2 * std::mem::size_of::<usize>()
            + source.rgba.capacity();
        let budget = StreamStagingBudget::with_limit(source_bytes);
        let mut producer = RdpFrameProducer::new(SessionId(1), 1, budget.clone());
        producer
            .offer(
                1,
                Arc::clone(&source),
                Some(source_credit(&budget, &source)),
                Instant::now(),
            )
            .unwrap();
        assert!(matches!(
            producer.prepare_next(Instant::now()),
            Err(RdpStreamError::ResourceLimit)
        ));
        assert_eq!(budget.used_bytes(), source_bytes);
    }

    #[test]
    fn prepare_outcome_distinguishes_idle_unchanged_and_deferred_receipts() {
        let budget = StreamStagingBudget::with_limit(40 * 1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(1), 1, budget.clone());
        let now = Instant::now();
        assert!(matches!(
            producer.prepare_next(now).unwrap(),
            RdpPrepareOutcome::Idle
        ));

        let source = frame(0);
        producer
            .offer(
                1,
                Arc::clone(&source),
                Some(source_credit(&budget, &source)),
                now,
            )
            .unwrap();
        let first = prepared(&mut producer, now);
        let newer = frame(0);
        producer
            .offer(
                1,
                Arc::clone(&newer),
                Some(source_credit(&budget, &newer)),
                now,
            )
            .unwrap();
        assert!(matches!(
            producer.prepare_next(now).unwrap(),
            RdpPrepareOutcome::Deferred
        ));
        producer.acknowledge(first.metadata, now).unwrap();
        drop(first);

        let later = now + std::time::Duration::from_millis(34);
        let same = frame(0);
        producer
            .offer(
                1,
                Arc::clone(&same),
                Some(source_credit(&budget, &same)),
                later,
            )
            .unwrap();
        assert!(matches!(
            producer.prepare_next(later).unwrap(),
            RdpPrepareOutcome::Unchanged
        ));
        assert!(matches!(
            producer.prepare_next(later).unwrap(),
            RdpPrepareOutcome::Idle
        ));
    }

    #[test]
    fn acknowledgement_timeout_starts_only_after_final_transfer_send() {
        let budget = StreamStagingBudget::with_limit(40 * 1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(1), 1, budget.clone());
        let now = Instant::now();
        let source = frame(0);
        producer
            .offer(
                1,
                Arc::clone(&source),
                Some(source_credit(&budget, &source)),
                now,
            )
            .unwrap();
        let transfer = match producer.prepare_next(now).unwrap() {
            RdpPrepareOutcome::Prepared(transfer) => transfer,
            other => panic!("expected prepared RDP transfer, got {other:?}"),
        };
        let late_during_send = now + std::time::Duration::from_secs(30);
        assert_eq!(
            producer.timeout(late_during_send).unwrap(),
            RdpStreamOutput::Noop
        );
        producer
            .mark_transfer_sent(transfer.metadata, late_during_send)
            .unwrap();
        assert_eq!(
            producer
                .timeout(late_during_send + std::time::Duration::from_secs(5))
                .unwrap(),
            RdpStreamOutput::Abort {
                epoch: transfer.metadata.epoch,
                sequence: transfer.metadata.sequence,
            }
        );
        drop(transfer);
    }

    #[test]
    fn stale_generation_ack_is_rejected_without_advancing_state() {
        let budget = StreamStagingBudget::with_limit(40 * 1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(1), 8, budget.clone());
        let source = frame(0);
        let now = Instant::now();
        assert_eq!(
            producer.offer(
                7,
                Arc::clone(&source),
                Some(source_credit(&budget, &source)),
                now
            ),
            Err(RdpStreamError::StaleGeneration)
        );
        producer
            .offer(
                8,
                Arc::clone(&source),
                Some(source_credit(&budget, &source)),
                now,
            )
            .unwrap();
        drop(source);
        let transfer = prepared(&mut producer, now);
        let old_epoch = transfer.metadata.epoch;
        let old_sequence = transfer.metadata.sequence;
        let mut stale = transfer.metadata;
        stale.generation -= 1;
        assert_eq!(
            request_keyframe(
                &mut producer,
                transfer.metadata.epoch,
                transfer.metadata.sequence + 1,
                now
            ),
            Ok(RdpResyncOutcome::Stale)
        );
        assert_eq!(
            request_keyframe(&mut producer, old_epoch, old_sequence, now),
            Ok(RdpResyncOutcome::KeyframeQueued)
        );
        assert_eq!(
            request_keyframe(&mut producer, old_epoch, old_sequence, now),
            Ok(RdpResyncOutcome::AlreadyPending)
        );
        assert_eq!(
            producer.acknowledge(stale, now),
            Err(RdpStreamError::StaleGeneration)
        );
        drop(transfer);
        let later = now + std::time::Duration::from_millis(34);
        let retry = prepared(&mut producer, later);
        assert_eq!(retry.metadata.base_sequence, None);
        assert_ne!(retry.metadata.epoch, 1);
        assert_eq!(
            producer
                .acknowledge(
                    RdpFrameMetadata {
                        epoch: old_epoch,
                        sequence: old_sequence,
                        ..retry.metadata
                    },
                    later,
                )
                .unwrap(),
            RdpAckResult::Stale
        );
        assert_eq!(
            producer.acknowledge(retry.metadata, later).unwrap(),
            RdpAckResult::Accepted
        );
        assert_eq!(
            request_keyframe(&mut producer, old_epoch, old_sequence, later),
            Ok(RdpResyncOutcome::Stale)
        );
        drop(retry);
    }

    #[test]
    fn reconnect_replays_latest_native_frame_as_a_fresh_keyframe() {
        let budget = StreamStagingBudget::with_limit(40 * 1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(31), 6, budget.clone());
        let now = Instant::now();
        let source = frame(0x5a);
        producer
            .offer(
                6,
                Arc::clone(&source),
                Some(source_credit(&budget, &source)),
                now,
            )
            .unwrap();
        drop(source);
        let old = prepared(&mut producer, now);
        let old_epoch = old.metadata.epoch;
        assert_eq!(
            producer
                .acknowledge(old.metadata, now + std::time::Duration::from_millis(1))
                .unwrap(),
            RdpAckResult::Accepted
        );
        drop(old);

        producer.reset_for_reconnect().unwrap();
        let replacement = prepared(&mut producer, now + std::time::Duration::from_millis(34));
        let parsed = parse_rdp_frame(replacement.payload.as_bytes()).unwrap();
        // Reconnect invalidates the old epoch, then the first fresh keyframe
        // advances the producer epoch again after the baseline is cleared.
        assert_eq!(parsed.header().stream_epoch, old_epoch + 2);
        assert_eq!(parsed.header().frame_sequence, 1);
        assert_eq!(parsed.header().base_sequence, None);
        let rect = parsed.rectangles().next().unwrap();
        let mut decoder = png::Decoder::new(Cursor::new(rect.png));
        decoder.set_transformations(png::Transformations::IDENTITY);
        let mut reader = decoder.read_info().unwrap();
        let mut decoded = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut decoded).unwrap();
        assert_eq!((info.width, info.height), (64, 64));
        assert!(
            decoded
                .chunks_exact(4)
                .all(|pixel| { pixel[..3] == [0x5a; 3] && pixel[3] == 255 })
        );
        drop(replacement);
    }

    #[test]
    fn exact_delta_resync_queues_one_keyframe_and_stale_requests_do_not_mutate() {
        let budget = StreamStagingBudget::with_limit(40 * 1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(1), 1, budget.clone());
        let mut now = Instant::now();
        let first = frame(0);
        producer
            .offer(
                1,
                Arc::clone(&first),
                Some(source_credit(&budget, &first)),
                now,
            )
            .unwrap();
        let first_transfer = prepared(&mut producer, now);
        producer.acknowledge(first_transfer.metadata, now).unwrap();
        drop(first_transfer);

        now += std::time::Duration::from_millis(34);
        let changed = frame(1);
        producer
            .offer(
                1,
                Arc::clone(&changed),
                Some(source_credit(&budget, &changed)),
                now,
            )
            .unwrap();
        let delta = prepared(&mut producer, now);
        let tuple = (delta.metadata.epoch, delta.metadata.sequence);
        assert_eq!(
            request_keyframe(&mut producer, tuple.0 + 1, tuple.1, now),
            Ok(RdpResyncOutcome::Stale)
        );
        assert_eq!(
            request_keyframe(&mut producer, tuple.0, tuple.1, now),
            Ok(RdpResyncOutcome::KeyframeQueued)
        );
        assert_eq!(
            request_keyframe(&mut producer, tuple.0, tuple.1, now),
            Ok(RdpResyncOutcome::AlreadyPending)
        );
        drop(delta);

        now += std::time::Duration::from_millis(34);
        let keyframe = prepared(&mut producer, now);
        assert_eq!(keyframe.metadata.base_sequence, None);
        assert_eq!(
            request_keyframe(&mut producer, tuple.0, tuple.1, now),
            Ok(RdpResyncOutcome::Stale)
        );
        drop(keyframe);
    }

    #[test]
    fn three_ack_timeouts_close_stream_and_retries_are_keyframes() {
        let budget = StreamStagingBudget::with_limit(40 * 1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(1), 1, budget.clone());
        let mut now = Instant::now();
        for attempt in 0..3 {
            let source = frame(attempt as u8);
            producer
                .offer(
                    1,
                    Arc::clone(&source),
                    Some(source_credit(&budget, &source)),
                    now,
                )
                .unwrap();
            let transfer = prepared(&mut producer, now);
            assert_eq!(transfer.metadata.base_sequence, None);
            let timeout = now + std::time::Duration::from_secs(5);
            let output = producer.timeout(timeout).unwrap();
            if attempt < 2 {
                assert!(matches!(output, RdpStreamOutput::Abort { .. }));
            } else {
                assert_eq!(output, RdpStreamOutput::Closed);
            }
            drop(transfer);
            now = timeout + std::time::Duration::from_millis(34);
        }
        assert!(matches!(
            producer.prepare_next(now),
            Err(RdpStreamError::Closed)
        ));
    }

    #[test]
    fn three_exact_resync_failures_close_stream_and_duplicate_is_free() {
        let budget = StreamStagingBudget::with_limit(40 * 1024 * 1024);
        let mut producer = RdpFrameProducer::new(SessionId(1), 1, budget.clone());
        let mut now = Instant::now();
        let mut next_offer = 0u8;
        for failure in 0..3 {
            if failure > 0 {
                now += std::time::Duration::from_millis(34);
                let source = frame(next_offer);
                next_offer = next_offer.wrapping_add(1);
                producer
                    .offer(
                        1,
                        Arc::clone(&source),
                        Some(source_credit(&budget, &source)),
                        now,
                    )
                    .unwrap();
            } else {
                let source = frame(0);
                producer
                    .offer(
                        1,
                        Arc::clone(&source),
                        Some(source_credit(&budget, &source)),
                        now,
                    )
                    .unwrap();
            }
            let transfer = prepared(&mut producer, now);
            let tuple = (transfer.metadata.epoch, transfer.metadata.sequence);
            if failure < 2 {
                assert_eq!(
                    request_keyframe(&mut producer, tuple.0, tuple.1, now),
                    Ok(RdpResyncOutcome::KeyframeQueued)
                );
                assert_eq!(
                    request_keyframe(&mut producer, tuple.0, tuple.1, now),
                    Ok(RdpResyncOutcome::AlreadyPending)
                );
            } else {
                assert_eq!(
                    request_keyframe(&mut producer, tuple.0, tuple.1, now),
                    Err(RdpStreamError::ResyncFailures)
                );
            }
            drop(transfer);
        }
        assert!(matches!(
            producer.prepare_next(now + std::time::Duration::from_millis(34)),
            Err(RdpStreamError::Closed)
        ));
    }
}
