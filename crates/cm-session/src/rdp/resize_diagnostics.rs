//! One bounded, opt-in summary for the first admitted pixel resize.
//!
//! The record contains only dimensions, finite outcome enums, and a capped
//! encoded length. It deliberately excludes connection identity, host, error
//! strings, and protocol bytes.

use std::io::Write as _;
use std::time::{Duration, Instant};

const ENABLE_ENV: &str = "CONMAN_RDP_RESIZE_DIAGNOSTICS";
const DIAGNOSTIC_WINDOW: Duration = Duration::from_secs(30);
const MAX_RECORDED_ENCODED_BYTES: usize = 65_535;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EncodeOutcome {
    Pending,
    Dedup,
    Ok,
    Error,
    Unavailable,
}

impl EncodeOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Dedup => "dedup",
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteOutcome {
    NotAttempted,
    Pending,
    Ok,
    Error,
}

impl WriteOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotAttempted => "not_attempted",
            Self::Pending => "pending",
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameOutcome {
    None,
    SameSize,
    ChangedSize,
}

impl FrameOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SameSize => "same_size",
            Self::ChangedSize => "changed_size",
        }
    }
}

#[derive(Debug)]
struct Attempt {
    requested: (u32, u32),
    baseline: (u32, u32),
    encode: EncodeOutcome,
    encoded_bytes: usize,
    encoded_bytes_capped: bool,
    write: WriteOutcome,
    superseded: bool,
    frame: FrameOutcome,
    frame_size: (u32, u32),
    requested_match: bool,
    server_size: Option<(u32, u32)>,
    started: Instant,
    complete: bool,
}

/// Tracks at most one diagnostic attempt. The session's ordinary resize path
/// continues to process every command; this object only observes the first.
#[derive(Debug)]
pub(super) struct ResizeDiagnostics {
    enabled: bool,
    consumed: bool,
    emitted: bool,
    attempt: Option<Attempt>,
}

impl ResizeDiagnostics {
    pub(super) fn new() -> Self {
        Self::with_enabled(env_enabled(std::env::var_os(ENABLE_ENV)))
    }

    fn with_enabled(enabled: bool) -> Self {
        Self {
            enabled,
            consumed: false,
            emitted: false,
            attempt: None,
        }
    }

    /// Starts the first admitted resize only. The baseline is the dimensions
    /// of the current decoded image, which are server-confirmed dimensions.
    pub(super) fn begin(
        &mut self,
        requested: (u32, u32),
        baseline: (u32, u32),
        now: Instant,
    ) -> bool {
        self.tick(now);
        if !self.enabled || self.consumed {
            if let Some(attempt) = self.attempt.as_mut().filter(|attempt| !attempt.complete) {
                attempt.superseded = true;
                attempt.complete = true;
            }
            return false;
        }
        self.consumed = true;
        self.attempt = Some(Attempt {
            requested,
            baseline,
            encode: EncodeOutcome::Pending,
            encoded_bytes: 0,
            encoded_bytes_capped: false,
            write: WriteOutcome::NotAttempted,
            superseded: false,
            frame: FrameOutcome::None,
            frame_size: (0, 0),
            requested_match: false,
            server_size: None,
            started: now,
            complete: false,
        });
        true
    }

    pub(super) fn dedup(&mut self) {
        self.set_encode_terminal(EncodeOutcome::Dedup);
    }

    pub(super) fn encode_error(&mut self) {
        self.set_encode_terminal(EncodeOutcome::Error);
    }

    pub(super) fn unavailable(&mut self) {
        self.set_encode_terminal(EncodeOutcome::Unavailable);
    }

    pub(super) fn encoded(&mut self, byte_len: usize) {
        if let Some(attempt) = self.attempt.as_mut().filter(|attempt| !attempt.complete) {
            attempt.encode = EncodeOutcome::Ok;
            attempt.encoded_bytes = byte_len.min(MAX_RECORDED_ENCODED_BYTES);
            attempt.encoded_bytes_capped = byte_len > MAX_RECORDED_ENCODED_BYTES;
        }
    }

    pub(super) fn write_ok(&mut self) {
        if let Some(attempt) = self.attempt.as_mut().filter(|attempt| !attempt.complete) {
            attempt.write = WriteOutcome::Ok;
        }
    }

    pub(super) fn write_pending(&mut self) {
        if let Some(attempt) = self.attempt.as_mut().filter(|attempt| !attempt.complete) {
            attempt.write = WriteOutcome::Pending;
        }
    }

    pub(super) fn write_error(&mut self) {
        if let Some(attempt) = self.attempt.as_mut().filter(|attempt| !attempt.complete) {
            attempt.write = WriteOutcome::Error;
            attempt.complete = true;
        }
    }

    fn set_encode_terminal(&mut self, outcome: EncodeOutcome) {
        if let Some(attempt) = self.attempt.as_mut().filter(|attempt| !attempt.complete) {
            attempt.encode = outcome;
            attempt.complete = true;
        }
    }

    /// Records only Finalized desktop dimensions observed during the bounded
    /// attempt window. This field makes no claim the resize caused activation.
    pub(super) fn server_finalized(&mut self, size: (u32, u32), now: Instant) {
        self.tick(now);
        if let Some(attempt) = self.attempt.as_mut().filter(|attempt| !attempt.complete) {
            attempt.server_size = Some(size);
        }
    }

    /// A frame counts only after a successful write and is compared with the
    /// pre-write framebuffer dimensions. Same-size frames update the latest
    /// observed dimensions but do not finish the 30-second observation window.
    pub(super) fn frame(&mut self, size: (u32, u32), now: Instant) {
        self.tick(now);
        if let Some(attempt) = self
            .attempt
            .as_mut()
            .filter(|attempt| !attempt.complete && attempt.write == WriteOutcome::Ok)
        {
            attempt.frame_size = size;
            if size == attempt.baseline {
                attempt.frame = FrameOutcome::SameSize;
            } else {
                attempt.frame = FrameOutcome::ChangedSize;
                attempt.requested_match = size == attempt.requested;
                attempt.complete = true;
            }
        }
    }

    pub(super) fn tick(&mut self, now: Instant) {
        if let Some(attempt) = self.attempt.as_mut().filter(|attempt| {
            !attempt.complete && now.saturating_duration_since(attempt.started) >= DIAGNOSTIC_WINDOW
        }) {
            attempt.complete = true;
        }
    }

    /// Emit a terminal record immediately. Pending attempts are emitted by
    /// `Drop` on session teardown, or by `tick` at the 30-second deadline.
    pub(super) fn emit_if_complete(&mut self) {
        if self
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.complete)
        {
            self.emit_summary();
        }
    }

    fn take_summary(&mut self) -> Option<String> {
        if self.emitted {
            return None;
        }
        let attempt = self.attempt.as_ref().filter(|attempt| attempt.complete)?;
        self.emitted = true;
        let (server_finalized, server_width, server_height) = match attempt.server_size {
            Some((width, height)) => (1, width, height),
            None => (0, 0, 0),
        };
        Some(format!(
            "conman_rdp_resize_diagnostics summary=final attempt=1 requested_width={} requested_height={} baseline_width={} baseline_height={} encode={} encoded_bytes={} encoded_bytes_capped={} write={} superseded={} frame={} frame_width={} frame_height={} requested_match={} server_finalized={} server_width={} server_height={}",
            attempt.requested.0,
            attempt.requested.1,
            attempt.baseline.0,
            attempt.baseline.1,
            attempt.encode.as_str(),
            attempt.encoded_bytes,
            u8::from(attempt.encoded_bytes_capped),
            attempt.write.as_str(),
            u8::from(attempt.superseded),
            attempt.frame.as_str(),
            attempt.frame_size.0,
            attempt.frame_size.1,
            u8::from(attempt.requested_match),
            server_finalized,
            server_width,
            server_height,
        ))
    }

    fn emit_summary(&mut self) {
        if let Some(line) = self.take_summary() {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "{line}");
        }
    }

    fn finish_for_teardown(&mut self) {
        if let Some(attempt) = self.attempt.as_mut() {
            attempt.complete = true;
        }
    }
}

impl Drop for ResizeDiagnostics {
    fn drop(&mut self) {
        if self.enabled && self.attempt.is_some() {
            self.finish_for_teardown();
            self.emit_summary();
        }
    }
}

fn env_enabled(value: Option<std::ffi::OsString>) -> bool {
    value.is_some_and(|value| value == "1")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start() -> ResizeDiagnostics {
        let mut diagnostics = ResizeDiagnostics::with_enabled(true);
        diagnostics.begin((975, 734), (1280, 800), Instant::now());
        diagnostics
    }

    #[test]
    fn diagnostics_environment_is_exactly_opt_in() {
        assert!(!env_enabled(None));
        assert!(!env_enabled(Some("0".into())));
        assert!(!env_enabled(Some("true".into())));
        assert!(env_enabled(Some("1".into())));

        let mut disabled = ResizeDiagnostics::with_enabled(false);
        disabled.begin((975, 734), (1280, 800), Instant::now());
        disabled.encode_error();
        disabled.emit_if_complete();
        assert!(disabled.take_summary().is_none());
    }

    #[test]
    fn diagnostic_caps_at_first_attempt_and_encoded_byte_field() {
        let mut diagnostics = start();
        diagnostics.encoded(MAX_RECORDED_ENCODED_BYTES + 7);
        diagnostics.write_ok();
        diagnostics.begin((1024, 768), (1280, 800), Instant::now());
        let line = diagnostics.take_summary().unwrap();
        assert!(line.contains("requested_width=975 requested_height=734"));
        assert!(line.contains("encoded_bytes=65535 encoded_bytes_capped=1"));
        assert!(line.contains("write=ok superseded=1 frame=none"));
        assert!(diagnostics.take_summary().is_none());
    }

    #[test]
    fn encode_and_write_failures_finish_without_payload_or_error_text() {
        let mut dedup = start();
        dedup.dedup();
        let line = dedup.take_summary().unwrap();
        assert!(
            line.contains(
                "encode=dedup encoded_bytes=0 encoded_bytes_capped=0 write=not_attempted"
            )
        );

        let mut encode_error = start();
        encode_error.encode_error();
        let line = encode_error.take_summary().unwrap();
        assert!(
            line.contains(
                "encode=error encoded_bytes=0 encoded_bytes_capped=0 write=not_attempted"
            )
        );

        let mut unavailable = start();
        unavailable.unavailable();
        assert!(
            unavailable
                .take_summary()
                .unwrap()
                .contains("encode=unavailable")
        );

        let mut write_error = start();
        write_error.encoded(32);
        write_error.write_error();
        let line = write_error.take_summary().unwrap();
        assert!(line.contains("encode=ok encoded_bytes=32 encoded_bytes_capped=0 write=error"));
        assert!(!line.contains("secret"));
    }

    #[test]
    fn prewrite_and_same_size_frames_do_not_finish_but_changed_size_does() {
        let mut diagnostics = start();
        diagnostics.frame((1280, 800), Instant::now());
        diagnostics.server_finalized((975, 734), Instant::now());
        diagnostics.encoded(32);
        diagnostics.write_ok();
        assert!(diagnostics.take_summary().is_none());

        diagnostics.frame((1280, 800), Instant::now());
        assert!(diagnostics.take_summary().is_none());
        diagnostics.frame((974, 734), Instant::now());
        let line = diagnostics.take_summary().unwrap();
        assert!(
            line.contains("frame=changed_size frame_width=974 frame_height=734 requested_match=0")
        );
        assert!(line.contains("server_finalized=1 server_width=975 server_height=734"));
    }

    #[test]
    fn requested_frame_match_is_separate_and_deadline_emits_once() {
        let now = Instant::now();
        let mut matching = ResizeDiagnostics::with_enabled(true);
        matching.begin((975, 734), (1280, 800), now);
        matching.encoded(32);
        matching.write_ok();
        matching.frame((975, 734), now);
        assert!(
            matching
                .take_summary()
                .unwrap()
                .contains("requested_match=1")
        );

        let mut timed_out = ResizeDiagnostics::with_enabled(true);
        timed_out.begin((975, 734), (1280, 800), now);
        timed_out.encoded(32);
        timed_out.write_ok();
        timed_out.frame((1280, 800), now);
        assert!(timed_out.take_summary().is_none());
        timed_out.tick(now + DIAGNOSTIC_WINDOW);
        assert!(
            timed_out
                .take_summary()
                .unwrap()
                .contains("frame=same_size")
        );
        timed_out.tick(now + DIAGNOSTIC_WINDOW + Duration::from_secs(1));
        assert!(timed_out.take_summary().is_none());
    }

    #[test]
    fn later_resize_command_cannot_mutate_pending_first_attempt() {
        let mut diagnostics = start();
        diagnostics.encoded(32);
        diagnostics.write_ok();
        diagnostics.frame((1280, 800), Instant::now());

        // A later command supersedes the first before its own processing. Its
        // handler receives no diagnostic observer, and later frames are ignored.
        let observe_second = diagnostics.begin((1024, 768), (1280, 800), Instant::now());
        if observe_second {
            diagnostics.encode_error();
            diagnostics.write_error();
        }
        assert!(!observe_second);
        diagnostics.frame((974, 734), Instant::now());
        let line = diagnostics.take_summary().unwrap();
        assert!(line.contains("requested_width=975 requested_height=734"));
        assert!(
            line.contains(
                "encode=ok encoded_bytes=32 encoded_bytes_capped=0 write=ok superseded=1"
            )
        );
        assert!(line.contains("frame=same_size frame_width=1280 frame_height=800"));
    }

    #[test]
    fn teardown_preserves_pending_encode_state_honestly() {
        let mut diagnostics = ResizeDiagnostics::with_enabled(true);
        diagnostics.begin((975, 734), (1280, 800), Instant::now());
        diagnostics.finish_for_teardown();
        let line = diagnostics.take_summary().unwrap();
        assert!(
            line.contains(
                "encode=pending encoded_bytes=0 encoded_bytes_capped=0 write=not_attempted"
            )
        );
        assert!(line.contains("frame=none frame_width=0 frame_height=0"));
    }

    #[test]
    fn teardown_during_write_reports_pending() {
        let mut diagnostics = start();
        diagnostics.encoded(32);
        diagnostics.write_pending();
        assert!(diagnostics.take_summary().is_none());
        diagnostics.finish_for_teardown();
        let line = diagnostics.take_summary().unwrap();
        assert!(line.contains("write=pending superseded=0 frame=none"));
    }

    #[test]
    fn observations_at_or_after_deadline_do_not_mutate_attempt() {
        let started = Instant::now();
        let deadline = started + DIAGNOSTIC_WINDOW;
        let mut frame_late = ResizeDiagnostics::with_enabled(true);
        frame_late.begin((975, 734), (1280, 800), started);
        frame_late.encoded(32);
        frame_late.write_ok();
        frame_late.frame((975, 734), deadline);
        let line = frame_late.take_summary().unwrap();
        assert!(line.contains("frame=none frame_width=0 frame_height=0"));
        assert!(line.contains("requested_match=0"));

        let mut activation_late = ResizeDiagnostics::with_enabled(true);
        activation_late.begin((975, 734), (1280, 800), started);
        activation_late.server_finalized((975, 734), deadline);
        let line = activation_late.take_summary().unwrap();
        assert!(line.contains("server_finalized=0 server_width=0 server_height=0"));
    }
}
