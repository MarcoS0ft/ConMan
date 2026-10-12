//! One-slot browser Import/Export request and payload ownership.

use std::rc::Rc;

use cm_core::{
    StagingCredit, StagingReservation,
    application::{ImportPreviewDto, ImportWarningDto, PreviewId, WorkspaceRevision},
};
use cm_web_protocol::{
    CanonicalUuid, CommandDto, CommandEnvelope, DecimalU64, ImportPreviewDto as WireImportPreview,
    ImportWarningCodeDto, ImportWarningDto as WireImportWarning, MutationResultDto, ReplyEnvelope,
    RequiredNullable, ResultDto, TransferConsumer, TransferDirection, TransferKindDto,
    TransferPayload, TransferPermit,
};

use super::{BrowserApplication, WireAdapterError};

pub(super) const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
const PREVIEW_TTL_MS: u64 = 5 * 60 * 1_000;
const TRANSFER_TTL_MS: u64 = cm_web_protocol::PERMIT_TTL_MS;

#[derive(Debug)]
pub(super) struct ImportPayloadRetention {
    _credit: StagingCredit,
}

#[derive(Default)]
pub(super) struct ImportExportState {
    observer: Option<Rc<dyn cm_ui::BrowserImportExportUiObserver>>,
    operation: Option<Operation>,
    query_commit_now: bool,
    cancelled_request: Option<CancelledRequest>,
    retired_read: Option<RetiredSelection>,
}

struct RetiredSelection {
    token: CanonicalUuid,
    _reservation: StagingReservation,
}

enum CancelledRequest {
    ImportUpload {
        request_id: CanonicalUuid,
        transfer_id: CanonicalUuid,
        started_ms: u64,
    },
    ExportRequest {
        request_id: CanonicalUuid,
        started_ms: u64,
    },
}

enum Operation {
    Selecting(SelectingImport),
    Uploading(PendingImport),
    Preview(PreviewSlot),
    Committing(CommitSlot),
    ResolvingCommitOutcome(OutcomeQuerySlot),
    ExportPending(PendingExport),
    ExportReceiving(ExportSlot),
    ExportReady(ExportSlot),
}

#[derive(Debug, PartialEq, Eq)]
enum ImportCommitOutcome {
    Committed {
        revision: u64,
        secrets_imported: u32,
    },
    Failed {
        current_revision: u64,
        code: cm_web_protocol::WireErrorCode,
    },
    InProgress,
    Unknown {
        current_revision: u64,
    },
    Invalid,
}

fn classify_import_commit_outcome(
    outcome: &cm_web_protocol::MutationOutcomeDto,
) -> ImportCommitOutcome {
    match outcome {
        cm_web_protocol::MutationOutcomeDto::Committed { revision, result } => match result {
            MutationResultDto::ImportCommitted { value } => ImportCommitOutcome::Committed {
                revision: revision.0,
                secrets_imported: value.secrets_imported,
            },
            _ => ImportCommitOutcome::Invalid,
        },
        cm_web_protocol::MutationOutcomeDto::Failed {
            current_revision,
            error,
        } => ImportCommitOutcome::Failed {
            current_revision: current_revision.0,
            code: error.code,
        },
        cm_web_protocol::MutationOutcomeDto::InProgress {} => ImportCommitOutcome::InProgress,
        cm_web_protocol::MutationOutcomeDto::Unknown {
            current_revision, ..
        } => ImportCommitOutcome::Unknown {
            current_revision: current_revision.0,
        },
    }
}

fn import_commit_error_failure(
    code: cm_web_protocol::WireErrorCode,
) -> cm_ui::BrowserImportExportFailure {
    if code == cm_web_protocol::WireErrorCode::SecretCompensationFailed {
        cm_ui::BrowserImportExportFailure::NeedsReconcile
    } else if matches!(
        code,
        cm_web_protocol::WireErrorCode::OutcomeUnknown
            | cm_web_protocol::WireErrorCode::InternalContractError
            | cm_web_protocol::WireErrorCode::InternalError
    ) || code.retry_hint() == cm_web_protocol::RetryHint::QueryOutcome
    {
        cm_ui::BrowserImportExportFailure::OutcomeUncertain
    } else {
        map_failure(code)
    }
}

struct SelectingImport {
    token: CanonicalUuid,
    base_revision: WorkspaceRevision,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    started_ms: u64,
    reservation: StagingReservation,
}

struct PendingImport {
    request_id: CanonicalUuid,
    transfer_id: CanonicalUuid,
    filename: String,
    base_revision: WorkspaceRevision,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    started_ms: u64,
    payload: Option<TransferPayload>,
    upload_acked: bool,
}

struct PreviewSlot {
    request_id: CanonicalUuid,
    wire_preview_id: CanonicalUuid,
    preview: ImportPreviewDto,
    filename: String,
    base_revision: WorkspaceRevision,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    started_ms: u64,
}

struct CommitSlot {
    request_id: CanonicalUuid,
    idempotency_id: CanonicalUuid,
    preview: PreviewSlot,
    expected_revision: WorkspaceRevision,
    started_ms: u64,
}

struct OutcomeQuerySlot {
    request_id: CanonicalUuid,
    commit: CommitSlot,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    started_ms: u64,
}

struct PendingExport {
    request_id: CanonicalUuid,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    started_ms: u64,
}

struct ExportSlot {
    request_id: CanonicalUuid,
    transfer_id: CanonicalUuid,
    filename: String,
    content_type: String,
    total_bytes: usize,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    started_ms: u64,
    reservation: Option<StagingReservation>,
    payload: Option<cm_web_protocol::ValidatedCompletedTransfer>,
}

impl Operation {
    fn request_id(&self) -> Option<&CanonicalUuid> {
        match self {
            Self::Selecting(_) => None,
            Self::Uploading(value) => Some(&value.request_id),
            Self::Preview(value) => Some(&value.request_id),
            Self::Committing(value) => Some(&value.request_id),
            Self::ResolvingCommitOutcome(value) => Some(&value.request_id),
            Self::ExportPending(value) => Some(&value.request_id),
            Self::ExportReceiving(value) | Self::ExportReady(value) => Some(&value.request_id),
        }
    }

    fn ui_operation(&self) -> cm_ui::BrowserImportExportOperation {
        match self {
            Self::ExportPending(_) | Self::ExportReceiving(_) | Self::ExportReady(_) => {
                cm_ui::BrowserImportExportOperation::Export
            }
            Self::Selecting(_)
            | Self::Uploading(_)
            | Self::Preview(_)
            | Self::Committing(_)
            | Self::ResolvingCommitOutcome(_) => cm_ui::BrowserImportExportOperation::Import,
        }
    }

    fn started_ms(&self) -> u64 {
        match self {
            Self::Selecting(value) => value.started_ms,
            Self::Uploading(value) => value.started_ms,
            Self::Preview(value) => value.started_ms,
            Self::Committing(value) => value.started_ms,
            Self::ResolvingCommitOutcome(value) => value.started_ms,
            Self::ExportPending(value) => value.started_ms,
            Self::ExportReceiving(value) | Self::ExportReady(value) => value.started_ms,
        }
    }

    fn ttl_ms(&self) -> u64 {
        match self {
            Self::Preview(_) | Self::Committing(_) | Self::ExportReady(_) => PREVIEW_TTL_MS,
            _ => TRANSFER_TTL_MS,
        }
    }
}

impl ImportExportState {
    fn publish(&self) {
        let Some(observer) = &self.observer else {
            return;
        };
        let state = match self.operation.as_ref() {
            None => cm_ui::BrowserImportExportUiState::Idle,
            Some(Operation::Selecting(_)) => cm_ui::BrowserImportExportUiState::Selecting,
            Some(Operation::Uploading(value)) => cm_ui::BrowserImportExportUiState::Uploading {
                filename: value.filename.clone(),
                sent_bytes: 0,
                total_bytes: value
                    .payload
                    .as_ref()
                    .map_or(0, |payload| payload.as_bytes().len()),
            },
            Some(Operation::Preview(value)) => cm_ui::BrowserImportExportUiState::Preview {
                filename: value.filename.clone(),
                value: value.preview.clone(),
                base_revision: value.base_revision.0,
                current_revision: value.base_revision.0,
                can_commit: true,
            },
            Some(Operation::Committing(value)) => cm_ui::BrowserImportExportUiState::Committing {
                filename: value.preview.filename.clone(),
                preview: value.preview.preview.clone(),
                expected_revision: value.expected_revision.0,
            },
            Some(Operation::ResolvingCommitOutcome(value)) => {
                cm_ui::BrowserImportExportUiState::Committing {
                    filename: value.commit.preview.filename.clone(),
                    preview: value.commit.preview.preview.clone(),
                    expected_revision: value.commit.expected_revision.0,
                }
            }
            Some(Operation::ExportPending(_) | Operation::ExportReceiving(_)) => {
                cm_ui::BrowserImportExportUiState::Exporting
            }
            Some(Operation::ExportReady(value)) => cm_ui::BrowserImportExportUiState::ExportReady {
                filename: value.filename.clone(),
                content_type: value.content_type.clone(),
                byte_count: value.total_bytes,
            },
        };
        observer.changed(state);
    }

    fn publish_failure(
        &self,
        operation: cm_ui::BrowserImportExportOperation,
        failure: cm_ui::BrowserImportExportFailure,
    ) {
        if let Some(observer) = &self.observer {
            observer.changed(cm_ui::BrowserImportExportUiState::Failed { operation, failure });
        }
    }

    pub(super) fn clear(&mut self) {
        self.retire_selection_reservation();
        self.operation = None;
        self.query_commit_now = false;
        self.publish();
    }

    pub(super) fn invalidate_workspace_data(&mut self) {
        if matches!(
            self.operation,
            Some(Operation::Committing(_) | Operation::ResolvingCommitOutcome(_))
        ) {
            self.publish();
        } else {
            self.clear();
        }
    }

    pub(super) fn preserve_commit_after_control_change(&mut self) {
        if matches!(
            self.operation,
            Some(Operation::Committing(_) | Operation::ResolvingCommitOutcome(_))
        ) {
            self.publish();
        } else {
            self.clear();
        }
    }

    /// Retire socket-bound import/export work for a browser reconnect while
    /// keeping an accepted import commit's idempotency key available for an
    /// outcome query under the new gateway authority. A query already in
    /// flight is converted back to its commit so it can be queried again.
    pub(super) fn prepare_for_reconnect(&mut self) {
        let operation = self.operation.take();
        let commit = match operation {
            Some(Operation::Committing(commit)) => Some(commit),
            Some(Operation::ResolvingCommitOutcome(query)) => Some(query.commit),
            other => {
                self.operation = other;
                self.clear();
                None
            }
        };
        self.cancelled_request = None;
        if let Some(commit) = commit {
            self.operation = Some(Operation::Committing(commit));
            self.query_commit_now = true;
            self.publish();
        } else {
            self.query_commit_now = false;
        }
    }

    fn take_matching_selection(&mut self, token: &CanonicalUuid) -> Option<SelectingImport> {
        match self.operation.take() {
            Some(Operation::Selecting(selection)) if selection.token == *token => Some(selection),
            other => {
                self.operation = other;
                None
            }
        }
    }

    fn release_retired_read(&mut self, token: &CanonicalUuid) {
        if self
            .retired_read
            .as_ref()
            .is_some_and(|retired| retired.token == *token)
        {
            self.retired_read = None;
        }
    }

    fn retire_selection_reservation(&mut self) {
        match self.operation.take() {
            Some(Operation::Selecting(selection)) => {
                // Moving the reservation out keeps the shared budget charged
                // until its File.arrayBuffer promise actually settles.
                self.retired_read = Some(RetiredSelection {
                    token: selection.token,
                    _reservation: selection.reservation,
                });
            }
            other => self.operation = other,
        }
    }

    fn cancel_upload(&mut self, pending: PendingImport, now_ms: u64) -> Option<CanonicalUuid> {
        let cancel_transfer = queued_import_cancel_transfer(&pending);
        self.cancelled_request = Some(CancelledRequest::ImportUpload {
            request_id: pending.request_id,
            transfer_id: pending.transfer_id,
            started_ms: now_ms,
        });
        cancel_transfer
    }

    fn take_cancelled_import_reply(&mut self, request_id: &CanonicalUuid) -> bool {
        let matches = self.cancelled_request.as_ref().is_some_and(|value| {
            matches!(value, CancelledRequest::ImportUpload { request_id: cancelled, .. }
                if cancelled == request_id)
        });
        if matches {
            self.cancelled_request = None;
        }
        matches
    }

    fn take_operation_for_reply(&mut self, request_id: &CanonicalUuid) -> Option<Operation> {
        match self.operation.take() {
            Some(operation) if operation.request_id() == Some(request_id) => Some(operation),
            other => {
                self.operation = other;
                None
            }
        }
    }

    fn expired(&mut self, now_ms: u64) -> bool {
        let expired_operation = self.operation.as_ref().and_then(|operation| {
            (now_ms.saturating_sub(operation.started_ms()) >= operation.ttl_ms()).then_some((
                operation.ui_operation(),
                if matches!(operation, Operation::ResolvingCommitOutcome(_)) {
                    cm_ui::BrowserImportExportFailure::OutcomeUncertain
                } else {
                    cm_ui::BrowserImportExportFailure::Transport
                },
            ))
        });
        if let Some((operation, failure)) = expired_operation {
            self.retire_selection_reservation();
            self.operation = None;
            self.publish_failure(operation, failure);
        }
        let cancelled_expired = self.cancelled_request.as_ref().is_some_and(|value| {
            let started_ms = match value {
                CancelledRequest::ImportUpload { started_ms, .. }
                | CancelledRequest::ExportRequest { started_ms, .. } => *started_ms,
            };
            now_ms.saturating_sub(started_ms) >= TRANSFER_TTL_MS
        });
        if cancelled_expired {
            self.cancelled_request = None;
        }
        expired_operation.is_some() || cancelled_expired
    }

    #[cfg(test)]
    fn has_pending_operation(&self) -> bool {
        self.operation.is_some()
    }

    fn begin_commit_outcome_query(
        &mut self,
        now_ms: u64,
        request_id: CanonicalUuid,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
    ) -> Option<CommandEnvelope> {
        let timed_out = self.query_commit_now || matches!(
            self.operation.as_ref(),
            Some(Operation::Committing(commit))
                if now_ms.saturating_sub(commit.started_ms) >= PREVIEW_TTL_MS
        );
        if !timed_out {
            return None;
        }
        let Some(Operation::Committing(commit)) = self.operation.take() else {
            unreachable!();
        };
        self.query_commit_now = false;
        let envelope = CommandEnvelope {
            request_id: request_id.clone(),
            gateway_epoch: gateway_epoch.clone(),
            lease_generation: DecimalU64(lease_generation),
            session_id: RequiredNullable(None),
            session_generation: RequiredNullable(None),
            expected_revision: RequiredNullable(None),
            idempotency_id: RequiredNullable(None),
            command: CommandDto::QueryOutcome {
                idempotency_id: commit.idempotency_id.clone(),
            },
        };
        self.operation = Some(Operation::ResolvingCommitOutcome(OutcomeQuerySlot {
            request_id,
            commit,
            gateway_epoch,
            lease_generation,
            started_ms: now_ms,
        }));
        self.publish();
        Some(envelope)
    }
}

impl BrowserApplication {
    pub(crate) fn set_import_export_observer(
        &self,
        observer: Rc<dyn cm_ui::BrowserImportExportUiObserver>,
    ) {
        let mut shared = self.shared.borrow_mut();
        shared.import_export.observer = Some(observer);
        shared.import_export.publish();
    }

    pub(crate) fn begin_import_selection(&self) -> Option<CanonicalUuid> {
        let now_ms = self.transport.now_ms();
        let mut shared = self.shared.borrow_mut();
        if shared.import_export.operation.is_some() {
            return None;
        }
        if shared.import_export.retired_read.is_some() {
            shared.import_export.publish_failure(
                cm_ui::BrowserImportExportOperation::Import,
                cm_ui::BrowserImportExportFailure::ResourceLimit,
            );
            return None;
        }
        if shared.import_export.cancelled_request.is_some()
            || !shared.import_available
            || shared.control
                != cm_core::application::ApplicationControl::ControlledByThisApplication
            || !self.transport.ready()
        {
            shared.import_export.publish_failure(
                cm_ui::BrowserImportExportOperation::Import,
                cm_ui::BrowserImportExportFailure::Unavailable,
            );
            return None;
        }
        let reserved_bytes =
            MAX_IMPORT_BYTES.saturating_add(std::mem::size_of::<ImportPayloadRetention>());
        let reservation = match shared.stream_budget.try_reserve(reserved_bytes) {
            Ok(reservation) => reservation,
            Err(_) => {
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Import,
                    cm_ui::BrowserImportExportFailure::ResourceLimit,
                );
                return None;
            }
        };
        let Some(token) = self.transport.random_uuid() else {
            shared.import_export.publish_failure(
                cm_ui::BrowserImportExportOperation::Import,
                cm_ui::BrowserImportExportFailure::ResourceLimit,
            );
            return None;
        };
        let base_revision = shared.workspace_revision;
        let gateway_epoch = shared.gateway_epoch.clone();
        let lease_generation = shared.lease_generation;
        shared.import_export.operation = Some(Operation::Selecting(SelectingImport {
            token: token.clone(),
            base_revision,
            gateway_epoch,
            lease_generation,
            started_ms: now_ms,
            reservation,
        }));
        shared.import_export.publish();
        Some(token)
    }

    pub(crate) fn complete_import_file_selection(
        &self,
        selection_token: CanonicalUuid,
        status: u32,
        filename: String,
        bytes: Vec<u8>,
    ) {
        let bytes = cm_core::Secret::new(bytes);
        let selection = {
            let mut shared = self.shared.borrow_mut();
            let Some(selection) = shared
                .import_export
                .take_matching_selection(&selection_token)
            else {
                shared.import_export.release_retired_read(&selection_token);
                return;
            };
            selection
        };
        if status != 0 {
            self.shared.borrow().import_export.publish_failure(
                cm_ui::BrowserImportExportOperation::Import,
                match status {
                    1 => cm_ui::BrowserImportExportFailure::OperationFailed,
                    2 => cm_ui::BrowserImportExportFailure::Unavailable,
                    3 => cm_ui::BrowserImportExportFailure::TooLarge,
                    _ => cm_ui::BrowserImportExportFailure::InvalidFile,
                },
            );
            return;
        }
        if !valid_basename(&filename)
            || bytes.expose().is_empty()
            || bytes.expose().len() > MAX_IMPORT_BYTES
        {
            self.shared.borrow().import_export.publish_failure(
                cm_ui::BrowserImportExportOperation::Import,
                if bytes.expose().len() > MAX_IMPORT_BYTES {
                    cm_ui::BrowserImportExportFailure::TooLarge
                } else {
                    cm_ui::BrowserImportExportFailure::InvalidFile
                },
            );
            return;
        }

        let (
            base_revision,
            gateway_epoch,
            lease_generation,
            started_ms,
            request_id,
            transfer_id,
            payload,
        ) = {
            let shared = self.shared.borrow();
            let authority_current = selection.gateway_epoch == shared.gateway_epoch
                && selection.lease_generation == shared.lease_generation
                && selection.base_revision == shared.workspace_revision
                && shared.control
                    == cm_core::application::ApplicationControl::ControlledByThisApplication;
            if !authority_current || !self.transport.ready() {
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Import,
                    cm_ui::BrowserImportExportFailure::NotController,
                );
                return;
            }
            let request_id = match self.transport.random_uuid() {
                Some(id) => id,
                None => {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::ResourceLimit,
                    );
                    return;
                }
            };
            let transfer_id = match self.transport.random_uuid() {
                Some(id) => id,
                None => {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::ResourceLimit,
                    );
                    return;
                }
            };
            let SelectingImport {
                base_revision,
                gateway_epoch,
                lease_generation,
                started_ms,
                mut reservation,
                ..
            } = selection;
            let retained = bytes
                .allocated_bytes()
                .checked_add(std::mem::size_of::<ImportPayloadRetention>());
            if retained
                .and_then(|size| reservation.reconcile(size).ok())
                .is_none()
            {
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Import,
                    cm_ui::BrowserImportExportFailure::ResourceLimit,
                );
                return;
            }
            let (bytes, _existing_retention) = bytes.into_transfer_parts();
            let payload = TransferPayload::from_secret_parts(
                bytes,
                Some(Box::new(ImportPayloadRetention {
                    _credit: reservation.commit(),
                })),
            );
            (
                base_revision,
                gateway_epoch,
                lease_generation,
                started_ms,
                request_id,
                transfer_id,
                payload,
            )
        };

        let envelope = CommandEnvelope {
            request_id: request_id.clone(),
            gateway_epoch: gateway_epoch.clone(),
            lease_generation: DecimalU64(lease_generation),
            session_id: RequiredNullable(None),
            session_generation: RequiredNullable(None),
            expected_revision: RequiredNullable(None),
            idempotency_id: RequiredNullable(None),
            command: CommandDto::ImportPreview {
                format: cm_web_protocol::ImportFormatDto::ConManJson,
                filename: filename.clone(),
                transfer_id: transfer_id.clone(),
            },
        };
        let encoded = match cm_web_protocol::serialize_control(&envelope) {
            Ok(encoded) => encoded,
            Err(_) => {
                let shared = self.shared.borrow();
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Import,
                    cm_ui::BrowserImportExportFailure::ResourceLimit,
                );
                return;
            }
        };
        if !self.transport.send_text(&encoded) {
            let shared = self.shared.borrow();
            shared.import_export.publish_failure(
                cm_ui::BrowserImportExportOperation::Import,
                cm_ui::BrowserImportExportFailure::Transport,
            );
            return;
        }
        let mut shared = self.shared.borrow_mut();
        shared.import_export.cancelled_request = None;
        shared.import_export.operation = Some(Operation::Uploading(PendingImport {
            request_id,
            transfer_id,
            filename,
            base_revision,
            gateway_epoch,
            lease_generation,
            started_ms,
            payload: Some(payload),
            upload_acked: false,
        }));
        shared.import_export.publish();
    }

    pub(crate) fn commit_import_preview(&self, expected_revision: u64) {
        let (preview, request_id, idempotency_id, epoch, lease) = {
            let mut shared = self.shared.borrow_mut();
            if shared.control
                != cm_core::application::ApplicationControl::ControlledByThisApplication
                || !shared.import_available
                || expected_revision != shared.workspace_revision.0
            {
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Import,
                    cm_ui::BrowserImportExportFailure::RevisionConflict,
                );
                return;
            }
            let Some(Operation::Preview(preview)) = shared.import_export.operation.take() else {
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Import,
                    cm_ui::BrowserImportExportFailure::PreviewExpired,
                );
                return;
            };
            if preview.base_revision.0 != expected_revision
                || preview.preview.revision != expected_revision
                || preview.gateway_epoch != shared.gateway_epoch
                || preview.lease_generation != shared.lease_generation
            {
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Import,
                    cm_ui::BrowserImportExportFailure::RevisionConflict,
                );
                return;
            }
            let (Some(request_id), Some(idempotency_id)) =
                (self.transport.random_uuid(), self.transport.random_uuid())
            else {
                shared.import_export.operation = Some(Operation::Preview(preview));
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Import,
                    cm_ui::BrowserImportExportFailure::ResourceLimit,
                );
                return;
            };
            let epoch = shared.gateway_epoch.clone();
            let lease = shared.lease_generation;
            shared.import_export.operation = Some(Operation::Committing(CommitSlot {
                request_id: request_id.clone(),
                idempotency_id: idempotency_id.clone(),
                preview,
                expected_revision: WorkspaceRevision(expected_revision),
                started_ms: self.transport.now_ms(),
            }));
            shared.import_export.publish();
            let Some(Operation::Committing(slot)) = shared.import_export.operation.as_ref() else {
                unreachable!();
            };
            (
                slot.preview.wire_preview_id.clone(),
                request_id,
                idempotency_id,
                epoch,
                lease,
            )
        };
        let envelope = CommandEnvelope {
            request_id: request_id.clone(),
            gateway_epoch: epoch,
            lease_generation: DecimalU64(lease),
            session_id: RequiredNullable(None),
            session_generation: RequiredNullable(None),
            expected_revision: RequiredNullable(Some(DecimalU64(expected_revision))),
            idempotency_id: RequiredNullable(Some(idempotency_id)),
            command: CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::ImportCommit {
                    preview_id: preview,
                    preview_revision: DecimalU64(expected_revision),
                },
            },
        };
        self.send_operation_envelope(envelope, cm_ui::BrowserImportExportOperation::Import);
    }

    pub(crate) fn cancel_import_export(&self) {
        let now_ms = self.transport.now_ms();
        let cancel_transfer = {
            let mut shared = self.shared.borrow_mut();
            let Some(operation) = shared.import_export.operation.take() else {
                return;
            };
            let cancel_transfer = match operation {
                Operation::Selecting(selection) => {
                    shared.import_export.retired_read = Some(RetiredSelection {
                        token: selection.token,
                        _reservation: selection.reservation,
                    });
                    None
                }
                Operation::Uploading(pending) => {
                    shared.import_export.cancel_upload(pending, now_ms)
                }
                Operation::ExportPending(pending) => {
                    shared.import_export.cancelled_request =
                        Some(CancelledRequest::ExportRequest {
                            request_id: pending.request_id,
                            started_ms: now_ms,
                        });
                    None
                }
                Operation::ExportReceiving(export) => {
                    shared.import_export.cancelled_request = None;
                    Some(export.transfer_id)
                }
                Operation::Committing(commit) => {
                    shared.import_export.operation = Some(Operation::Committing(commit));
                    return;
                }
                _ => {
                    shared.import_export.cancelled_request = None;
                    None
                }
            };
            shared.import_export.publish();
            cancel_transfer
        };
        if let Some(transfer_id) = cancel_transfer
            && self.send_registered_cancel(transfer_id).is_err()
        {
            self.transport.close();
        }
    }

    pub(crate) fn begin_export_request(&self) {
        let (request_id, epoch, lease) = {
            let mut shared = self.shared.borrow_mut();
            if shared.import_export.operation.is_some() {
                return;
            }
            if shared.import_export.cancelled_request.is_some()
                || !shared.export_available
                || shared.control
                    != cm_core::application::ApplicationControl::ControlledByThisApplication
                || !self.transport.ready()
            {
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Export,
                    cm_ui::BrowserImportExportFailure::Unavailable,
                );
                return;
            }
            let (Some(request_id), epoch, lease) = (
                self.transport.random_uuid(),
                shared.gateway_epoch.clone(),
                shared.lease_generation,
            ) else {
                shared.import_export.publish_failure(
                    cm_ui::BrowserImportExportOperation::Export,
                    cm_ui::BrowserImportExportFailure::ResourceLimit,
                );
                return;
            };
            shared.import_export.operation = Some(Operation::ExportPending(PendingExport {
                request_id: request_id.clone(),
                gateway_epoch: epoch.clone(),
                lease_generation: lease,
                started_ms: self.transport.now_ms(),
            }));
            shared.import_export.publish();
            (request_id, epoch, lease)
        };
        let envelope = CommandEnvelope {
            request_id: request_id.clone(),
            gateway_epoch: epoch,
            lease_generation: DecimalU64(lease),
            session_id: RequiredNullable(None),
            session_generation: RequiredNullable(None),
            expected_revision: RequiredNullable(None),
            idempotency_id: RequiredNullable(None),
            command: CommandDto::ExportSecretFree {},
        };
        self.send_operation_envelope(envelope, cm_ui::BrowserImportExportOperation::Export);
    }

    fn send_operation_envelope(
        &self,
        envelope: CommandEnvelope,
        operation: cm_ui::BrowserImportExportOperation,
    ) {
        let resolving_outcome = matches!(&envelope.command, CommandDto::QueryOutcome { .. });
        let encoded = match cm_web_protocol::serialize_control(&envelope) {
            Ok(encoded) => encoded,
            Err(_) => {
                let mut shared = self.shared.borrow_mut();
                shared.import_export.operation = None;
                shared.import_export.publish_failure(
                    operation,
                    if resolving_outcome {
                        cm_ui::BrowserImportExportFailure::OutcomeUncertain
                    } else {
                        cm_ui::BrowserImportExportFailure::ResourceLimit
                    },
                );
                return;
            }
        };
        if !self.transport.send_text(&encoded) {
            let mut shared = self.shared.borrow_mut();
            shared.import_export.operation = None;
            shared.import_export.publish_failure(
                operation,
                if resolving_outcome {
                    cm_ui::BrowserImportExportFailure::OutcomeUncertain
                } else {
                    cm_ui::BrowserImportExportFailure::Transport
                },
            );
        }
    }

    pub(crate) fn handle_import_upload_ready(
        &self,
        request_id: CanonicalUuid,
        transfer_id: CanonicalUuid,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
    ) -> Result<(), WireAdapterError> {
        let now_ms = self.transport.now_ms();
        let pending = {
            let mut shared = self.shared.borrow_mut();
            let matches = shared.import_export.operation.as_ref().is_some_and(|operation| {
                matches!(operation, Operation::Uploading(pending)
                    if import_upload_ready_matches(
                        pending,
                        &ImportUploadReadyContext {
                            request_id: &request_id,
                            transfer_id: &transfer_id,
                            gateway_epoch: &gateway_epoch,
                            lease_generation,
                            current_gateway_epoch: &shared.gateway_epoch,
                            current_lease_generation: shared.lease_generation,
                            controlled: shared.control == cm_core::application::ApplicationControl::ControlledByThisApplication,
                            now_ms,
                        },
                    ))
            });
            if matches {
                if let Some(Operation::Uploading(pending)) = shared.import_export.operation.as_mut()
                {
                    pending.payload.take()
                } else {
                    None
                }
            } else {
                let cancelled = shared.import_export.cancelled_request.as_ref().is_some_and(
                    |value| matches!(value, CancelledRequest::ImportUpload { request_id: req, transfer_id: transfer, .. }
                        if req == &request_id && transfer == &transfer_id),
                );
                if !cancelled {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::Transport,
                    );
                }
                None
            }
        };
        let Some(payload) = pending else {
            let cancelled = self
                .shared
                .borrow()
                .import_export
                .cancelled_request
                .as_ref()
                .is_some_and(|value| matches!(value, CancelledRequest::ImportUpload { request_id: req, transfer_id: transfer, .. }
                    if req == &request_id && transfer == &transfer_id));
            return if cancelled {
                self.send_import_cancel(request_id, transfer_id, lease_generation)
            } else {
                Err(WireAdapterError::UnknownRequest)
            };
        };
        let permit = TransferPermit {
            transfer_id: transfer_id.clone(),
            kind: TransferKindDto::Import,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::ImportPreview,
            request_id: Some(request_id),
            lease_generation,
            session: None,
        };
        let mut transfers = self.transfers.borrow_mut();
        transfers
            .queue_outbound_owned(self.socket.get(), permit, payload, now_ms)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        loop {
            let record = match transfers.prepare_outbound_record(
                self.socket.get(),
                transfer_id.clone(),
                self.transport.now_ms(),
            ) {
                Ok(record) => record,
                Err(cm_web_protocol::TransferError::NotReady) => break,
                Err(_) => return Err(WireAdapterError::InvalidTransfer),
            };
            if !self
                .transport
                .send_binary(transfers.outbound_record_bytes(&record))
            {
                let _ = transfers.outbound_record_failed(record, self.transport.now_ms());
                return Err(WireAdapterError::InvalidTransfer);
            }
            transfers
                .outbound_record_sent(record, self.transport.now_ms())
                .map_err(|_| WireAdapterError::InvalidTransfer)?;
        }
        Ok(())
    }

    fn send_import_cancel(
        &self,
        request_id: CanonicalUuid,
        transfer_id: CanonicalUuid,
        lease_generation: u64,
    ) -> Result<(), WireAdapterError> {
        let mut transfers = self.transfers.borrow_mut();
        let permit = TransferPermit {
            transfer_id: transfer_id.clone(),
            kind: TransferKindDto::Import,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::ImportPreview,
            request_id: Some(request_id),
            lease_generation,
            session: None,
        };
        transfers
            .register_permit(self.socket.get(), permit, self.transport.now_ms())
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let cancel = transfers
            .prepare_cancel(
                self.socket.get(),
                transfer_id,
                TransferDirection::BrowserToGateway,
            )
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        if !self
            .transport
            .send_binary(transfers.outbound_record_bytes(&cancel))
        {
            let _ = transfers.outbound_record_failed(cancel, self.transport.now_ms());
            return Err(WireAdapterError::InvalidTransfer);
        }
        transfers
            .outbound_record_sent(cancel, self.transport.now_ms())
            .map_err(|_| WireAdapterError::InvalidTransfer)
    }

    fn send_registered_cancel(&self, transfer_id: CanonicalUuid) -> Result<(), WireAdapterError> {
        let mut transfers = self.transfers.borrow_mut();
        let cancel = transfers
            .prepare_cancel(
                self.socket.get(),
                transfer_id,
                TransferDirection::BrowserToGateway,
            )
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        if !self
            .transport
            .send_binary(transfers.outbound_record_bytes(&cancel))
        {
            let _ = transfers.outbound_record_failed(cancel, self.transport.now_ms());
            return Err(WireAdapterError::InvalidTransfer);
        }
        transfers
            .outbound_record_sent(cancel, self.transport.now_ms())
            .map_err(|_| WireAdapterError::InvalidTransfer)
    }

    pub(crate) fn reserve_export_payload(
        &self,
        transfer_id: &CanonicalUuid,
        total_bytes: usize,
    ) -> Result<(), WireAdapterError> {
        if total_bytes > MAX_IMPORT_BYTES {
            return Err(WireAdapterError::InvalidTransfer);
        }
        let mut shared = self.shared.borrow_mut();
        let reservation = shared
            .stream_budget
            .try_reserve(total_bytes)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let Some(Operation::ExportReceiving(export)) = shared.import_export.operation.as_mut()
        else {
            return Err(WireAdapterError::UnknownTransfer);
        };
        if export.transfer_id != *transfer_id || export.reservation.is_some() {
            return Err(WireAdapterError::InvalidTransfer);
        }
        export.reservation = Some(reservation);
        export.total_bytes = total_bytes;
        Ok(())
    }

    pub(crate) fn complete_export_transfer(
        &self,
        transfer: cm_web_protocol::ValidatedCompletedTransfer,
    ) -> Result<(), WireAdapterError> {
        let mut shared = self.shared.borrow_mut();
        let Some(Operation::ExportReceiving(mut export)) = shared.import_export.operation.take()
        else {
            return Err(WireAdapterError::UnknownTransfer);
        };
        if transfer.kind() != TransferKindDto::Export
            || transfer.consumer() != TransferConsumer::Export
            || transfer.transfer_id() != &export.transfer_id
            || transfer.request_id() != Some(&export.request_id)
            || export.gateway_epoch != shared.gateway_epoch
            || export.lease_generation != shared.lease_generation
            || shared.control
                != cm_core::application::ApplicationControl::ControlledByThisApplication
            || transfer.as_bytes().len() != export.total_bytes
            || export.reservation.is_none()
        {
            return Err(WireAdapterError::InvalidTransfer);
        }
        export.payload = Some(transfer);
        shared.import_export.operation = Some(Operation::ExportReady(export));
        shared.import_export.publish();
        Ok(())
    }

    pub(crate) fn with_export_payload(
        &self,
        download: impl FnOnce(&[u8], &str, &str) -> bool,
    ) -> bool {
        let Some(export) = ({
            let mut shared = self.shared.borrow_mut();
            match shared.import_export.operation.take() {
                Some(Operation::ExportReady(export)) => Some(export),
                other => {
                    shared.import_export.operation = other;
                    None
                }
            }
        }) else {
            return false;
        };
        let succeeded = export.payload.as_ref().is_some_and(|payload| {
            download(payload.as_bytes(), &export.filename, &export.content_type)
        });
        let mut shared = self.shared.borrow_mut();
        shared.import_export.operation = None;
        shared.import_export.publish();
        succeeded
    }

    pub(crate) fn handle_import_export_reply(
        &self,
        reply: &ReplyEnvelope,
    ) -> Result<bool, WireAdapterError> {
        reply
            .validate()
            .map_err(|_| WireAdapterError::InvalidControlMessage)?;
        let mut shared = self.shared.borrow_mut();
        if shared
            .import_export
            .take_cancelled_import_reply(&reply.request_id)
        {
            return Ok(true);
        }
        let cancelled_export = shared
            .import_export
            .cancelled_request
            .as_ref()
            .and_then(|value| match value {
                CancelledRequest::ExportRequest { request_id, .. }
                    if request_id == &reply.request_id =>
                {
                    let transfer_id = match reply.result.0.as_ref() {
                        Some(ResultDto::Export { transfer_id, .. }) => Some(transfer_id.clone()),
                        _ => None,
                    };
                    Some(transfer_id)
                }
                _ => None,
            });
        if let Some(transfer_id) = cancelled_export {
            shared.import_export.cancelled_request = None;
            if let Some(transfer_id) = transfer_id {
                if reply.gateway_epoch != shared.gateway_epoch
                    || reply.lease_generation.0 != shared.lease_generation
                {
                    return Ok(true);
                }
                let permit = TransferPermit {
                    transfer_id: transfer_id.clone(),
                    kind: TransferKindDto::Export,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::Export,
                    request_id: Some(reply.request_id.clone()),
                    lease_generation: reply.lease_generation.0,
                    session: None,
                };
                self.transfers
                    .borrow_mut()
                    .register_permit(self.socket.get(), permit, self.transport.now_ms())
                    .map_err(|_| WireAdapterError::InvalidTransfer)?;
                drop(shared);
                self.send_registered_cancel(transfer_id)?;
                return Ok(true);
            }
            return Ok(true);
        }
        let operation = shared
            .import_export
            .take_operation_for_reply(&reply.request_id);
        match operation {
            Some(Operation::Uploading(pending)) if pending.request_id == reply.request_id => {
                if reply.gateway_epoch != pending.gateway_epoch
                    || reply.lease_generation.0 != pending.lease_generation
                    || shared.gateway_epoch != pending.gateway_epoch
                    || shared.lease_generation != pending.lease_generation
                {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::NotController,
                    );
                    return Ok(true);
                }
                if let Some(error) = reply.error.0.as_ref() {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        map_failure(error.code),
                    );
                    return Ok(true);
                }
                let Some(ResultDto::ImportPreview { value }) = reply.result.0.as_ref() else {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::OperationFailed,
                    );
                    return Ok(true);
                };
                if !pending.upload_acked || pending.base_revision.0 != value.revision.0 {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::RevisionConflict,
                    );
                    return Ok(true);
                }
                let (wire_preview_id, preview) = import_preview_from_wire(value.clone());
                shared.import_export.operation = Some(Operation::Preview(PreviewSlot {
                    request_id: pending.request_id,
                    wire_preview_id,
                    preview,
                    filename: pending.filename,
                    base_revision: pending.base_revision,
                    gateway_epoch: pending.gateway_epoch,
                    lease_generation: pending.lease_generation,
                    started_ms: self.transport.now_ms(),
                }));
                shared.import_export.publish();
                Ok(true)
            }
            Some(Operation::ExportPending(pending)) if pending.request_id == reply.request_id => {
                if reply.gateway_epoch != pending.gateway_epoch
                    || reply.lease_generation.0 != pending.lease_generation
                    || shared.gateway_epoch != pending.gateway_epoch
                    || shared.lease_generation != pending.lease_generation
                {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Export,
                        cm_ui::BrowserImportExportFailure::NotController,
                    );
                    return Ok(true);
                }
                if let Some(error) = reply.error.0.as_ref() {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Export,
                        map_failure(error.code),
                    );
                    return Ok(true);
                }
                let Some(ResultDto::Export {
                    filename,
                    content_type,
                    transfer_id,
                }) = reply.result.0.as_ref()
                else {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Export,
                        cm_ui::BrowserImportExportFailure::OperationFailed,
                    );
                    return Ok(true);
                };
                if !valid_basename(filename) || content_type != "application/json" {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Export,
                        cm_ui::BrowserImportExportFailure::OperationFailed,
                    );
                    return Ok(true);
                }
                let permit = TransferPermit {
                    transfer_id: transfer_id.clone(),
                    kind: TransferKindDto::Export,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::Export,
                    request_id: Some(pending.request_id.clone()),
                    lease_generation: pending.lease_generation,
                    session: None,
                };
                self.transfers
                    .borrow_mut()
                    .register_permit(self.socket.get(), permit, self.transport.now_ms())
                    .map_err(|_| WireAdapterError::InvalidTransfer)?;
                shared.import_export.operation = Some(Operation::ExportReceiving(ExportSlot {
                    request_id: pending.request_id,
                    transfer_id: transfer_id.clone(),
                    filename: filename.clone(),
                    content_type: content_type.clone(),
                    total_bytes: 0,
                    gateway_epoch: pending.gateway_epoch,
                    lease_generation: pending.lease_generation,
                    started_ms: self.transport.now_ms(),
                    reservation: None,
                    payload: None,
                }));
                shared.import_export.publish();
                Ok(true)
            }
            Some(Operation::Committing(commit)) if commit.request_id == reply.request_id => {
                if reply.gateway_epoch != commit.preview.gateway_epoch
                    || reply.lease_generation.0 != commit.preview.lease_generation
                    || shared.gateway_epoch != commit.preview.gateway_epoch
                {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::OutcomeUncertain,
                    );
                    return Ok(true);
                }
                if let Some(error) = reply.error.0.as_ref() {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        import_commit_error_failure(error.code),
                    );
                    return Ok(true);
                }
                let Some(ResultDto::MutationCommitted { revision, result }) =
                    reply.result.0.as_ref()
                else {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::OutcomeUncertain,
                    );
                    return Ok(true);
                };
                let MutationResultDto::ImportCommitted { value } = result else {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::OutcomeUncertain,
                    );
                    return Ok(true);
                };
                if revision.0 > shared.workspace_revision.0 {
                    shared.workspace_revision = WorkspaceRevision(revision.0);
                }
                if let Some(observer) = shared.import_export.observer.as_ref() {
                    observer.changed(cm_ui::BrowserImportExportUiState::ImportCommitted {
                        filename: commit.preview.filename,
                        preview: commit.preview.preview,
                        secrets_imported: value.secrets_imported,
                        new_revision: revision.0,
                    });
                }
                Ok(true)
            }
            Some(Operation::ResolvingCommitOutcome(query))
                if query.request_id == reply.request_id =>
            {
                if reply.gateway_epoch != query.gateway_epoch
                    || reply.lease_generation.0 != query.lease_generation
                    || shared.gateway_epoch != query.gateway_epoch
                {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::OutcomeUncertain,
                    );
                    return Ok(true);
                }
                if reply.error.0.is_some() {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::OutcomeUncertain,
                    );
                    return Ok(true);
                }
                let Some(ResultDto::MutationOutcome { value }) = reply.result.0.as_ref() else {
                    shared.import_export.publish_failure(
                        cm_ui::BrowserImportExportOperation::Import,
                        cm_ui::BrowserImportExportFailure::OutcomeUncertain,
                    );
                    return Ok(true);
                };
                match classify_import_commit_outcome(value) {
                    ImportCommitOutcome::Committed {
                        revision,
                        secrets_imported,
                    } => {
                        if revision > shared.workspace_revision.0 {
                            shared.workspace_revision = WorkspaceRevision(revision);
                        }
                        if let Some(observer) = shared.import_export.observer.as_ref() {
                            observer.changed(cm_ui::BrowserImportExportUiState::ImportCommitted {
                                filename: query.commit.preview.filename,
                                preview: query.commit.preview.preview,
                                secrets_imported,
                                new_revision: revision,
                            });
                        }
                    }
                    ImportCommitOutcome::Failed {
                        current_revision,
                        code,
                    } => {
                        if current_revision > shared.workspace_revision.0 {
                            shared.workspace_revision = WorkspaceRevision(current_revision);
                        }
                        shared.import_export.publish_failure(
                            cm_ui::BrowserImportExportOperation::Import,
                            import_commit_error_failure(code),
                        );
                    }
                    ImportCommitOutcome::InProgress => {
                        shared.import_export.publish_failure(
                            cm_ui::BrowserImportExportOperation::Import,
                            cm_ui::BrowserImportExportFailure::OutcomeUncertain,
                        );
                    }
                    ImportCommitOutcome::Unknown { current_revision } => {
                        if current_revision > shared.workspace_revision.0 {
                            shared.workspace_revision = WorkspaceRevision(current_revision);
                        }
                        shared.import_export.publish_failure(
                            cm_ui::BrowserImportExportOperation::Import,
                            cm_ui::BrowserImportExportFailure::OutcomeUncertain,
                        );
                    }
                    ImportCommitOutcome::Invalid => {
                        shared.import_export.publish_failure(
                            cm_ui::BrowserImportExportOperation::Import,
                            cm_ui::BrowserImportExportFailure::OutcomeUncertain,
                        );
                    }
                }
                Ok(true)
            }
            Some(other) => {
                shared.import_export.operation = Some(other);
                Ok(false)
            }
            None => Ok(false),
        }
    }

    pub(crate) fn import_upload_acked(
        &self,
        transfer_id: &CanonicalUuid,
    ) -> Result<(), WireAdapterError> {
        let mut shared = self.shared.borrow_mut();
        let Some(Operation::Uploading(pending)) = shared.import_export.operation.as_mut() else {
            return Err(WireAdapterError::UnknownTransfer);
        };
        if &pending.transfer_id != transfer_id {
            return Err(WireAdapterError::InvalidTransfer);
        }
        pending.upload_acked = true;
        pending.payload = None;
        shared.import_export.publish();
        Ok(())
    }

    pub(crate) fn expire_import_export(&self, now_ms: u64) {
        let query = {
            let mut shared = self.shared.borrow_mut();
            let query_requested = shared.import_export.query_commit_now
                || matches!(
                    shared.import_export.operation.as_ref(),
                    Some(Operation::Committing(commit))
                        if now_ms.saturating_sub(commit.started_ms) >= PREVIEW_TTL_MS
                );
            let query_allowed = !shared.closed
                && shared.control
                    == cm_core::application::ApplicationControl::ControlledByThisApplication;
            if query_requested && query_allowed {
                if let Some(request_id) = self.transport.random_uuid() {
                    let gateway_epoch = shared.gateway_epoch.clone();
                    let lease_generation = shared.lease_generation;
                    shared
                        .import_export
                        .begin_commit_outcome_query(
                            now_ms,
                            request_id,
                            gateway_epoch,
                            lease_generation,
                        )
                } else {
                    None
                }
            } else if query_requested {
                // The old authority is fenced while reconnecting. Keep the
                // commit and its query flag until fresh authenticated control
                // is installed; never send its outcome query on the lost
                // socket or under a read-only lease.
                None
            } else {
                shared.import_export.expired(now_ms);
                None
            }
        };
        if let Some(envelope) = query {
            self.send_operation_envelope(envelope, cm_ui::BrowserImportExportOperation::Import);
        }
    }

    pub(crate) fn clear_import_export(&self) {
        self.shared.borrow_mut().import_export.clear();
    }
}

fn valid_basename(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value != "."
        && value != ".."
        && !value
            .chars()
            .any(|character| matches!(character, '/' | '\\' | '\0'))
        && !value.chars().any(char::is_control)
}

struct ImportUploadReadyContext<'a> {
    request_id: &'a CanonicalUuid,
    transfer_id: &'a CanonicalUuid,
    gateway_epoch: &'a CanonicalUuid,
    lease_generation: u64,
    current_gateway_epoch: &'a CanonicalUuid,
    current_lease_generation: u64,
    controlled: bool,
    now_ms: u64,
}

fn import_upload_ready_matches(
    pending: &PendingImport,
    context: &ImportUploadReadyContext<'_>,
) -> bool {
    pending.request_id == *context.request_id
        && pending.transfer_id == *context.transfer_id
        && pending.gateway_epoch == *context.gateway_epoch
        && pending.lease_generation == context.lease_generation
        && context.current_gateway_epoch == context.gateway_epoch
        && context.current_lease_generation == context.lease_generation
        && context.controlled
        && context.now_ms.saturating_sub(pending.started_ms) < TRANSFER_TTL_MS
}

fn queued_import_cancel_transfer(pending: &PendingImport) -> Option<CanonicalUuid> {
    (pending.payload.is_none() && !pending.upload_acked).then(|| pending.transfer_id.clone())
}

fn map_failure(code: cm_web_protocol::WireErrorCode) -> cm_ui::BrowserImportExportFailure {
    match code {
        cm_web_protocol::WireErrorCode::LeaseRevoked
        | cm_web_protocol::WireErrorCode::Unauthenticated => {
            cm_ui::BrowserImportExportFailure::NotController
        }
        cm_web_protocol::WireErrorCode::RevisionConflict => {
            cm_ui::BrowserImportExportFailure::RevisionConflict
        }
        cm_web_protocol::WireErrorCode::PreviewExpired => {
            cm_ui::BrowserImportExportFailure::PreviewExpired
        }
        cm_web_protocol::WireErrorCode::ImportTooLarge => {
            cm_ui::BrowserImportExportFailure::TooLarge
        }
        cm_web_protocol::WireErrorCode::ImportInvalid => {
            cm_ui::BrowserImportExportFailure::InvalidFile
        }
        cm_web_protocol::WireErrorCode::CapabilityUnavailable => {
            cm_ui::BrowserImportExportFailure::Unavailable
        }
        cm_web_protocol::WireErrorCode::ResourceLimit
        | cm_web_protocol::WireErrorCode::QueueFull => {
            cm_ui::BrowserImportExportFailure::ResourceLimit
        }
        _ => cm_ui::BrowserImportExportFailure::OperationFailed,
    }
}

pub(super) fn import_preview_from_wire(
    value: WireImportPreview,
) -> (CanonicalUuid, ImportPreviewDto) {
    let warnings = value
        .warnings
        .into_iter()
        .map(|warning: WireImportWarning| ImportWarningDto {
            code: match warning.code {
                ImportWarningCodeDto::UnsupportedCredential => {
                    cm_core::application::ImportWarningCode::UnsupportedCredential
                }
                ImportWarningCodeDto::InvalidEntry => {
                    cm_core::application::ImportWarningCode::InvalidEntry
                }
                ImportWarningCodeDto::DuplicateEntry => {
                    cm_core::application::ImportWarningCode::DuplicateEntry
                }
            },
            count: warning.count,
        })
        .collect();
    let preview = ImportPreviewDto {
        preview_id: PreviewId(1),
        revision: value.revision.0,
        format: cm_core::application::ImportFormat::ConManJson,
        profile_counts: cm_core::application::ImportCounts {
            connections: value.profile_counts.connections,
            groups: value.profile_counts.groups,
            credentials: value.profile_counts.credentials,
            credential_folders: value.profile_counts.credential_folders,
        },
        warnings,
        contains_secrets: value.contains_secrets,
    };
    (value.preview_id, preview)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(value: &str) -> CanonicalUuid {
        serde_json::from_str(&format!("\"{value}\"")).unwrap()
    }

    fn commit_slot(started_ms: u64) -> CommitSlot {
        CommitSlot {
            request_id: uuid("00000000-0000-4000-8000-000000000011"),
            idempotency_id: uuid("00000000-0000-4000-8000-000000000012"),
            preview: PreviewSlot {
                request_id: uuid("00000000-0000-4000-8000-000000000010"),
                wire_preview_id: uuid("00000000-0000-4000-8000-000000000013"),
                preview: ImportPreviewDto {
                    preview_id: PreviewId(1),
                    revision: 9,
                    format: cm_core::application::ImportFormat::ConManJson,
                    profile_counts: cm_core::application::ImportCounts {
                        connections: 1,
                        groups: 0,
                        credentials: 0,
                        credential_folders: 0,
                    },
                    warnings: Vec::new(),
                    contains_secrets: false,
                },
                filename: "backup.json".to_owned(),
                base_revision: WorkspaceRevision(9),
                gateway_epoch: uuid("00000000-0000-4000-8000-000000000001"),
                lease_generation: 4,
                started_ms,
            },
            expected_revision: WorkspaceRevision(9),
            started_ms,
        }
    }

    #[test]
    fn timed_out_commit_queries_exact_idempotency_key_once_and_expires_boundedly() {
        let query_request = uuid("00000000-0000-4000-8000-000000000014");
        let mut state = ImportExportState {
            operation: Some(Operation::Committing(commit_slot(100))),
            ..ImportExportState::default()
        };

        assert!(
            state
                .begin_commit_outcome_query(
                    100 + PREVIEW_TTL_MS - 1,
                    query_request.clone(),
                    uuid("00000000-0000-4000-8000-000000000001"),
                    5,
                )
                .is_none()
        );
        let envelope = state
            .begin_commit_outcome_query(
                100 + PREVIEW_TTL_MS,
                query_request.clone(),
                uuid("00000000-0000-4000-8000-000000000001"),
                5,
            )
            .expect("commit timeout should issue an outcome query");
        assert_eq!(envelope.request_id, query_request);
        assert_eq!(
            envelope.gateway_epoch,
            uuid("00000000-0000-4000-8000-000000000001")
        );
        assert_eq!(envelope.lease_generation, DecimalU64(5));
        assert!(envelope.expected_revision.0.is_none());
        assert!(envelope.idempotency_id.0.is_none());
        assert!(matches!(
            &envelope.command,
            CommandDto::QueryOutcome { idempotency_id }
                if idempotency_id == &uuid("00000000-0000-4000-8000-000000000012")
        ));
        envelope.validate().unwrap();
        assert!(matches!(
            state.operation.as_ref(),
            Some(Operation::ResolvingCommitOutcome(query))
                if query.request_id == query_request
                    && query.gateway_epoch == uuid("00000000-0000-4000-8000-000000000001")
                    && query.lease_generation == 5
                    && query.commit.idempotency_id == uuid("00000000-0000-4000-8000-000000000012")
        ));

        assert!(!state.expired(100 + PREVIEW_TTL_MS + TRANSFER_TTL_MS - 1));
        assert!(state.expired(100 + PREVIEW_TTL_MS + TRANSFER_TTL_MS));
        assert!(!state.has_pending_operation());
    }

    #[test]
    fn late_commit_and_duplicate_query_replies_cannot_consume_new_operations() {
        let old_commit = uuid("00000000-0000-4000-8000-000000000011");
        let query_request = uuid("00000000-0000-4000-8000-000000000014");
        let new_request = uuid("00000000-0000-4000-8000-000000000015");
        let mut state = ImportExportState {
            operation: Some(Operation::Committing(commit_slot(100))),
            ..ImportExportState::default()
        };
        state
            .begin_commit_outcome_query(
                100 + PREVIEW_TTL_MS,
                query_request.clone(),
                uuid("00000000-0000-4000-8000-000000000001"),
                5,
            )
            .unwrap();

        assert!(state.take_operation_for_reply(&old_commit).is_none());
        assert!(matches!(
            state.operation.as_ref(),
            Some(Operation::ResolvingCommitOutcome(query)) if query.request_id == query_request
        ));
        assert!(matches!(
            state.take_operation_for_reply(&query_request),
            Some(Operation::ResolvingCommitOutcome(_))
        ));
        state.operation = Some(Operation::ExportPending(PendingExport {
            request_id: new_request.clone(),
            gateway_epoch: uuid("00000000-0000-4000-8000-000000000001"),
            lease_generation: 4,
            started_ms: 200,
        }));

        assert!(state.take_operation_for_reply(&query_request).is_none());
        assert!(matches!(
            state.operation.as_ref(),
            Some(Operation::ExportPending(pending)) if pending.request_id == new_request
        ));
    }

    #[test]
    fn committed_outcome_correlation_is_consumed_once() {
        let query_request = uuid("00000000-0000-4000-8000-000000000014");
        let mut state = ImportExportState {
            operation: Some(Operation::Committing(commit_slot(100))),
            ..ImportExportState::default()
        };
        state
            .begin_commit_outcome_query(
                100 + PREVIEW_TTL_MS,
                query_request.clone(),
                uuid("00000000-0000-4000-8000-000000000001"),
                5,
            )
            .unwrap();
        let committed: cm_web_protocol::MutationOutcomeDto = serde_json::from_str(
            r#"{"type":"committed","revision":"10","result":{"type":"import_committed","value":{"counts":{"connections":1,"groups":0,"credentials":0,"credential_folders":0},"secrets_imported":2}}}"#,
        )
        .unwrap();
        let mut applied_commit_count = 0;
        if matches!(
            state.take_operation_for_reply(&query_request),
            Some(Operation::ResolvingCommitOutcome(_))
        ) && matches!(
            classify_import_commit_outcome(&committed),
            ImportCommitOutcome::Committed { .. }
        ) {
            applied_commit_count += 1;
        }
        assert!(state.take_operation_for_reply(&query_request).is_none());
        assert_eq!(applied_commit_count, 1);
    }

    #[test]
    fn outcome_classification_reports_commit_once_and_never_calls_uncertain_outcomes_failed() {
        let committed: cm_web_protocol::MutationOutcomeDto = serde_json::from_str(
            r#"{"type":"committed","revision":"10","result":{"type":"import_committed","value":{"counts":{"connections":1,"groups":0,"credentials":0,"credential_folders":0},"secrets_imported":2}}}"#,
        )
        .unwrap();
        assert_eq!(
            classify_import_commit_outcome(&committed),
            ImportCommitOutcome::Committed {
                revision: 10,
                secrets_imported: 2
            }
        );

        let in_progress: cm_web_protocol::MutationOutcomeDto =
            serde_json::from_str(r#"{"type":"in_progress"}"#).unwrap();
        let failed: cm_web_protocol::MutationOutcomeDto = serde_json::from_str(
            r#"{"type":"failed","current_revision":"9","error":{"code":"validation_failed","message":"invalid import","retry":"never","details":null}}"#,
        )
        .unwrap();
        let reconciliation_required: cm_web_protocol::MutationOutcomeDto = serde_json::from_str(
            r#"{"type":"failed","current_revision":"10","error":{"code":"secret_compensation_failed","message":"opaque backend detail","retry":"never","details":{"type":"partial_requires_reconcile","metadata_committed":true,"current_revision":"10","affected":[],"affected_total":0,"affected_truncated":false}}}"#,
        )
        .unwrap();
        let unknown: cm_web_protocol::MutationOutcomeDto = serde_json::from_str(
            r#"{"type":"unknown","current_revision":"10","reason":"not_retained"}"#,
        )
        .unwrap();
        let unexpected_result: cm_web_protocol::MutationOutcomeDto = serde_json::from_str(
            r#"{"type":"committed","revision":"10","result":{"type":"deleted"}}"#,
        )
        .unwrap();
        assert_eq!(
            classify_import_commit_outcome(&in_progress),
            ImportCommitOutcome::InProgress
        );
        assert_eq!(
            classify_import_commit_outcome(&failed),
            ImportCommitOutcome::Failed {
                current_revision: 9,
                code: cm_web_protocol::WireErrorCode::ValidationFailed,
            }
        );
        assert_eq!(
            classify_import_commit_outcome(&reconciliation_required),
            ImportCommitOutcome::Failed {
                current_revision: 10,
                code: cm_web_protocol::WireErrorCode::SecretCompensationFailed,
            }
        );
        assert_eq!(
            import_commit_error_failure(cm_web_protocol::WireErrorCode::SecretCompensationFailed),
            cm_ui::BrowserImportExportFailure::NeedsReconcile
        );
        assert_eq!(
            classify_import_commit_outcome(&unknown),
            ImportCommitOutcome::Unknown {
                current_revision: 10
            }
        );
        assert_eq!(
            classify_import_commit_outcome(&unexpected_result),
            ImportCommitOutcome::Invalid
        );
        assert_eq!(
            import_commit_error_failure(cm_web_protocol::WireErrorCode::OutcomeUnknown),
            cm_ui::BrowserImportExportFailure::OutcomeUncertain
        );
        for outcome in [&in_progress, &unknown, &unexpected_result] {
            assert!(!matches!(
                classify_import_commit_outcome(outcome),
                ImportCommitOutcome::Committed { .. } | ImportCommitOutcome::Failed { .. }
            ));
        }
        assert_eq!(
            import_commit_error_failure(cm_web_protocol::WireErrorCode::ValidationFailed),
            cm_ui::BrowserImportExportFailure::OperationFailed
        );
    }

    #[test]
    fn commit_error_mapping_matches_all_wire_retry_classifications() {
        use cm_web_protocol::WireErrorCode as E;

        let codes = [
            E::InvalidRequest,
            E::UnsupportedSchema,
            E::BuildMismatch,
            E::AuthFailed,
            E::Unauthenticated,
            E::OriginDenied,
            E::CsrfDenied,
            E::TicketInvalid,
            E::RateLimited,
            E::LeaseRevoked,
            E::StaleEpoch,
            E::StaleSession,
            E::RevisionConflict,
            E::DuplicateOperationMismatch,
            E::OperationCacheFull,
            E::OutcomeUnknown,
            E::NotFound,
            E::ValidationFailed,
            E::PolicyDenied,
            E::CapabilityUnavailable,
            E::PersistenceFailed,
            E::SecretStoreUnavailable,
            E::SecretWriteFailed,
            E::SecretCompensationFailed,
            E::ImportTooLarge,
            E::ImportInvalid,
            E::PreviewExpired,
            E::QueueFull,
            E::ResourceLimit,
            E::ChallengeExpired,
            E::ChallengeAlreadyAnswered,
            E::SessionFailed,
            E::ServiceStopping,
            E::TransportLost,
            E::RevisionExhausted,
            E::InternalContractError,
            E::InternalError,
        ];

        for code in codes {
            let expected = match code {
                E::SecretCompensationFailed => cm_ui::BrowserImportExportFailure::NeedsReconcile,
                E::OutcomeUnknown | E::InternalContractError | E::InternalError => {
                    cm_ui::BrowserImportExportFailure::OutcomeUncertain
                }
                _ if code.retry_hint() == cm_web_protocol::RetryHint::QueryOutcome => {
                    cm_ui::BrowserImportExportFailure::OutcomeUncertain
                }
                _ => map_failure(code),
            };
            assert_eq!(import_commit_error_failure(code), expected, "{code:?}");
        }
        assert_eq!(
            import_commit_error_failure(E::TransportLost),
            cm_ui::BrowserImportExportFailure::OutcomeUncertain
        );
        assert_eq!(
            import_commit_error_failure(E::OutcomeUnknown),
            cm_ui::BrowserImportExportFailure::OutcomeUncertain
        );
        assert_eq!(
            import_commit_error_failure(E::SecretCompensationFailed),
            cm_ui::BrowserImportExportFailure::NeedsReconcile
        );
    }

    #[test]
    fn control_and_workspace_changes_preserve_only_commit_outcome_correlation() {
        let mut state = ImportExportState {
            operation: Some(Operation::Committing(commit_slot(0))),
            ..ImportExportState::default()
        };
        state.preserve_commit_after_control_change();
        assert!(matches!(
            state.operation.as_ref(),
            Some(Operation::Committing(_))
        ));

        state.invalidate_workspace_data();
        assert!(matches!(
            state.operation.as_ref(),
            Some(Operation::Committing(_))
        ));

        state.operation = Some(Operation::Preview(PreviewSlot {
            request_id: uuid("00000000-0000-4000-8000-000000000010"),
            wire_preview_id: uuid("00000000-0000-4000-8000-000000000013"),
            preview: commit_slot(0).preview.preview,
            filename: "backup.json".to_owned(),
            base_revision: WorkspaceRevision(9),
            gateway_epoch: uuid("00000000-0000-4000-8000-000000000001"),
            lease_generation: 4,
            started_ms: 0,
        }));
        state.preserve_commit_after_control_change();
        assert!(!state.has_pending_operation());
    }

    #[test]
    fn clear_retires_picker_budget_until_its_callback_settles() {
        assert!(!ImportExportState::default().has_pending_operation());
        let budget = cm_core::StreamStagingBudget::with_limit(1);
        let token: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let mut state = ImportExportState {
            operation: Some(Operation::Selecting(SelectingImport {
                token: token.clone(),
                base_revision: WorkspaceRevision(1),
                gateway_epoch: serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"")
                    .unwrap(),
                lease_generation: 1,
                started_ms: 5,
                reservation: budget.try_reserve(1).unwrap(),
            })),
            ..ImportExportState::default()
        };
        assert!(state.has_pending_operation());
        assert_eq!(budget.used_bytes(), 1);
        state.clear();
        assert!(!state.has_pending_operation());
        assert!(state.retired_read.is_some());
        assert_eq!(budget.used_bytes(), 1);
        state.release_retired_read(&token);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn stale_picker_callback_does_not_consume_a_new_selection() {
        let uuid =
            |value: &str| serde_json::from_str::<CanonicalUuid>(&format!("\"{value}\"")).unwrap();
        let old_token = uuid("00000000-0000-4000-8000-000000000009");
        let new_token = uuid("00000000-0000-4000-8000-000000000010");
        let budget = cm_core::StreamStagingBudget::with_limit(2);
        let mut state = ImportExportState {
            operation: Some(Operation::Selecting(SelectingImport {
                token: new_token.clone(),
                base_revision: WorkspaceRevision(2),
                gateway_epoch: uuid("00000000-0000-4000-8000-000000000001"),
                lease_generation: 2,
                started_ms: 2,
                reservation: budget.try_reserve(1).unwrap(),
            })),
            retired_read: Some(RetiredSelection {
                token: old_token.clone(),
                _reservation: budget.try_reserve(1).unwrap(),
            }),
            ..ImportExportState::default()
        };

        assert!(state.take_matching_selection(&old_token).is_none());
        assert!(matches!(
            state.operation.as_ref(),
            Some(Operation::Selecting(value)) if value.token == new_token
        ));
        state.release_retired_read(&old_token);
        assert_eq!(budget.used_bytes(), 1);
        assert!(state.take_matching_selection(&new_token).is_some());
        // Taking the new selection models its file-read callback settling; the
        // local selection (and its reservation) is dropped at this statement.
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn import_bound_is_exactly_sixteen_mib() {
        assert_eq!(MAX_IMPORT_BYTES, 16 * 1024 * 1024);
    }

    #[test]
    fn import_basename_rejects_paths_and_control_characters() {
        assert!(valid_basename("workspace.json"));
        assert!(!valid_basename("../workspace.json"));
        assert!(!valid_basename("C:\\workspace.json"));
        assert!(!valid_basename("workspace\n.json"));
    }

    #[test]
    fn preview_mapping_preserves_wire_identity_and_all_safe_metadata() {
        let wire: WireImportPreview = serde_json::from_str(
            r#"{
                "preview_id":"00000000-0000-4000-8000-000000000001",
                "revision":"17",
                "format":"con_man_json",
                "profile_counts":{"connections":2,"groups":3,"credentials":4,"credential_folders":5},
                "warnings":[
                    {"code":"invalid_entry","count":6},
                    {"code":"duplicate_entry","count":7}
                ],
                "contains_secrets":true
            }"#,
        )
        .unwrap();
        let (wire_id, preview) = import_preview_from_wire(wire);
        assert_eq!(
            wire_id.0.to_string(),
            "00000000-0000-4000-8000-000000000001"
        );
        assert_eq!(preview.preview_id, PreviewId(1));
        assert_eq!(preview.revision, 17);
        assert_eq!(preview.profile_counts.connections, 2);
        assert_eq!(preview.profile_counts.groups, 3);
        assert_eq!(preview.profile_counts.credentials, 4);
        assert_eq!(preview.profile_counts.credential_folders, 5);
        assert_eq!(preview.warnings.len(), 2);
        assert_eq!(preview.warnings[0].count, 6);
        assert_eq!(preview.warnings[1].count, 7);
        assert!(preview.contains_secrets);
    }

    #[test]
    fn import_upload_ready_requires_exact_correlation_and_live_authority() {
        let uuid =
            |value: &str| serde_json::from_str::<CanonicalUuid>(&format!("\"{value}\"")).unwrap();
        let request_id = uuid("00000000-0000-4000-8000-000000000001");
        let transfer_id = uuid("00000000-0000-4000-8000-000000000002");
        let epoch = uuid("00000000-0000-4000-8000-000000000003");
        let other = uuid("00000000-0000-4000-8000-000000000004");
        let pending = PendingImport {
            request_id: request_id.clone(),
            transfer_id: transfer_id.clone(),
            filename: "backup.json".to_owned(),
            base_revision: WorkspaceRevision(9),
            gateway_epoch: epoch.clone(),
            lease_generation: 12,
            started_ms: 100,
            payload: None,
            upload_acked: false,
        };
        macro_rules! context {
            ($request:expr, $transfer:expr, $reply_epoch:expr, $lease:expr, $current_epoch:expr, $current_lease:expr, $controlled:expr, $now_ms:expr) => {
                ImportUploadReadyContext {
                    request_id: $request,
                    transfer_id: $transfer,
                    gateway_epoch: $reply_epoch,
                    lease_generation: $lease,
                    current_gateway_epoch: $current_epoch,
                    current_lease_generation: $current_lease,
                    controlled: $controlled,
                    now_ms: $now_ms,
                }
            };
        }

        assert!(import_upload_ready_matches(
            &pending,
            &context!(&request_id, &transfer_id, &epoch, 12, &epoch, 12, true, 101)
        ));
        assert!(!import_upload_ready_matches(
            &pending,
            &context!(&other, &transfer_id, &epoch, 12, &epoch, 12, true, 101)
        ));
        assert!(!import_upload_ready_matches(
            &pending,
            &context!(&request_id, &other, &epoch, 12, &epoch, 12, true, 101)
        ));
        assert!(!import_upload_ready_matches(
            &pending,
            &context!(&request_id, &transfer_id, &other, 12, &epoch, 12, true, 101)
        ));
        assert!(!import_upload_ready_matches(
            &pending,
            &context!(&request_id, &transfer_id, &epoch, 11, &epoch, 12, true, 101)
        ));
        assert!(!import_upload_ready_matches(
            &pending,
            &context!(&request_id, &transfer_id, &epoch, 12, &other, 12, true, 101)
        ));
        assert!(!import_upload_ready_matches(
            &pending,
            &context!(&request_id, &transfer_id, &epoch, 12, &epoch, 13, true, 101)
        ));
        assert!(!import_upload_ready_matches(
            &pending,
            &context!(
                &request_id,
                &transfer_id,
                &epoch,
                12,
                &epoch,
                12,
                false,
                101
            )
        ));
        assert!(!import_upload_ready_matches(
            &pending,
            &context!(
                &request_id,
                &transfer_id,
                &epoch,
                12,
                &epoch,
                12,
                true,
                100 + TRANSFER_TTL_MS
            )
        ));
    }

    #[test]
    fn export_request_expiry_releases_the_single_operation_slot() {
        let mut state = ImportExportState {
            operation: Some(Operation::ExportPending(PendingExport {
                request_id: serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"")
                    .unwrap(),
                gateway_epoch: serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"")
                    .unwrap(),
                lease_generation: 3,
                started_ms: 50,
            })),
            ..ImportExportState::default()
        };
        assert!(!state.expired(49 + TRANSFER_TTL_MS));
        assert!(state.has_pending_operation());
        assert!(state.expired(50 + TRANSFER_TTL_MS));
        assert!(!state.has_pending_operation());
        assert!(!state.expired(51 + TRANSFER_TTL_MS));
    }

    #[test]
    fn picker_timeout_keeps_budget_charged_until_read_callback_arrives() {
        let token: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let budget = cm_core::StreamStagingBudget::with_limit(1);
        let mut state = ImportExportState {
            operation: Some(Operation::Selecting(SelectingImport {
                token: token.clone(),
                base_revision: WorkspaceRevision(1),
                gateway_epoch: serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"")
                    .unwrap(),
                lease_generation: 1,
                started_ms: 0,
                reservation: budget.try_reserve(1).unwrap(),
            })),
            ..ImportExportState::default()
        };

        assert!(state.expired(TRANSFER_TTL_MS));
        assert!(!state.has_pending_operation());
        assert_eq!(budget.used_bytes(), 1);
        assert!(state.retired_read.is_some());
        state.release_retired_read(&token);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn queued_upload_cancel_targets_its_registered_transfer() {
        let uuid =
            |value: &str| serde_json::from_str::<CanonicalUuid>(&format!("\"{value}\"")).unwrap();
        let transfer_id = uuid("00000000-0000-4000-8000-000000000002");
        let request_id = uuid("00000000-0000-4000-8000-000000000003");
        let pending = PendingImport {
            request_id: request_id.clone(),
            transfer_id: transfer_id.clone(),
            filename: "backup.json".to_owned(),
            base_revision: WorkspaceRevision(1),
            gateway_epoch: uuid("00000000-0000-4000-8000-000000000001"),
            lease_generation: 4,
            started_ms: 5,
            payload: None,
            upload_acked: false,
        };
        let mut state = ImportExportState {
            operation: Some(Operation::Uploading(pending)),
            ..ImportExportState::default()
        };
        let Some(Operation::Uploading(pending)) = state.operation.take() else {
            unreachable!();
        };
        let cancel_transfer = state.cancel_upload(pending, 10);
        assert_eq!(cancel_transfer, Some(transfer_id.clone()));
        assert!(
            matches!(state.cancelled_request, Some(CancelledRequest::ImportUpload { request_id: ref req, transfer_id: ref id, .. }) if req == &request_id && id == &transfer_id)
        );
    }

    #[test]
    fn post_ack_cancel_is_local_and_late_reply_cannot_consume_new_operation() {
        let uuid =
            |value: &str| serde_json::from_str::<CanonicalUuid>(&format!("\"{value}\"")).unwrap();
        let old_request = uuid("00000000-0000-4000-8000-000000000003");
        let new_request = uuid("00000000-0000-4000-8000-000000000004");
        let transfer_id = uuid("00000000-0000-4000-8000-000000000002");
        let mut state = ImportExportState {
            operation: Some(Operation::Uploading(PendingImport {
                request_id: old_request.clone(),
                transfer_id,
                filename: "backup.json".to_owned(),
                base_revision: WorkspaceRevision(1),
                gateway_epoch: uuid("00000000-0000-4000-8000-000000000001"),
                lease_generation: 4,
                started_ms: 5,
                payload: None,
                upload_acked: true,
            })),
            ..ImportExportState::default()
        };
        let Some(Operation::Uploading(pending)) = state.operation.take() else {
            unreachable!();
        };

        assert_eq!(state.cancel_upload(pending, 10), None);
        assert!(state.take_cancelled_import_reply(&old_request));
        state.operation = Some(Operation::ExportPending(PendingExport {
            request_id: new_request.clone(),
            gateway_epoch: uuid("00000000-0000-4000-8000-000000000005"),
            lease_generation: 6,
            started_ms: 11,
        }));

        // A duplicate/late preview reply for the abandoned request has no
        // cancellation tombstone left and cannot take the newer operation.
        assert!(!state.take_cancelled_import_reply(&old_request));
        assert!(state.take_operation_for_reply(&old_request).is_none());
        assert!(matches!(
            state.operation.as_ref(),
            Some(Operation::ExportPending(pending)) if pending.request_id == new_request
        ));
    }
}
