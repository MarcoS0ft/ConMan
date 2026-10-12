//! Dedicated non-Send owner thread for the gateway's C1 application bridge.

use std::{
    fs::{self, OpenOptions},
    future::Future,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    pin::Pin,
    sync::atomic::Ordering,
    sync::mpsc as std_mpsc,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};

use cm_app_service::{
    BackendCommandCompletion, BackendCommandExecution, BackendInitError, NativeApplicationService,
    NativeBackendEvent, NativeCommandBackend, NativeSessionAllocation, ShutdownProgress,
    WorkspaceBackendDependencies, prepare_credential_access_guard, prepare_workspace_backend,
};
use cm_core::application::{
    AppCommand, AppError, AppResult, ApplicationDeliveryEvent, ApplicationDeliverySource,
    CriticalOverflow, RequestId,
};
use cm_core::{
    AppConfigStore, CredentialStore, SessionDestinationAuthorizer, SessionProvider,
    StreamStagingBudget,
};
use cm_platform::{TextConfigStore, WorkspaceGuard, secure_temp::open_regular_file_nofollow};
#[cfg(target_os = "linux")]
use cm_secrets::HeadlessSecretStore;
#[cfg(not(target_os = "linux"))]
use cm_secrets::KeyringStore;
use cm_secrets::initialize_native_keyring;
use cm_session::{ProcessChallengeClock, SessionProviderImpl, SessionTrustStorePaths};
use cm_storage::SqliteRepository;
use cm_web_protocol::{CanonicalUuid, TransferRegistry};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, oneshot, watch},
    task::JoinSet,
};
use uuid::Uuid;

use crate::application_bridge::RdpFrameStreamRegistry;
use crate::streaming::terminal::TerminalStreamRegistry;
use crate::{
    application_bridge::{BridgeSender, bridge_channel_with_streams, spawn_owner_thread},
    assets::VerifiedPackage,
    auth::{AuthManager, PasswordVerifier, RevocationReason},
    config::GatewayConfig,
    destination_policy::{DestinationPolicy, PolicySessionDestinationAuthorizer},
    http::{GatewayLease, HttpState, serve_listener},
};

struct BoxedBackend(Box<dyn NativeCommandBackend>);

impl NativeCommandBackend for BoxedBackend {
    fn execute(
        &mut self,
        request_id: RequestId,
        session: Option<NativeSessionAllocation>,
        command: AppCommand,
        context: cm_app_service::OpenSessionExecutionContext,
    ) -> Result<AppResult, AppError> {
        self.0.execute(request_id, session, command, context)
    }

    fn execute_with_completion(
        &mut self,
        request_id: RequestId,
        session: Option<NativeSessionAllocation>,
        command: AppCommand,
        context: cm_app_service::OpenSessionExecutionContext,
    ) -> BackendCommandExecution {
        self.0
            .execute_with_completion(request_id, session, command, context)
    }

    fn try_recv_command_completion(&mut self) -> Option<BackendCommandCompletion> {
        self.0.try_recv_command_completion()
    }

    fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
        self.0.try_recv_retired_session()
    }

    fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
        self.0.try_recv_event()
    }

    fn handle_notification_overflow(
        &mut self,
        overflow: CriticalOverflow,
    ) -> Option<CriticalOverflow> {
        self.0.handle_notification_overflow(overflow)
    }

    fn fail_closed_notification_overflow(&mut self) {
        self.0.fail_closed_notification_overflow();
    }
}

pub(crate) struct NativeOwnerHandle {
    pub(crate) bridge: BridgeSender,
    pub(crate) gateway_epoch: u64,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for NativeOwnerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeOwnerHandle")
            .field("gateway_epoch", &self.gateway_epoch)
            .finish_non_exhaustive()
    }
}

impl NativeOwnerHandle {
    pub(crate) fn request_shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    pub(crate) fn join(mut self) -> thread::Result<()> {
        self.request_shutdown();
        self.thread.take().expect("owner thread exists").join()
    }
}

impl Drop for NativeOwnerHandle {
    fn drop(&mut self) {
        self.request_shutdown();
    }
}

/// Build the guarded backend and C1 service on the owner thread, then expose
/// only the bounded Send bridge. The factory is responsible for acquiring the
/// workspace guard before opening any database or config file.
pub(crate) fn spawn_native_owner<F>(
    gateway_epoch: u64,
    stream_staging_budget: StreamStagingBudget,
    terminal_stream: Arc<Mutex<TerminalStreamRegistry>>,
    rdp_stream: Arc<Mutex<RdpFrameStreamRegistry>>,
    factory: F,
) -> Result<NativeOwnerHandle, String>
where
    F: FnOnce() -> Result<(WorkspaceGuard, Box<dyn NativeCommandBackend>), String> + Send + 'static,
{
    let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
    let (stop_tx, stop_rx) = oneshot::channel();
    let thread = spawn_owner_thread(
        "conman-gateway-owner",
        move || -> Pin<Box<dyn Future<Output = ()>>> {
            let (guard, backend) = match factory() {
                Ok(value) => value,
                Err(error) => {
                    let _ = ready_tx.send(Err(error));
                    return Box::pin(async {});
                }
            };
            let service = NativeApplicationService::start(guard, stream_staging_budget, || {
                Ok::<_, BackendInitError>(BoxedBackend(backend))
            });
            let mut service = match service {
                Ok(service) => service,
                Err(error) => {
                    let _ = ready_tx.send(Err(error.to_string()));
                    return Box::pin(async {});
                }
            };
            if let Err(error) = verify_startup_bootstrap(&mut service) {
                let _ = ready_tx.send(Err(error));
                service.begin_shutdown();
                return Box::pin(async move {
                    loop {
                        if service.poll_shutdown() == ShutdownProgress::WorkerFinished {
                            let _ = service.finish_shutdown();
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(16)).await;
                    }
                });
            }
            let (bridge, owner) = match bridge_channel_with_streams(
                gateway_epoch,
                service.delivery_source(),
                terminal_stream,
                rdp_stream,
            ) {
                Ok(value) => value,
                Err(_) => {
                    let _ =
                        ready_tx.send(Err("application bridge initialization failed".to_owned()));
                    service.begin_shutdown();
                    return Box::pin(async move {
                        loop {
                            if service.poll_shutdown() == ShutdownProgress::WorkerFinished {
                                let _ = service.finish_shutdown();
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(16)).await;
                        }
                    });
                }
            };
            let _ = ready_tx.send(Ok(bridge));
            Box::pin(async move {
                let mut owner = owner;
                owner.pump_interval_loop(&mut service, stop_rx).await;
                let mut interval = tokio::time::interval(Duration::from_millis(16));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    let progress = service.poll_shutdown();
                    owner.pump_after(cm_app_service::PumpReport::default());
                    if owner.is_drained() && progress == ShutdownProgress::WorkerFinished {
                        let _ = service.finish_shutdown();
                        break;
                    }
                    interval.tick().await;
                }
            })
        },
    )
    .map_err(|error| format!("could not start native owner: {error}"))?;
    let bridge = match ready_rx.recv_timeout(Duration::from_secs(20)) {
        Ok(Ok(bridge)) => bridge,
        Ok(Err(error)) => {
            let _ = thread.join();
            return Err(error);
        }
        Err(_) => {
            let _ = stop_tx.send(());
            let _ = thread.join();
            return Err("native owner startup did not complete".to_owned());
        }
    };
    Ok(NativeOwnerHandle {
        bridge,
        gateway_epoch,
        stop: Some(stop_tx),
        thread: Some(thread),
    })
}

fn verify_startup_bootstrap(service: &mut NativeApplicationService) -> Result<(), String> {
    let delivery_source = service.delivery_source();
    let request_id = delivery_source
        .submit(AppCommand::Bootstrap)
        .map_err(|_| "workspace bootstrap could not be admitted".to_owned())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        service.pump();
        while let Some(event) = delivery_source.try_recv_delivery() {
            let ApplicationDeliveryEvent::Completed {
                request_id: completed_id,
                result,
            } = event
            else {
                if let ApplicationDeliveryEvent::Notification(delivery) = event {
                    drop(delivery);
                }
                continue;
            };
            if completed_id != request_id {
                drop(result);
                continue;
            }
            let result = result.map_err(|_| "workspace bootstrap failed".to_owned())?;
            let build_id = option_env!("CONMAN_BROWSER_BUILD_ID")
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "gateway build has no packaged browser build identity".to_owned())?;
            let build_id = serde_json::from_str(&format!("\"{build_id}\""))
                .map_err(|_| "gateway build identity is invalid".to_owned())?;
            let mapped = crate::wire_mapping::map_result(
                result,
                crate::wire_mapping::ResultContext {
                    build_id,
                    gateway_epoch: wire_uuid_from_random()
                        .map_err(|_| "gateway identity could not be initialized".to_owned())?,
                    lease_generation: 1,
                    control_state: cm_web_protocol::ControlStateDto::Available,
                    transfer_id: Some(
                        wire_uuid_from_random()
                            .map_err(|_| "gateway identity could not be initialized".to_owned())?,
                    ),
                    delivery: crate::wire_mapping::ResultDelivery::InitialAuthentication,
                    session_wire_id: None,
                    session_aliases: Vec::new(),
                    original_request_id: wire_uuid_from_random()
                        .map_err(|_| "gateway identity could not be initialized".to_owned())?,
                },
            )
            .map_err(|_| "workspace bootstrap exceeded gateway protocol limits".to_owned())?;
            if !matches!(
                mapped,
                crate::wire_mapping::MappedResult::AuthenticatedBootstrap { .. }
            ) {
                return Err("workspace bootstrap contract failed".to_owned());
            }
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err("workspace bootstrap timed out".to_owned());
        }
        thread::sleep(Duration::from_millis(16));
    }
}

pub(crate) fn bridge_epoch_from_random() -> Result<u64, io::Error> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    let value = u64::from_le_bytes(bytes);
    Ok(value.max(1))
}

pub(crate) fn wire_uuid_from_random() -> Result<CanonicalUuid, io::Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    // Use RFC v4 bits for server-created wire IDs, keeping them in the
    // conventional UUID namespace while retaining fallible OS entropy.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(CanonicalUuid(Uuid::from_bytes(bytes)))
}

/// Start the headless owner and loopback listeners using an exact operator
/// config and assembled browser package. There is no development build-ID
/// fallback or user-global workspace fallback.
pub fn serve_from_config(path: &Path) -> Result<(), String> {
    for name in ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"] {
        if std::env::var_os(name).is_some() {
            return Err("gateway must run without a display environment".to_owned());
        }
    }
    let build_id = option_env!("CONMAN_BROWSER_BUILD_ID")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "gateway build has no packaged browser build identity".to_owned())?;
    let config =
        GatewayConfig::load(path).map_err(|_| "gateway configuration rejected".to_owned())?;
    let executable =
        std::env::current_exe().map_err(|_| "gateway executable path unavailable".to_owned())?;
    let package = Arc::new(
        VerifiedPackage::load(&config.package_dir, build_id, &executable)
            .map_err(|_| "browser package rejected".to_owned())?,
    );
    let verifier = PasswordVerifier::load(&config.owner_verifier_file)
        .map_err(|_| "owner verifier rejected".to_owned())?;
    #[cfg(target_os = "linux")]
    {
        initialize_native_keyring();
        cm_secrets::validate_native_store_ready()
            .map_err(|error| format!("gateway Linux credential store is not ready: {error}"))?;
    }
    let auth = AuthManager::new(verifier);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "gateway runtime unavailable".to_owned())?;
    runtime.block_on(async move {
        let mut listeners = Vec::with_capacity(config.listen_addresses.len());
        for address in &config.listen_addresses {
            listeners.push(
                TcpListener::bind(address)
                    .await
                    .map_err(|_| "gateway loopback listener could not bind".to_owned())?,
            );
        }
        let bridge_epoch = bridge_epoch_from_random()
            .map_err(|_| "gateway identity could not be initialized".to_owned())?;
        let gateway_epoch = wire_uuid_from_random()
            .map_err(|_| "gateway identity could not be initialized".to_owned())?;
        let workspace = config.workspace_dir.clone();
        let destination_policy = config.destination_policy.clone();
        let stream_staging_budget = StreamStagingBudget::native_gateway();
        let provider_staging_budget = stream_staging_budget.clone();
        let terminal_stream = Arc::new(Mutex::new(TerminalStreamRegistry::new(
            stream_staging_budget.clone(),
        )));
        let rdp_stream = Arc::new(Mutex::new(RdpFrameStreamRegistry::new(
            stream_staging_budget.clone(),
        )));
        let mut owner = spawn_native_owner(
            bridge_epoch,
            stream_staging_budget.clone(),
            Arc::clone(&terminal_stream),
            Arc::clone(&rdp_stream),
            move || {
                prepare_guarded_workspace(&workspace, destination_policy, provider_staging_budget)
            },
        )?;
        owner.bridge.set_retention_auth_manager(auth.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = HttpState {
            auth: auth.clone(),
            package,
            external_origin: Arc::from(config.external_origin),
            external_authority: Arc::from(config.external_authority),
            bridge: owner.bridge.clone(),
            bridge_epoch,
            gateway_epoch,
            lease: Arc::new(GatewayLease::new()),
            transfers: Arc::new(Mutex::new(TransferRegistry::new())),
            terminal_stream,
            rdp_stream,
            stream_staging_budget,
            requests: Arc::new(Semaphore::new(crate::http::MAX_ACTIVE_HTTP_REQUESTS)),
            connection_permit: None,
            // Owner startup has already acquired the workspace, started the
            // backend/bridge, and completed a real bounded C1 bootstrap.
            ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            shutdown: shutdown_rx.clone(),
        };
        let mut server_tasks = JoinSet::new();
        let connections = Arc::new(Semaphore::new(crate::http::MAX_HTTP_CONNECTIONS));
        for listener in listeners {
            let state = state.clone();
            let shutdown = shutdown_rx.clone();
            let connections = Arc::clone(&connections);
            server_tasks
                .spawn(async move { serve_listener(listener, state, shutdown, connections).await });
        }
        let (expiry_shutdown_tx, expiry_shutdown_rx) = watch::channel(false);
        let expiry_auth = auth.clone();
        let expiry_task = tokio::spawn(async move {
            expiry_auth.run_expiry_task(expiry_shutdown_rx).await;
        });

        let outcome = tokio::select! {
            signal = shutdown_signal() => signal,
            task = server_tasks.join_next() => match task {
                Some(Ok(Ok(()))) => Err("gateway listener stopped unexpectedly".to_owned()),
                Some(Ok(Err(_))) | Some(Err(_)) | None => Err("gateway listener failed".to_owned()),
            }
        };
        auth.revoke_all(RevocationReason::Shutdown);
        state.ready.store(false, Ordering::Release);
        let _ = shutdown_tx.send(true);
        let _ = expiry_shutdown_tx.send(true);
        while let Some(task) = server_tasks.join_next().await {
            if task.is_err() {
                // Keep draining other listeners before owner teardown.
            }
        }
        let _ = expiry_task.await;
        owner.request_shutdown();
        tokio::task::spawn_blocking(move || owner.join())
            .await
            .map_err(|_| "gateway owner thread failed".to_owned())?
            .map_err(|_| "gateway owner thread panicked".to_owned())?;
        outcome
    })
}

async fn shutdown_signal() -> Result<(), String> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|_| "gateway SIGTERM handler failed".to_owned())?;
        tokio::select! {
            signal = tokio::signal::ctrl_c() => signal.map_err(|_| "gateway signal handler failed".to_owned()),
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .map_err(|_| "gateway signal handler failed".to_owned())
    }
}

/// Acquire the workspace identity before creating or opening either mutable
/// native workspace file. These paths deliberately do not use desktop global
/// configuration helpers: one configured gateway workspace is one isolated
/// application identity.
pub(crate) fn prepare_guarded_workspace(
    workspace: &Path,
    destination_policy: DestinationPolicy,
    terminal_staging: StreamStagingBudget,
) -> Result<(WorkspaceGuard, Box<dyn NativeCommandBackend>), String> {
    let guard = WorkspaceGuard::acquire(workspace)
        .map_err(|_| "could not acquire gateway workspace".to_owned())?;
    let workspace_dir = guard.workspace().to_path_buf();
    let (ssh_known_hosts, rdp_cert_trust) = prepare_gateway_trust_store_paths(&workspace_dir)?;
    let database_path = workspace_dir.join("conman.sqlite");
    let config_path = workspace_dir.join("conman.ini");
    ensure_private_workspace_file(&database_path)?;
    ensure_private_workspace_file(&config_path)?;
    let repository = SqliteRepository::open(&database_path)
        .map_err(|_| "workspace database is unavailable".to_owned())?;
    let config: Arc<dyn AppConfigStore> = Arc::new(TextConfigStore::new(&config_path));
    let session_trust_paths = SessionTrustStorePaths::new(ssh_known_hosts, None, rdp_cert_trust);
    let session_provider: Arc<dyn SessionProvider> = Arc::new(SessionProviderImpl::new(
        None,
        session_trust_paths,
        terminal_staging,
        cm_session::RdpPointerPolicy::Disabled,
        cm_session::RdpFramebufferLimits::browser_surface(),
    ));
    #[cfg(target_os = "linux")]
    let raw_credentials: Arc<dyn CredentialStore> = Arc::new(HeadlessSecretStore::new());
    #[cfg(not(target_os = "linux"))]
    let raw_credentials: Arc<dyn CredentialStore> = {
        initialize_native_keyring();
        Arc::new(KeyringStore::new())
    };
    let prepared_access = prepare_credential_access_guard(raw_credentials, &workspace_dir)
        .map_err(|_| "workspace credential recovery is unavailable".to_owned())?;
    let credentials = prepared_access.guarded_store();
    let destination_authorizer: Arc<dyn SessionDestinationAuthorizer> = Arc::new(
        PolicySessionDestinationAuthorizer::new(destination_policy)
            .map_err(|_| "workspace destination authorizer is unavailable".to_owned())?,
    );
    let challenge_clock: Arc<dyn cm_session::ChallengeClock> = Arc::new(ProcessChallengeClock);
    let backend = prepare_workspace_backend(
        repository,
        config,
        WorkspaceBackendDependencies {
            session_provider,
            credentials,
            destination_authorizer,
            challenge_clock,
        },
        prepared_access,
    )
    .map_err(|_| "workspace application backend is unavailable".to_owned())?;
    Ok((guard, backend))
}

fn ensure_private_workspace_file(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                return Err("workspace child is not a regular file".to_owned());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut options = OpenOptions::new();
            options.write(true).read(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(path) {
                Ok(file) => file
                    .sync_all()
                    .map_err(|_| "could not initialize workspace file".to_owned())?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err("could not initialize workspace file".to_owned()),
            }
        }
        Err(_) => return Err("workspace child is unavailable".to_owned()),
    }

    let file = open_regular_file_nofollow(path)
        .map_err(|_| "workspace child is not a safe regular file".to_owned())?;
    let metadata = file
        .metadata()
        .map_err(|_| "workspace child metadata is unavailable".to_owned())?;
    if !metadata.is_file() {
        return Err("workspace child is not a regular file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0
            || metadata.permissions().mode() & 0o600 != 0o600
        {
            return Err("workspace child permissions are not owner-only".to_owned());
        }
    }
    Ok(())
}

const TRUST_STORE_MAX_BYTES: u64 = 1024 * 1024;

/// Create or validate gateway-owned SSH and RDP trust files below the locked
/// workspace. Existing bytes are never rewritten; malformed or oversized
/// state is a startup error instead of an implicit reset to empty trust.
pub(crate) fn prepare_gateway_trust_store_paths(
    workspace: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    let private_dir = workspace.join(".conman");
    let trust_dir = private_dir.join("session-trust");
    validate_private_directory(&private_dir, 0o700)?;
    match fs::create_dir(&trust_dir) {
        Ok(()) => set_private_directory_mode(&trust_dir, 0o700)?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err("gateway trust directory is unavailable".to_owned()),
    }
    validate_private_directory(&trust_dir, 0o700)?;

    let known_hosts = trust_dir.join("known_hosts");
    let rdp_cert_trust = trust_dir.join("rdp-cert-trust.json");
    create_private_trust_file(&known_hosts, b"")?;
    create_private_trust_file(&rdp_cert_trust, b"{}")?;

    let known_hosts_bytes = read_private_trust_file(&known_hosts)?;
    let rdp_bytes = read_private_trust_file(&rdp_cert_trust)?;
    let _: std::collections::HashMap<String, String> = serde_json::from_slice(&rdp_bytes)
        .map_err(|_| "gateway RDP trust store is malformed".to_owned())?;
    drop(known_hosts_bytes);
    Ok((known_hosts, rdp_cert_trust))
}

fn validate_private_directory(path: &Path, mode: u32) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "gateway trust directory is unavailable".to_owned())?;
    if metadata.file_type().is_symlink() || is_reparse_point(&metadata) || !metadata.is_dir() {
        return Err("gateway trust directory is not a safe directory".to_owned());
    }
    let canonical =
        fs::canonicalize(path).map_err(|_| "gateway trust directory is unavailable".to_owned())?;
    if canonical != path {
        return Err("gateway trust directory path is not canonical".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != mode {
            return Err("gateway trust directory permissions are unsafe".to_owned());
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

fn set_private_directory_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|_| "gateway trust directory permissions could not be set".to_owned())?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

fn create_private_trust_file(path: &Path, initial: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).read(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(initial)
                .and_then(|()| file.sync_all())
                .map_err(|_| "gateway trust file could not be initialized".to_owned())?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err("gateway trust file is unavailable".to_owned()),
    }
    Ok(())
}

fn read_private_trust_file(path: &Path) -> Result<Vec<u8>, String> {
    let file = open_regular_file_nofollow(path)
        .map_err(|_| "gateway trust file is not a safe regular file".to_owned())?;
    let metadata = file
        .metadata()
        .map_err(|_| "gateway trust file metadata is unavailable".to_owned())?;
    if !metadata.is_file() {
        return Err("gateway trust file is not a regular file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o600 {
            return Err("gateway trust file permissions are unsafe".to_owned());
        }
    }
    let mut bytes = Vec::with_capacity((metadata.len().min(TRUST_STORE_MAX_BYTES) as usize) + 1);
    file.take(TRUST_STORE_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "gateway trust file could not be read".to_owned())?;
    if bytes.len() as u64 > TRUST_STORE_MAX_BYTES {
        return Err("gateway trust file exceeds its size limit".to_owned());
    }
    Ok(bytes)
}

#[cfg(test)]
mod trust_store_tests {
    use std::{fs, path::PathBuf};

    use super::prepare_gateway_trust_store_paths;

    struct Workspace(PathBuf);

    impl Workspace {
        fn new() -> Self {
            let target = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .expect("isolated target directory is configured");
            let root = target.join("gateway-trust-store-tests");
            fs::create_dir_all(&root).unwrap();
            let path = root.join(uuid::Uuid::new_v4().to_string());
            fs::create_dir(&path).unwrap();
            fs::create_dir(path.join(".conman")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path.join(".conman"), fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            Self(path)
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn creates_private_stores_and_preserves_existing_bytes() {
        let workspace = Workspace::new();
        let (known_hosts, rdp_trust) = prepare_gateway_trust_store_paths(&workspace.0).unwrap();
        assert_eq!(fs::read(&known_hosts).unwrap(), b"");
        assert_eq!(fs::read(&rdp_trust).unwrap(), b"{}");
        let existing_known_hosts = b"host.example ssh-ed25519 AAAA\n";
        let existing_rdp = br#"{"host.example:3389":"sha256:abc"}"#;
        fs::write(&known_hosts, existing_known_hosts).unwrap();
        fs::write(&rdp_trust, existing_rdp).unwrap();

        let paths = prepare_gateway_trust_store_paths(&workspace.0).unwrap();
        assert_eq!(fs::read(paths.0).unwrap(), existing_known_hosts);
        assert_eq!(fs::read(paths.1).unwrap(), existing_rdp);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(workspace.0.join(".conman/session-trust"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            for path in [known_hosts, rdp_trust] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
    }

    #[test]
    fn malformed_and_oversized_stores_fail_closed() {
        let malformed = Workspace::new();
        let (_, rdp_trust) = prepare_gateway_trust_store_paths(&malformed.0).unwrap();
        fs::write(&rdp_trust, b"not json").unwrap();
        assert!(prepare_gateway_trust_store_paths(&malformed.0).is_err());

        let oversized = Workspace::new();
        let (known_hosts, _) = prepare_gateway_trust_store_paths(&oversized.0).unwrap();
        fs::write(&known_hosts, vec![b'x'; 1024 * 1024 + 1]).unwrap();
        assert!(prepare_gateway_trust_store_paths(&oversized.0).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_store_and_directory_are_rejected() {
        use std::os::unix::fs::symlink;

        let file_link = Workspace::new();
        let (known_hosts, _rdp_trust) = prepare_gateway_trust_store_paths(&file_link.0).unwrap();
        let outside = file_link.0.join("outside");
        fs::write(&outside, b"{}\n").unwrap();
        fs::remove_file(&known_hosts).unwrap();
        symlink(&outside, &known_hosts).unwrap();
        assert!(prepare_gateway_trust_store_paths(&file_link.0).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"{}\n");
        fs::remove_file(&known_hosts).unwrap();
        fs::write(&known_hosts, b"").unwrap();

        let directory_link = Workspace::new();
        let _ = prepare_gateway_trust_store_paths(&directory_link.0).unwrap();
        let outside_dir = directory_link.0.join("outside");
        fs::create_dir(&outside_dir).unwrap();
        fs::remove_dir_all(directory_link.0.join(".conman/session-trust")).unwrap();
        symlink(&outside_dir, directory_link.0.join(".conman/session-trust")).unwrap();
        assert!(prepare_gateway_trust_store_paths(&directory_link.0).is_err());
        assert!(!outside_dir.join("known_hosts").exists());
    }
}

#[cfg(test)]
mod uuid_tests {
    use super::wire_uuid_from_random;

    #[test]
    fn generated_wire_uuid_has_rfc_v4_version_and_variant() {
        let uuid = wire_uuid_from_random().expect("OS randomness available").0;
        let bytes = uuid.into_bytes();
        assert_eq!(bytes[6] >> 4, 4);
        assert_eq!(bytes[8] >> 6, 0b10);
    }
}

#[cfg(test)]
mod backend_adapter_tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    use cm_app_service::{BackendCommandCompletion, BackendCommandExecution, NativeBackendEvent};
    use cm_core::TerminalSize;
    use cm_core::application::{
        AppCommand, AppNotification, ApplicationFailureKind, ApplicationMailbox, CriticalOverflow,
        OverflowAction, SessionId, SessionTarget,
    };

    use super::{BoxedBackend, NativeCommandBackend, NativeSessionAllocation};

    struct AsyncCompletionBackend {
        completion: Option<BackendCommandCompletion>,
    }

    impl NativeCommandBackend for AsyncCompletionBackend {
        fn execute(
            &mut self,
            _request_id: cm_core::application::RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: cm_app_service::OpenSessionExecutionContext,
        ) -> Result<cm_core::application::AppResult, cm_core::application::AppError> {
            panic!("asynchronous commands must use execute_with_completion")
        }

        fn execute_with_completion(
            &mut self,
            _request_id: cm_core::application::RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: cm_app_service::OpenSessionExecutionContext,
        ) -> BackendCommandExecution {
            BackendCommandExecution::Pending
        }

        fn try_recv_command_completion(&mut self) -> Option<BackendCommandCompletion> {
            self.completion.take()
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn handle_notification_overflow(
            &mut self,
            _overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }

        fn fail_closed_notification_overflow(&mut self) {}
    }

    #[test]
    fn boxed_backend_forwards_async_execution_and_completion() {
        let mut mailbox = ApplicationMailbox::default();
        let request_id = mailbox
            .accept(AppCommand::Bootstrap)
            .expect("valid bootstrap command");
        let mut backend = BoxedBackend(Box::new(AsyncCompletionBackend {
            completion: Some(BackendCommandCompletion {
                request_id: request_id.clone(),
                result: Ok(cm_core::application::AppResult::ViewportSet),
            }),
        }));

        assert!(matches!(
            backend.execute_with_completion(
                request_id.clone(),
                None,
                AppCommand::Bootstrap,
                cm_app_service::OpenSessionExecutionContext::default(),
            ),
            BackendCommandExecution::Pending
        ));
        let completion = backend
            .try_recv_command_completion()
            .expect("boxed backend forwards async completion");
        assert_eq!(completion.request_id, request_id);
        assert!(matches!(
            completion.result,
            Ok(cm_core::application::AppResult::ViewportSet)
        ));
        assert!(backend.try_recv_command_completion().is_none());
    }

    struct NotificationBackend {
        notification: Option<AppNotification>,
        handled_overflow: Arc<Mutex<Option<CriticalOverflow>>>,
        failed_closed: Arc<AtomicBool>,
        executed_session: Arc<Mutex<Option<NativeSessionAllocation>>>,
        retired_session: Option<NativeSessionAllocation>,
    }

    impl NativeCommandBackend for NotificationBackend {
        fn execute(
            &mut self,
            _request_id: cm_core::application::RequestId,
            session: Option<NativeSessionAllocation>,
            _command: cm_core::application::AppCommand,
            _context: cm_app_service::OpenSessionExecutionContext,
        ) -> Result<cm_core::application::AppResult, cm_core::application::AppError> {
            *self
                .executed_session
                .lock()
                .expect("executed session test mutex") = session;
            Err(cm_core::application::AppError::ResourceLimit)
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            self.retired_session.take()
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            self.notification
                .take()
                .map(NativeBackendEvent::Notification)
        }

        fn handle_notification_overflow(
            &mut self,
            overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            *self.handled_overflow.lock().expect("overflow test mutex") = Some(overflow);
            None
        }

        fn fail_closed_notification_overflow(&mut self) {
            self.failed_closed.store(true, Ordering::Release);
        }
    }

    #[test]
    fn boxed_backend_forwards_notification_and_exact_overflow_action() {
        let notification = AppNotification::ApplicationFailure {
            reason: ApplicationFailureKind::ServiceStopping,
        };
        let handled_overflow = Arc::new(Mutex::new(None));
        let failed_closed = Arc::new(AtomicBool::new(false));
        let mut backend = BoxedBackend(Box::new(NotificationBackend {
            notification: Some(notification),
            handled_overflow: Arc::clone(&handled_overflow),
            failed_closed: Arc::clone(&failed_closed),
            executed_session: Arc::new(Mutex::new(None)),
            retired_session: None,
        }));

        assert!(matches!(
            backend.try_recv_event(),
            Some(NativeBackendEvent::Notification(
                AppNotification::ApplicationFailure {
                    reason: ApplicationFailureKind::ServiceStopping
                }
            ))
        ));
        assert!(backend.try_recv_event().is_none());

        let overflow = CriticalOverflow {
            session_id: SessionId(17),
            generation: 9,
            action: OverflowAction::CancelChallenge,
        };
        backend.handle_notification_overflow(overflow);
        assert_eq!(
            *handled_overflow.lock().expect("overflow test mutex"),
            Some(overflow)
        );
        backend.fail_closed_notification_overflow();
        assert!(failed_closed.load(Ordering::Acquire));
    }

    #[test]
    fn boxed_backend_forwards_session_allocation_and_retirement() {
        let allocation = NativeSessionAllocation {
            session_id: SessionId(17),
            generation: 3,
        };
        let mut mailbox = ApplicationMailbox::default();
        let request_id = mailbox
            .accept(AppCommand::OpenSession {
                target: SessionTarget::GatewayTerminal,
                size: cm_core::TerminalSize { cols: 80, rows: 24 },
            })
            .expect("valid session open");
        let executed_session = Arc::new(Mutex::new(None));
        let mut backend = BoxedBackend(Box::new(NotificationBackend {
            notification: None,
            handled_overflow: Arc::new(Mutex::new(None)),
            failed_closed: Arc::new(AtomicBool::new(false)),
            executed_session: Arc::clone(&executed_session),
            retired_session: Some(allocation),
        }));

        assert_eq!(
            backend.execute(
                request_id,
                Some(allocation),
                AppCommand::OpenSession {
                    target: SessionTarget::GatewayTerminal,
                    size: TerminalSize { cols: 80, rows: 24 },
                },
                cm_app_service::OpenSessionExecutionContext::default(),
            ),
            Err(cm_core::application::AppError::ResourceLimit)
        );
        assert_eq!(
            *executed_session
                .lock()
                .expect("executed session test mutex"),
            Some(allocation)
        );
        assert_eq!(backend.try_recv_retired_session(), Some(allocation));
        assert!(backend.try_recv_retired_session().is_none());
    }
}
