//! Opt-in loopback-only RDP redirection peer used by the browser qualification.
//!
//! Start with `cargo run -p cm-session --features rdp-redirect-test-peer --example rdp-redirect-peer`.
//! The process prints one READY line, accepts one bounded `{"command":"STOP"}` line
//! followed by stdin EOF, and prints one sanitized RESULT line. It has no credential
//! or payload interface.

#[path = "../src/rdp/tests/redirect_peer_support.rs"]
mod peer;

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use peer::{PeerStep, REDIRECT_CANARY, run_active_peer};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

const FIXTURE_TIMEOUT: Duration = Duration::from_secs(120);
const STOP_LINE: &[u8] = b"{\"command\":\"STOP\"}\n";
const MAX_STOP_LINE: usize = 32;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    // Protocol/parser panics may include decoded peer data. Keep the process
    // interface to the fixed RESULT schema and let the join status carry errors.
    std::panic::set_hook(Box::new(|_| {}));
    if let Err(kind) = run().await {
        println!(
            "{{\"type\":\"result\",\"fixture\":\"rdp-redirect-v1\",\"status\":\"error\",\"stage\":\"startup\",\"error\":\"{kind}\",\"initial_accepts\":0,\"redials\":0,\"canary_accepts\":0,\"redirect_sent\":false,\"peer_joined\":true,\"watchers_joined\":true,\"redial_watcher_joined\":true,\"progress_gate_joined\":true}}"
        );
        std::process::exit(2);
    }
}

async fn run() -> Result<(), &'static str> {
    // This standalone process does not run the RDP driver's TLS bootstrap.
    // ironrdp-tls enables both rustls providers, so select ring before any
    // ServerConfig builder runs in the peer task.
    install_ring_provider();

    let initial = Arc::new(
        TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "bind_initial")?,
    );
    let initial_addr = initial.local_addr().map_err(|_| "initial_addr")?;
    let canary_addr = std::net::SocketAddr::new(
        REDIRECT_CANARY.parse().expect("loopback canary address"),
        initial_addr.port(),
    );
    let canary = Arc::new(
        TcpListener::bind(canary_addr)
            .await
            .map_err(|_| "bind_canary")?,
    );
    let initial_accepts = Arc::new(AtomicUsize::new(0));
    let canary_accepts = Arc::new(AtomicUsize::new(0));

    println!(
        "{{\"type\":\"ready\",\"fixture\":\"rdp-redirect-v1\",\"initial\":\"{}\",\"canary\":\"{}\"}}",
        initial_addr, canary_addr
    );
    io::stdout().flush().map_err(|_| "ready_write")?;

    let canary_task = spawn_accept_counter(Arc::clone(&canary), Arc::clone(&canary_accepts));
    let (redirect_tx, redirect_rx) = oneshot::channel();
    let (progress_tx, progress_rx) = watch::channel(None);
    let peer_initial_accepts = Arc::clone(&initial_accepts);
    let peer_listener = Arc::clone(&initial);
    let peer_task = tokio::spawn(async move {
        run_active_peer(
            peer_listener,
            peer_initial_accepts,
            FIXTURE_TIMEOUT,
            redirect_rx,
            progress_tx,
        )
        .await
    });
    let mut progress_rx = progress_rx;
    let progress_gate = spawn_redirect_gate(progress_rx.clone(), redirect_tx);
    let ready_deadline = Instant::now() + FIXTURE_TIMEOUT;
    let stop = read_stop_command(tokio::io::stdin());
    tokio::pin!(stop);

    let mut redirected = false;
    let mut peer_task = Some(peer_task);
    let mut redial_task: Option<JoinHandle<bool>> = None;
    let mut failure = None;
    let mut peer_joined = false;
    loop {
        if let Some(task) = peer_task.as_mut() {
            tokio::select! {
                command = &mut stop => match command {
                    Ok(()) => break,
                    Err(kind) => { failure = Some(kind); break; }
                },
                joined = task => {
                    peer_task = None;
                    match joined {
                        Ok(report) => {
                            peer_joined = true;
                            redirected = report.steps.contains(&PeerStep::RedirectSent)
                                && report.channel_joins >= 2;
                            if !redirected {
                                failure = Some("peer_proof_incomplete");
                            }
                            redial_task = Some(spawn_accept_counter(Arc::clone(&initial), Arc::clone(&initial_accepts)));
                        }
                        Err(_) => failure = Some("peer_failed"),
                    }
                    if failure.is_some() { break; }
                }
                _ = progress_rx.changed() => continue,
                _ = tokio::time::sleep_until(ready_deadline) => {
                    failure = Some("deadline");
                    break;
                }
            }
        } else {
            tokio::select! {
                command = &mut stop => match command {
                    Ok(()) => break,
                    Err(kind) => { failure = Some(kind); break; }
                },
                _ = tokio::time::sleep_until(ready_deadline) => {
                    failure = Some("deadline");
                    break;
                }
            }
        }
    }

    if let Some(task) = peer_task.take() {
        task.abort();
        peer_joined = abort_and_join(task).await;
    }
    let redial_joined = if let Some(task) = redial_task {
        abort_and_join_health(task).await
    } else {
        true
    };
    let canary_joined = abort_and_join_health(canary_task).await;
    let progress_gate_joined = abort_and_join_health(progress_gate).await;

    // Count connections already queued by the kernel without leaving accepted
    // sockets or tasks behind. A conforming client leaves both queues empty.
    let initial_drain = drain_pending(&initial, &initial_accepts).await;
    let redials = initial_accepts.load(Ordering::SeqCst).saturating_sub(1);
    let canary_drain = drain_pending(&canary, &canary_accepts).await;
    let canary_count = canary_accepts.load(Ordering::SeqCst);
    let initial_count = initial_accepts.load(Ordering::SeqCst);
    if initial_drain.saturated || canary_drain.saturated {
        failure = Some("drain_limit");
    } else if initial_drain.failed || canary_drain.failed {
        failure = Some("drain_failed");
    }
    let stage = progress_rx
        .borrow()
        .as_ref()
        .map(stage_name)
        .unwrap_or("startup");
    let status = if failure.is_some() {
        "error"
    } else if redirected
        && initial_count == 1
        && redials == 0
        && canary_count == 0
        && peer_joined
        && canary_joined
        && redial_joined
        && progress_gate_joined
        && !initial_drain.saturated
        && !canary_drain.saturated
        && !initial_drain.failed
        && !canary_drain.failed
    {
        "stopped"
    } else {
        "rejected"
    };
    println!(
        "{{\"type\":\"result\",\"fixture\":\"rdp-redirect-v1\",\"status\":\"{status}\",\"stage\":\"{stage}\",\"error\":{},\"initial_accepts\":{initial_count},\"redials\":{redials},\"canary_accepts\":{canary_count},\"redirect_sent\":{redirected},\"peer_joined\":{peer_joined},\"watchers_joined\":{canary_joined},\"redial_watcher_joined\":{redial_joined},\"progress_gate_joined\":{progress_gate_joined}}}",
        failure
            .map(|value| format!("\"{value}\""))
            .unwrap_or_else(|| "null".to_owned())
    );
    io::stdout().flush().map_err(|_| "result_write")?;
    if status == "error" {
        std::process::exit(2);
    }
    Ok(())
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    // `rustls` 0.23.48+ deprecated `ring::default_provider()` due to lack
    // of post-quantum algorithms; ConMan intentionally keeps `ring` here
    // to avoid changing the process-level crypto provider in this refresh.
    rustls::crypto::ring::default_provider()
}

fn install_ring_provider() {
    // Match the native RDP driver's idempotent process-level initialization.
    let _ = ring_provider().install_default();
}

fn stage_name(step: &PeerStep) -> &'static str {
    match step {
        PeerStep::X224Negotiation => "x224",
        PeerStep::Tls => "tls",
        PeerStep::McsConnectInitial => "mcs_connect_initial",
        PeerStep::ErectDomain => "erect_domain",
        PeerStep::AttachUser => "attach_user",
        PeerStep::ChannelJoins(_) => "channel_joins",
        PeerStep::ClientInfo => "client_info",
        PeerStep::LicenseRequest => "license_request",
        PeerStep::ClientNewLicenseRequest => "client_new_license_request",
        PeerStep::LicensingComplete => "licensing_complete",
        PeerStep::ClientConfirmActive => "confirm_active",
        PeerStep::ClientFinalization(_) => "finalization",
        PeerStep::Connected => "connected",
        PeerStep::ActiveInput => "active_input",
        PeerStep::RedirectSent => "redirect_sent",
    }
}

async fn read_stop_command<R: AsyncRead + Unpin>(mut input: R) -> Result<(), &'static str> {
    let mut command = Vec::with_capacity(MAX_STOP_LINE);
    loop {
        let mut byte = [0_u8; 1];
        let count = input.read(&mut byte).await.map_err(|_| "stop_read")?;
        if count == 0 {
            return if command.as_slice() == STOP_LINE {
                Ok(())
            } else {
                Err("stop_invalid")
            };
        }
        if command.len() == MAX_STOP_LINE {
            return Err("stop_too_long");
        }
        command.push(byte[0]);
    }
}

fn spawn_accept_counter(listener: Arc<TcpListener>, counter: Arc<AtomicUsize>) -> JoinHandle<bool> {
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
        false
    })
}

fn spawn_redirect_gate(
    mut progress: watch::Receiver<Option<PeerStep>>,
    redirect: oneshot::Sender<()>,
) -> JoinHandle<bool> {
    tokio::spawn(async move {
        loop {
            if matches!(progress.borrow().as_ref(), Some(PeerStep::Connected)) {
                return redirect.send(()).is_ok();
            }
            if progress.changed().await.is_err() {
                return false;
            }
        }
    })
}

async fn abort_and_join<T: 'static>(task: JoinHandle<T>) -> bool {
    task.abort();
    match task.await {
        Ok(_) => true,
        Err(error) => error.is_cancelled(),
    }
}

async fn abort_and_join_health(task: JoinHandle<bool>) -> bool {
    task.abort();
    match task.await {
        Ok(healthy) => healthy,
        Err(error) => error.is_cancelled(),
    }
}

struct DrainReport {
    saturated: bool,
    failed: bool,
}

async fn drain_pending(listener: &TcpListener, counter: &AtomicUsize) -> DrainReport {
    const MAX_DRAIN_ACCEPTS: usize = 256;
    for _ in 0..MAX_DRAIN_ACCEPTS {
        match timeout(Duration::from_millis(1), listener.accept()).await {
            Err(_) => {
                return DrainReport {
                    saturated: false,
                    failed: false,
                };
            }
            Ok(Ok((stream, _))) => {
                counter.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
            Ok(Err(_)) => {
                return DrainReport {
                    saturated: false,
                    failed: true,
                };
            }
        }
    }
    DrainReport {
        saturated: true,
        failed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    #[test]
    fn standalone_tls_builder_works_after_ring_bootstrap() {
        install_ring_provider();
        let _config = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring supports default TLS protocol versions")
            .with_no_client_auth();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn startup_stop_is_bounded_and_joins_the_waiting_peer() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let bound_addr = listener.local_addr().unwrap();
        let (mut writer, reader) = tokio::io::duplex(MAX_STOP_LINE);
        let stop_task = tokio::spawn(read_stop_command(reader));
        writer.write_all(STOP_LINE).await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(stop_task.await.unwrap(), Ok(()));

        let waiting_peer = tokio::spawn(std::future::pending::<()>());
        assert!(abort_and_join(waiting_peer).await);
        assert_eq!(listener.local_addr().unwrap(), bound_addr);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn canary_watcher_counts_a_connection_before_stop() {
        let listener = Arc::new(
            TcpListener::bind(std::net::SocketAddr::new(
                REDIRECT_CANARY.parse().unwrap(),
                0,
            ))
            .await
            .unwrap(),
        );
        let counter = Arc::new(AtomicUsize::new(0));
        let watcher = spawn_accept_counter(Arc::clone(&listener), Arc::clone(&counter));
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while counter.load(Ordering::SeqCst) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("watcher observes the connected canary before cleanup");
        assert!(abort_and_join_health(watcher).await);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn progress_gate_releases_only_after_connected() {
        let (progress_tx, progress_rx) = watch::channel(None);
        let (redirect_tx, mut redirect_rx) = oneshot::channel();
        let gate = spawn_redirect_gate(progress_rx, redirect_tx);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut redirect_rx)
                .await
                .is_err()
        );
        progress_tx.send_replace(Some(PeerStep::Connected));
        assert!(gate.await.unwrap());
        assert!(redirect_rx.await.is_ok());
    }
}
