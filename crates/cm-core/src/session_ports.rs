//! `SessionProvider` port.
//!
//! Establishes live sessions for ConMan's supported connection kinds, hiding
//! the concrete adapter types (`LocalTerminalSession`, `SshTerminalSession`,
//! `TelnetTerminalSession`, `RdpSession` — all in `cm-session`) behind one
//! object-safe port. `cm-ui` depends on this trait only (never the concrete
//! adapters); the `conman` composition root constructs `cm_session::
//! SessionProviderImpl` and injects it as `Arc<dyn SessionProvider>` —
//! mirrors how `ConnectionRepository`/`CredentialStore` are already injected.
//!
//! Per-transport trust-store persistence the caller previously had to
//! construct itself (SSH's `KnownHosts`, RDP's `CertStore` — both real file
//! I/O, so they stay in `cm-session`, never in `cm-core`) is now the
//! provider's concern: callers no longer need to know either file exists.
//!
use std::net::SocketAddr;
use std::sync::Arc;

use crate::kind::ConnectionKind;
use crate::rdp::{CertVerifier, RdpAuthInput};
use crate::session::{Session, SessionEndpointId};
use crate::settings::{LocalSettings, RdpSettings, SshSettings, TelnetSettings};
use crate::ssh::{HostKeyVerifier, SshAuthInput};
use crate::terminal::TerminalSize;

pub const MAX_APPROVED_DESTINATION_ADDRESSES: usize = 16;

/// How a provider is allowed to resolve and dial a remote connection.
///
/// `ApprovedAddresses` is a complete allow-list: providers dial only these
/// exact socket addresses and never fall back to resolving the configured
/// hostname. The original settings host remains the protocol identity for
/// SSH known-hosts and RDP certificate validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionNetworkTarget {
    /// Native-only callers may delegate name resolution to the transport.
    NativeResolution,
    /// Gateway-authorized addresses, already resolved and policy-checked.
    ApprovedAddresses(Box<[SocketAddr]>),
}

impl SessionNetworkTarget {
    /// Validate an approved target against the configured service port before
    /// starting any provider or transport thread.
    pub fn validate_for_port(&self, port: u16) -> Result<(), DestinationError> {
        let Self::ApprovedAddresses(addresses) = self else {
            return Ok(());
        };
        if port == 0 {
            return Err(DestinationError::Denied);
        }
        if addresses.is_empty() {
            return Err(DestinationError::Denied);
        }
        if addresses.len() > MAX_APPROVED_DESTINATION_ADDRESSES {
            return Err(DestinationError::ResourceLimit);
        }
        if addresses.iter().any(|address| address.port() != port) {
            return Err(DestinationError::Denied);
        }
        Ok(())
    }
}

/// Destination-policy failure returned by [`SessionDestinationAuthorizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DestinationError {
    #[error("destination denied")]
    Denied,
    #[error("destination resolution timed out")]
    Timeout,
    #[error("destination resource limit exceeded")]
    ResourceLimit,
}

/// Normalized destination identity and the exact address allow-list approved
/// by the gateway policy resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedDestination {
    normalized_host: String,
    addresses: Box<[SocketAddr]>,
}

impl AuthorizedDestination {
    pub fn new(
        normalized_host: String,
        addresses: Box<[SocketAddr]>,
    ) -> Result<Self, DestinationError> {
        if normalized_host.is_empty()
            || addresses.is_empty()
            || addresses.iter().any(|address| address.port() == 0)
        {
            return Err(DestinationError::Denied);
        }
        if addresses.len() > MAX_APPROVED_DESTINATION_ADDRESSES {
            return Err(DestinationError::ResourceLimit);
        }
        Ok(Self {
            normalized_host,
            addresses,
        })
    }

    #[must_use]
    pub fn normalized_host(&self) -> &str {
        &self.normalized_host
    }

    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    #[must_use]
    pub fn into_network_target(self) -> SessionNetworkTarget {
        SessionNetworkTarget::ApprovedAddresses(self.addresses)
    }
}

/// Gateway-owned destination resolver and policy authorizer.
///
/// `cm-core` defines only the port; DNS resolution and address policy remain
/// owned by the injected gateway implementation.
pub trait SessionDestinationAuthorizer: Send + Sync {
    fn resolve(
        &self,
        protocol: ConnectionKind,
        host: &str,
        port: u16,
    ) -> Result<AuthorizedDestination, DestinationError>;
}

/// Per-session options shared by terminal-backed transports.
///
/// The options are captured when a Local, SSH, or Telnet session is created,
/// so changing application preferences affects only subsequently-created
/// sessions. RDP does not use a terminal buffer and is intentionally
/// unaffected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalOptions {
    /// Maximum number of history lines exposed above the active screen. Zero
    /// disables retained scrollback. Implementations may additionally impose
    /// a documented memory ceiling, so dense rows can yield fewer lines.
    pub max_scrollback: usize,
}

impl Default for TerminalOptions {
    fn default() -> Self {
        Self {
            max_scrollback: crate::app_settings::DEFAULT_SCROLLBACK_LIMIT,
        }
    }
}

/// Uniform, string-only failure returned when a [`SessionProvider`] cannot
/// establish a session synchronously (thread/spawn/connect setup failure —
/// e.g. the PTY couldn't be opened, or an OS thread couldn't be started).
///
/// Protocol/auth/cert failures still surface later via `Session::status`
/// (`SessionStatus::Failed`), unchanged. Every existing call site only ever
/// called `.to_string` on the three transport-specific error enums this
/// replaces at the port boundary (`cm_session::{SshError, RdpError,
/// local::SessionError}`), so collapsing them to one `Display`-only type
/// here loses no information any caller used.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SessionSetupError(String);

impl SessionSetupError {
    /// Wrap any error's `Display` output (typically `err.to_string` on the
    /// adapter's own typed error).
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

/// Establishes a live [`Session`] for a resolved connection config
/// Object-safe so it can be held as `Arc<dyn
/// SessionProvider>`.
///
/// Each method returns immediately with a handle in
/// `SessionStatus::Connecting` (SSH/RDP) or `Connected` (local, spawned
/// synchronously), while the thread-per-session model remains unchanged.
pub trait SessionProvider: Send + Sync {
    /// Spawn a local shell session.
    fn spawn_local(
        &self,
        settings: &LocalSettings,
        size: TerminalSize,
        options: TerminalOptions,
    ) -> Result<Box<dyn Session>, SessionSetupError>;

    /// Connect an SSH session. `verifier` decides unknown/mismatched host
    /// keys; the provider consults its own known-hosts store internally
    /// (unchanged defaults — see the memo).
    fn connect_ssh(
        &self,
        settings: &SshSettings,
        target: SessionNetworkTarget,
        auth: SshAuthInput,
        verifier: Arc<dyn HostKeyVerifier>,
        size: TerminalSize,
        options: TerminalOptions,
    ) -> Result<Box<dyn Session>, SessionSetupError>;

    /// Connect a Telnet session. Login is performed interactively through
    /// the terminal; there is no authentication or verifier parameter.
    fn connect_telnet(
        &self,
        settings: &TelnetSettings,
        target: SessionNetworkTarget,
        size: TerminalSize,
        options: TerminalOptions,
    ) -> Result<Box<dyn Session>, SessionSetupError>;

    /// Connect an RDP session. `verifier` decides unknown/changed server
    /// certificates; the provider consults its own persistent cert-trust
    /// store internally (unchanged defaults — see the memo).
    fn connect_rdp(
        &self,
        settings: &RdpSettings,
        target: SessionNetworkTarget,
        auth: RdpAuthInput,
        verifier: Arc<dyn CertVerifier>,
        endpoint_id: SessionEndpointId,
    ) -> Result<Box<dyn Session>, SessionSetupError>;
}

#[cfg(test)]
mod destination_tests {
    use super::*;

    #[test]
    fn approved_target_requires_nonempty_bounded_addresses_on_configured_port() {
        let empty = SessionNetworkTarget::ApprovedAddresses(Box::new([]));
        assert_eq!(empty.validate_for_port(22), Err(DestinationError::Denied));

        let wrong_port = SessionNetworkTarget::ApprovedAddresses(
            vec!["127.0.0.1:23".parse().unwrap()].into_boxed_slice(),
        );
        assert_eq!(
            wrong_port.validate_for_port(22),
            Err(DestinationError::Denied)
        );

        let oversized = SessionNetworkTarget::ApprovedAddresses(
            (0..=MAX_APPROVED_DESTINATION_ADDRESSES)
                .map(|n| format!("127.0.0.1:{}", 1000 + n).parse().unwrap())
                .collect::<Vec<SocketAddr>>()
                .into_boxed_slice(),
        );
        assert_eq!(
            oversized.validate_for_port(1000),
            Err(DestinationError::ResourceLimit)
        );
    }

    #[test]
    fn authorized_destination_is_already_an_explicit_address_allow_list() {
        let address: SocketAddr = "127.0.0.1:22".parse().unwrap();
        let authorized = AuthorizedDestination::new(
            "ssh.example.invalid".to_owned(),
            vec![address].into_boxed_slice(),
        )
        .unwrap();
        assert_eq!(authorized.normalized_host(), "ssh.example.invalid");
        assert_eq!(authorized.addresses(), &[address]);
        assert_eq!(
            authorized.into_network_target(),
            SessionNetworkTarget::ApprovedAddresses(vec![address].into_boxed_slice())
        );
    }

    #[test]
    fn approved_destination_rejects_zero_service_ports() {
        let target = SessionNetworkTarget::ApprovedAddresses(
            vec!["127.0.0.1:0".parse().unwrap()].into_boxed_slice(),
        );
        assert_eq!(target.validate_for_port(0), Err(DestinationError::Denied));
        assert_eq!(target.validate_for_port(22), Err(DestinationError::Denied));
        assert_eq!(
            AuthorizedDestination::new(
                "ssh.example.invalid".to_owned(),
                vec!["127.0.0.1:0".parse().unwrap()].into_boxed_slice(),
            ),
            Err(DestinationError::Denied)
        );
    }
}
