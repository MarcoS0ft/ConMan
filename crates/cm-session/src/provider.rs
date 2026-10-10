//! [`SessionProvider`] adapter.
//!
//! Builds concrete sessions for `cm-ui` and owns per-transport trust-store
//! construction (`KnownHosts`, `CertStore`). Callers therefore do not need to
//! know where either store lives or how it is initialized.

use std::path::PathBuf;
use std::sync::Arc;

use cm_core::rdp::{CertVerifier, RdpAuthInput};
use cm_core::session::Session;
use cm_core::session::SessionEndpointId;
use cm_core::session_ports::{
    SessionNetworkTarget, SessionProvider, SessionSetupError, TerminalOptions,
};
use cm_core::ssh::{HostKeyVerifier, SshAuthInput};
use cm_core::terminal::TerminalSize;
use cm_core::{LocalSettings, RdpSettings, SshSettings, StreamStagingBudget, TelnetSettings};

use crate::local::LocalTerminalSession;
use crate::rdp::{CertStore, RdpFramebufferLimits, RdpPointerPolicy, RdpSession};
use crate::ssh::{KnownHosts, SshTerminalSession};
use crate::telnet::TelnetTerminalSession;

/// Persistent SSH and RDP trust-store paths selected by the composition root.
///
/// Workspace-backed gateway providers use workspace-private paths and omit
/// the user's OpenSSH known-hosts file. Desktop composition may explicitly
/// select its per-user paths. The provider does not create or validate these
/// paths; the caller must prepare them under its own trust policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTrustStorePaths {
    pub ssh_known_hosts: PathBuf,
    pub ssh_user_known_hosts: Option<PathBuf>,
    pub rdp_cert_trust: PathBuf,
}

impl SessionTrustStorePaths {
    #[must_use]
    pub fn new(
        ssh_known_hosts: PathBuf,
        ssh_user_known_hosts: Option<PathBuf>,
        rdp_cert_trust: PathBuf,
    ) -> Self {
        Self {
            ssh_known_hosts,
            ssh_user_known_hosts,
            rdp_cert_trust,
        }
    }
}

/// `cm-session` [`SessionProvider`] using the explicitly selected trust paths.
#[derive(Debug)]
pub struct SessionProviderImpl {
    clipboard_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
    trust_store_paths: SessionTrustStorePaths,
    stream_staging: StreamStagingBudget,
    rdp_pointer_policy: RdpPointerPolicy,
    rdp_framebuffer_limits: RdpFramebufferLimits,
}

impl SessionProviderImpl {
    /// Construct the provider from explicit trust-store locations and the
    /// caller-owned session surface staging ledger.
    ///
    /// No filesystem setup is performed here; the composition root prepares
    /// and validates paths under the selected desktop or workspace policy.
    #[must_use]
    pub fn new(
        clipboard_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
        trust_store_paths: SessionTrustStorePaths,
        stream_staging: StreamStagingBudget,
        rdp_pointer_policy: RdpPointerPolicy,
        rdp_framebuffer_limits: RdpFramebufferLimits,
    ) -> Self {
        Self {
            clipboard_root,
            trust_store_paths,
            stream_staging,
            rdp_pointer_policy,
            rdp_framebuffer_limits,
        }
    }

    fn ssh_known_hosts(&self) -> KnownHosts {
        KnownHosts::with_paths(
            self.trust_store_paths.ssh_known_hosts.clone(),
            self.trust_store_paths.ssh_user_known_hosts.clone(),
        )
    }

    fn rdp_cert_store(&self) -> std::io::Result<Arc<CertStore>> {
        CertStore::new_persistent(self.trust_store_paths.rdp_cert_trust.clone())
    }
}

impl SessionProvider for SessionProviderImpl {
    fn spawn_local(
        &self,
        settings: &LocalSettings,
        size: TerminalSize,
        options: TerminalOptions,
    ) -> Result<Box<dyn Session>, SessionSetupError> {
        LocalTerminalSession::spawn(settings, size, options, self.stream_staging.clone())
            .map(|s| Box::new(s) as Box<dyn Session>)
            .map_err(|e| SessionSetupError::new(e.to_string()))
    }

    fn connect_ssh(
        &self,
        settings: &SshSettings,
        target: SessionNetworkTarget,
        auth: SshAuthInput,
        verifier: Arc<dyn HostKeyVerifier>,
        size: TerminalSize,
        options: TerminalOptions,
    ) -> Result<Box<dyn Session>, SessionSetupError> {
        SshTerminalSession::connect(
            settings,
            target,
            auth,
            verifier,
            self.ssh_known_hosts(),
            size,
            options,
            self.stream_staging.clone(),
        )
        .map(|s| Box::new(s) as Box<dyn Session>)
        .map_err(|e| SessionSetupError::new(e.to_string()))
    }

    fn connect_telnet(
        &self,
        settings: &TelnetSettings,
        target: SessionNetworkTarget,
        size: TerminalSize,
        options: TerminalOptions,
    ) -> Result<Box<dyn Session>, SessionSetupError> {
        TelnetTerminalSession::connect(settings, target, size, options, self.stream_staging.clone())
            .map(|session| Box::new(session) as Box<dyn Session>)
            .map_err(|error| SessionSetupError::new(error.to_string()))
    }

    fn connect_rdp(
        &self,
        settings: &RdpSettings,
        target: SessionNetworkTarget,
        auth: RdpAuthInput,
        verifier: Arc<dyn CertVerifier>,
        endpoint_id: SessionEndpointId,
    ) -> Result<Box<dyn Session>, SessionSetupError> {
        let cert_store = self
            .rdp_cert_store()
            .map_err(|error| SessionSetupError::new(error.to_string()))?;
        RdpSession::connect(
            settings,
            target,
            auth,
            verifier,
            cert_store,
            endpoint_id,
            self.clipboard_root.clone(),
            self.stream_staging.clone(),
            self.rdp_pointer_policy,
            self.rdp_framebuffer_limits,
        )
        .map(|s| Box::new(s) as Box<dyn Session>)
        .map_err(|e| SessionSetupError::new(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_uses_only_the_explicit_trust_store_paths() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("workspace")).unwrap();
        let paths = SessionTrustStorePaths::new(
            root.path().join("workspace/known_hosts"),
            None,
            root.path().join("workspace/rdp-cert-trust.json"),
        );
        let provider = SessionProviderImpl::new(
            None,
            paths.clone(),
            StreamStagingBudget::with_limit(1024 * 1024),
            RdpPointerPolicy::Enabled,
            RdpFramebufferLimits::native_desktop(),
        );
        assert_eq!(provider.trust_store_paths, paths);

        let known_hosts = format!("{:?}", provider.ssh_known_hosts());
        assert!(known_hosts.contains(&paths.ssh_known_hosts.display().to_string()));
        assert!(!known_hosts.contains(".ssh/known_hosts"));

        let cert_store = provider.rdp_cert_store().unwrap();
        cert_store
            .store("rdp.example.invalid", 3389, "SHA256:test")
            .unwrap();
        assert!(paths.rdp_cert_trust.exists());
        assert_eq!(
            CertStore::new_persistent(paths.rdp_cert_trust.clone())
                .unwrap()
                .lookup("rdp.example.invalid", 3389)
                .as_deref(),
            Some("SHA256:test")
        );
    }

    #[cfg(unix)]
    #[test]
    fn provider_fails_closed_when_rdp_trust_path_is_a_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let trust_path = root.path().join("rdp-cert-trust.json");
        symlink(root.path().join("absent.json"), &trust_path).unwrap();
        let paths = SessionTrustStorePaths::new(root.path().join("known_hosts"), None, trust_path);
        let provider = SessionProviderImpl::new(
            None,
            paths,
            StreamStagingBudget::with_limit(1024 * 1024),
            RdpPointerPolicy::Enabled,
            RdpFramebufferLimits::native_desktop(),
        );

        assert!(provider.rdp_cert_store().is_err());
    }
}
