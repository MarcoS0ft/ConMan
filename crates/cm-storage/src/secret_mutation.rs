//! Explicit SQLite transaction capability for secret-coordinated metadata.
//!
//! This layer never receives secret bytes and never calls a credential store.

use cm_core::{Connection, ConnectionId, Credential, CredentialId, RepositoryError};

/// Repository capability for mutations coordinated with an external secret
/// store by a higher-level owner.
pub trait SecretMutationRepository: Send + Sync {
    fn begin_secret_mutation(
        &self,
    ) -> Result<Box<dyn SecretMutationTransaction + '_>, RepositoryError>;
}

/// A write transaction whose metadata remains provisional until commit.
/// Dropping this owner without committing rolls back the SQLite transaction.
pub trait SecretMutationTransaction {
    fn get_connection(&self, id: ConnectionId) -> Result<Option<Connection>, RepositoryError>;
    fn upsert_connection(&mut self, value: &Connection) -> Result<ConnectionId, RepositoryError>;
    fn delete_connection(&mut self, id: ConnectionId) -> Result<(), RepositoryError>;
    fn get_credential(&self, id: CredentialId) -> Result<Option<Credential>, RepositoryError>;
    fn upsert_credential(&mut self, value: &Credential) -> Result<CredentialId, RepositoryError>;
    fn delete_credential(&mut self, id: CredentialId) -> Result<(), RepositoryError>;
    /// Consumes the transaction after proving SQLite returned to autocommit.
    fn rollback(self: Box<Self>) -> Result<(), RepositoryError>;
    fn commit(self: Box<Self>) -> Result<(), SecretCommitError>;
}

/// Outcome of a credential metadata commit.
#[derive(Debug, thiserror::Error)]
pub enum SecretCommitError {
    /// SQLite confirmed that the transaction was rolled back.
    #[error("credential metadata transaction was not committed")]
    NotCommitted(#[source] RepositoryError),
    /// SQLite's durable outcome could not be determined.
    #[error("credential metadata commit outcome is unknown")]
    Unknown,
}
