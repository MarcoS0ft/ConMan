use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cm_core::{
    AppStateRepository, ColorLabel, Connection, ConnectionId, ConnectionKind, ConnectionRepository,
    ConnectionSettings, Credential, CredentialFolder, CredentialFolderId, CredentialId,
    CredentialKind, CredentialPurpose, CredentialRef, CredentialSource, CredentialStore, Group,
    GroupId, RepositoryError,
};
use rusqlite::OptionalExtension as _;
use rusqlite::types::ValueRef;

use crate::error::StorageError;
use crate::migrations::run_migrations;
use crate::secret_mutation::{
    SecretCommitError, SecretMutationRepository, SecretMutationTransaction,
};

/// Maximum ancestor-walk depth when checking for cycles in either tree.
/// A valid (acyclic) tree of *N* nodes has paths of at most *N* steps; this
/// constant guards against walking an already-corrupt tree forever.
const MAX_TREE_DEPTH: usize = 1024;

/// Write-only view used by one connection import transaction.
///
/// Every method inserts a freshly remapped record. Dropping the transaction
/// without calling [`commit`](Self::commit) rolls the complete batch back.
pub trait ImportTransaction {
    fn insert_credential_folder(
        &mut self,
        folder: &CredentialFolder,
    ) -> Result<CredentialFolderId, RepositoryError>;
    fn insert_credential(
        &mut self,
        credential: &Credential,
    ) -> Result<CredentialId, RepositoryError>;
    fn insert_group(&mut self, group: &Group) -> Result<GroupId, RepositoryError>;
    fn insert_connection(
        &mut self,
        connection: &Connection,
    ) -> Result<ConnectionId, RepositoryError>;
    /// Confirms that the transaction was rolled back before returning `Ok`.
    fn rollback(self: Box<Self>) -> Result<(), RepositoryError>;
    /// Commits metadata, distinguishing a proven rollback from an unknown result.
    fn commit(self: Box<Self>) -> Result<(), ImportDatabaseCommitError>;
}

/// Outcome of an atomic import metadata commit.
#[derive(Debug, thiserror::Error)]
pub enum ImportDatabaseCommitError {
    /// The adapter confirmed that the transaction did not commit.
    #[error("import metadata transaction was not committed")]
    NotCommitted(#[source] RepositoryError),
    /// The adapter cannot determine whether the transaction committed.
    #[error("import metadata commit outcome is unknown")]
    Unknown,
}

/// Repository capability required by native and foreign connection imports.
///
/// It is separate from [`ConnectionRepository`] so ordinary CRUD adapters do
/// not accidentally claim atomic batch semantics they cannot provide.
pub trait AtomicImportRepository: Send + Sync {
    fn begin_import(&self) -> Result<Box<dyn ImportTransaction + '_>, RepositoryError>;
}

// SqliteRepository

/// SQLite-backed adapter implementing [`ConnectionRepository`].
///
/// The underlying [`rusqlite::Connection`] is `!Sync`; access is serialised via
/// a [`Mutex`]. All structural mutations run inside an explicit transaction.
pub struct SqliteRepository {
    conn: Mutex<rusqlite::Connection>,
    /// Optional keychain handle. When set, deleting a
    /// connection directly or through recursive group deletion also deletes
    /// its connection-scoped inline-secret keychain entry.
    credential_store: Option<Arc<dyn CredentialStore>>,
    secret_mutation_poisoned: AtomicBool,
    import_transaction_poisoned: AtomicBool,
    #[cfg(test)]
    secret_commit_unknown_after_success: AtomicBool,
    #[cfg(test)]
    fail_secret_rollback: AtomicBool,
    #[cfg(test)]
    fail_secret_begin_cleanup: AtomicBool,
    #[cfg(test)]
    import_commit_unknown_after_success: AtomicBool,
    #[cfg(test)]
    fail_import_rollback: AtomicBool,
}

impl std::fmt::Debug for SqliteRepository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteRepository").finish_non_exhaustive()
    }
}

impl SqliteRepository {
    /// Opens (or creates) a SQLite database at `path` and applies any pending
    /// schema migrations.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        let start = std::time::Instant::now();
        tracing::info!(path = %path.display(), "opening SQLite database");
        let conn = rusqlite::Connection::open(path).map_err(|e| {
            tracing::error!(path = %path.display(), error = %e, "failed to open database");
            StorageError::Open(e.to_string())
        })?;
        let repo = Self::initialize(conn)?;
        tracing::info!(
            path = %path.display(),
            elapsed_ms = start.elapsed().as_millis(),
            "database ready"
        );
        Ok(repo)
    }

    /// Opens an in-memory database (data is lost when the repository is
    /// dropped). Primarily for tests.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = rusqlite::Connection::open_in_memory()
            .map_err(|e| StorageError::Open(e.to_string()))?;
        Self::initialize(conn)
    }

    fn initialize(mut conn: rusqlite::Connection) -> Result<Self, StorageError> {
        // WAL is a no-op for in-memory DBs; silently ignored. A genuine
        // failure (e.g. a filesystem that doesn't support WAL) still falls
        // back to the default journal mode, but is worth a WARN.
        if conn.execute_batch("PRAGMA journal_mode=WAL;").is_err() {
            tracing::warn!("WAL journal mode unavailable; using default");
        }
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(|e| StorageError::Migration(e.to_string()))?;
        run_migrations(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            credential_store: None,
            secret_mutation_poisoned: AtomicBool::new(false),
            import_transaction_poisoned: AtomicBool::new(false),
            #[cfg(test)]
            secret_commit_unknown_after_success: AtomicBool::new(false),
            #[cfg(test)]
            fail_secret_rollback: AtomicBool::new(false),
            #[cfg(test)]
            fail_secret_begin_cleanup: AtomicBool::new(false),
            #[cfg(test)]
            import_commit_unknown_after_success: AtomicBool::new(false),
            #[cfg(test)]
            fail_import_rollback: AtomicBool::new(false),
        })
    }

    /// Attaches a [`CredentialStore`] so
    /// [`delete_connection`][ConnectionRepository::delete_connection] can
    /// also clean up the connection-scoped inline-secret keychain entry —
    /// the DB's `ON DELETE SET NULL` only handles the credential-**object**
    /// foreign key; an inline secret lives entirely outside SQLite
    /// (`CredentialRef::for_connection`) and must be deleted explicitly.
    /// Optional and purely additive: a repository with no store attached
    /// just skips this cleanup, matching earlier behavior exactly.
    #[must_use]
    pub fn with_credential_store(mut self, store: Arc<dyn CredentialStore>) -> Self {
        self.credential_store = Some(store);
        self
    }

    pub(super) fn lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, rusqlite::Connection>, RepositoryError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| RepositoryError::Backend(format!("mutex poisoned: {e}")))?;
        if self.secret_mutation_poisoned.load(Ordering::Acquire) {
            return Err(credential_transaction_error());
        }
        if self.import_transaction_poisoned.load(Ordering::Acquire) {
            return Err(import_transaction_error());
        }
        Ok(conn)
    }

    /// Reads only the closed connection-kind tag for a saved connection.
    /// Stored text is borrowed from SQLite and is never copied into an error.
    pub fn get_connection_kind(
        &self,
        id: ConnectionId,
    ) -> Result<Option<ConnectionKind>, RepositoryError> {
        let conn = self.lock()?;
        let mut statement = conn
            .prepare("SELECT kind FROM connections WHERE id = ?1")
            .map_err(map_err)?;
        let mut rows = statement.query([id.get()]).map_err(map_err)?;
        let Some(row) = rows.next().map_err(map_err)? else {
            return Ok(None);
        };
        let kind = match row.get_ref(0).map_err(map_err)? {
            ValueRef::Text(bytes) => match std::str::from_utf8(bytes).ok() {
                Some("rdp") => ConnectionKind::Rdp,
                Some("ssh") => ConnectionKind::Ssh,
                Some("telnet") => ConnectionKind::Telnet,
                Some("local") => ConnectionKind::LocalTerminal,
                _ => return Err(invalid_stored_connection_kind()),
            },
            _ => return Err(invalid_stored_connection_kind()),
        };
        Ok(Some(kind))
    }

    fn cleanup_connection_secrets(&self, ids: impl IntoIterator<Item = ConnectionId>) {
        let Some(store) = &self.credential_store else {
            return;
        };
        for id in ids {
            let key = CredentialRef::for_connection(id, CredentialPurpose::Password);
            if let Err(e) = store.delete(&key) {
                tracing::warn!(
                    connection_id = id.get(),
                    error = %e,
                    "failed to delete inline-secret keychain entry for deleted connection"
                );
            }
        }
    }
}

fn delete_group_rows(
    conn: &mut rusqlite::Connection,
    id: GroupId,
    reject_inline_secrets: bool,
) -> Result<Vec<ConnectionId>, RepositoryError> {
    let tx = conn.transaction().map_err(map_err)?;
    let groups = {
        let mut stmt = tx
            .prepare(
                "WITH RECURSIVE subtree(id, depth) AS (\
                     SELECT id, 0 FROM groups WHERE id = ?1 \
                     UNION ALL \
                     SELECT g.id, subtree.depth + 1 \
                     FROM groups g JOIN subtree ON g.parent_id = subtree.id\
                 ) \
                 SELECT id FROM subtree ORDER BY depth DESC, id DESC",
            )
            .map_err(map_err)?;
        stmt.query_map([id.get()], |row| row.get::<_, i64>(0))
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?
    };
    if groups.is_empty() {
        return Err(RepositoryError::NotFound);
    }

    if reject_inline_secrets {
        let has_inline_secret: bool = tx
            .query_row(
                "WITH RECURSIVE subtree(id) AS (\
                     SELECT id FROM groups WHERE id = ?1 \
                     UNION ALL \
                     SELECT g.id FROM groups g \
                     JOIN subtree ON g.parent_id = subtree.id\
                 ) \
                 SELECT EXISTS(\
                     SELECT 1 FROM connections c \
                     JOIN subtree ON c.group_id = subtree.id \
                     WHERE c.cred_source_kind = 'inline' AND c.inline_has_secret != 0\
                 )",
                [id.get()],
                |row| row.get(0),
            )
            .map_err(map_err)?;
        if has_inline_secret {
            return Err(RepositoryError::Conflict(
                "group subtree contains connection-scoped secrets".to_owned(),
            ));
        }
    }

    let connection_ids = {
        let mut stmt = tx
            .prepare(
                "WITH RECURSIVE subtree(id) AS (\
                     SELECT id FROM groups WHERE id = ?1 \
                     UNION ALL \
                     SELECT g.id FROM groups g \
                     JOIN subtree ON g.parent_id = subtree.id\
                 ) \
                 SELECT c.id FROM connections c \
                 JOIN subtree ON c.group_id = subtree.id \
                 ORDER BY c.id",
            )
            .map_err(map_err)?;
        stmt.query_map([id.get()], |row| row.get::<_, i64>(0))
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?
    };

    for connection_id in &connection_ids {
        tx.execute("DELETE FROM connections WHERE id = ?1", [connection_id])
            .map_err(map_err)?;
    }
    // The schema intentionally uses ON DELETE RESTRICT. Delete from leaves
    // toward the selected root to preserve that invariant.
    for group_id in groups {
        tx.execute("DELETE FROM groups WHERE id = ?1", [group_id])
            .map_err(map_err)?;
    }
    tx.commit().map_err(map_err)?;
    Ok(connection_ids.into_iter().map(ConnectionId::new).collect())
}

// ConnectionRepository implementation

impl ConnectionRepository for SqliteRepository {
    // Connections

    fn list_connections(&self) -> Result<Vec<Connection>, RepositoryError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, group_id, kind, name, settings_json, credential_id, \
                 cred_source_kind, inline_username, inline_domain, inline_has_secret, \
                 sort, created_at, updated_at, color \
                 FROM connections ORDER BY group_id, sort, id",
            )
            .map_err(map_err)?;
        let rows = stmt.query_map([], map_connection_row).map_err(map_err)?;
        rows.map(|r| r.map_err(map_err)?.into_connection())
            .collect()
    }

    fn get_connection(&self, id: ConnectionId) -> Result<Option<Connection>, RepositoryError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, group_id, kind, name, settings_json, credential_id, \
             cred_source_kind, inline_username, inline_domain, inline_has_secret, \
             sort, created_at, updated_at, color \
             FROM connections WHERE id = ?1",
            [id.get()],
            map_connection_row,
        )
        .optional()
        .map_err(map_err)?
        .map(|r| r.into_connection())
        .transpose()
    }

    fn upsert_connection(&self, c: &Connection) -> Result<ConnectionId, RepositoryError> {
        let conn = self.lock()?;
        let kind_str = connection_kind_str(c.kind);
        let settings_json = serde_json::to_string(&c.settings)
            .map_err(|e| RepositoryError::Backend(e.to_string()))?;
        let (host, port) = extract_host_port(&c.settings);
        let (cred_source_kind, credential_id, inline_username, inline_domain, inline_has_secret) =
            cred_source_columns(&c.credential_source);
        let color = c.color.map(|label| label.as_str());

        if c.id.is_unsaved() {
            conn.execute(
                "INSERT INTO connections \
                 (group_id, kind, name, host, port, settings_json, credential_id, \
                  cred_source_kind, inline_username, inline_domain, inline_has_secret, \
                  sort, created_at, updated_at, color) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                rusqlite::params![
                    c.group_id.map(|g| g.get()),
                    kind_str,
                    c.name,
                    host,
                    port,
                    settings_json,
                    credential_id,
                    cred_source_kind,
                    inline_username,
                    inline_domain,
                    inline_has_secret,
                    c.sort,
                    c.created_at,
                    c.updated_at,
                    color,
                ],
            )
            .map_err(map_err)?;
            Ok(ConnectionId::new(conn.last_insert_rowid()))
        } else {
            let rows = conn
                .execute(
                    "UPDATE connections SET \
                     group_id=?1, kind=?2, name=?3, host=?4, port=?5, \
                     settings_json=?6, credential_id=?7, cred_source_kind=?8, \
                     inline_username=?9, inline_domain=?10, inline_has_secret=?11, \
                     sort=?12, updated_at=?13, color=?14 \
                     WHERE id=?15",
                    rusqlite::params![
                        c.group_id.map(|g| g.get()),
                        kind_str,
                        c.name,
                        host,
                        port,
                        settings_json,
                        credential_id,
                        cred_source_kind,
                        inline_username,
                        inline_domain,
                        inline_has_secret,
                        c.sort,
                        c.updated_at,
                        color,
                        c.id.get(),
                    ],
                )
                .map_err(map_err)?;
            if rows == 0 {
                return Err(RepositoryError::NotFound);
            }
            Ok(c.id)
        }
    }

    fn delete_connection(&self, id: ConnectionId) -> Result<(), RepositoryError> {
        {
            let conn = self.lock()?;
            let rows = conn
                .execute("DELETE FROM connections WHERE id = ?1", [id.get()])
                .map_err(map_err)?;
            if rows == 0 {
                return Err(RepositoryError::NotFound);
            }
        } // release the SQLite lock before touching the (unrelated) keychain

        // inline secrets live outside SQLite. Cleanup is
        // best-effort because the database deletion has already committed.
        self.cleanup_connection_secrets([id]);
        Ok(())
    }

    fn move_connection(
        &self,
        id: ConnectionId,
        new_group: Option<GroupId>,
        new_sort: i64,
    ) -> Result<(), RepositoryError> {
        let conn = self.lock()?;
        let rows = conn
            .execute(
                "UPDATE connections SET group_id=?1, sort=?2 WHERE id=?3",
                rusqlite::params![new_group.map(|g| g.get()), new_sort, id.get()],
            )
            .map_err(map_err)?;
        if rows == 0 {
            return Err(RepositoryError::NotFound);
        }
        Ok(())
    }

    // Groups

    fn list_groups(&self) -> Result<Vec<Group>, RepositoryError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, parent_id, name, sort, default_credential_id, color \
                 FROM groups ORDER BY parent_id, sort, id",
            )
            .map_err(map_err)?;
        let rows = stmt.query_map([], map_group_row).map_err(map_err)?;
        rows.map(|r| r.map_err(map_err)).collect()
    }

    fn get_group(&self, id: GroupId) -> Result<Option<Group>, RepositoryError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, parent_id, name, sort, default_credential_id, color \
             FROM groups WHERE id = ?1",
            [id.get()],
            map_group_row,
        )
        .optional()
        .map_err(map_err)
    }

    fn upsert_group(&self, group: &Group) -> Result<GroupId, RepositoryError> {
        let conn = self.lock()?;
        let color = group.color.map(|label| label.as_str());
        if group.id.is_unsaved() {
            // New groups never have descendants, so no cycle is possible.
            conn.execute(
                "INSERT INTO groups (parent_id, name, sort, default_credential_id, color) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    group.parent_id.map(|p| p.get()),
                    group.name,
                    group.sort,
                    group.default_credential.map(|c| c.get()),
                    color,
                ],
            )
            .map_err(map_err)?;
            Ok(GroupId::new(conn.last_insert_rowid()))
        } else {
            // Updating an existing group: check for cycles if the parent is changing.
            if would_create_group_cycle(&conn, group.id, group.parent_id)? {
                return Err(RepositoryError::Conflict(format!(
                    "reparenting group {} would create a cycle",
                    group.id.get()
                )));
            }
            let rows = conn
                .execute(
                    "UPDATE groups SET parent_id=?1, name=?2, sort=?3, \
                     default_credential_id=?4, color=?5 WHERE id=?6",
                    rusqlite::params![
                        group.parent_id.map(|p| p.get()),
                        group.name,
                        group.sort,
                        group.default_credential.map(|c| c.get()),
                        color,
                        group.id.get(),
                    ],
                )
                .map_err(map_err)?;
            if rows == 0 {
                return Err(RepositoryError::NotFound);
            }
            Ok(group.id)
        }
    }

    fn delete_group(&self, id: GroupId) -> Result<(), RepositoryError> {
        let deleted_connection_ids = {
            let mut conn = self.lock()?;
            delete_group_rows(&mut conn, id, false)?
        }; // release SQLite before touching the unrelated keychain backend

        self.cleanup_connection_secrets(deleted_connection_ids);
        Ok(())
    }

    fn delete_group_metadata_only(&self, id: GroupId) -> Result<(), RepositoryError> {
        let mut conn = self.lock()?;
        delete_group_rows(&mut conn, id, true)?;
        Ok(())
    }

    fn move_group(
        &self,
        id: GroupId,
        new_parent: Option<GroupId>,
        new_sort: i64,
    ) -> Result<(), RepositoryError> {
        let conn = self.lock()?;

        if would_create_group_cycle(&conn, id, new_parent)? {
            return Err(RepositoryError::Conflict(format!(
                "moving group {} under {:?} would create a cycle",
                id.get(),
                new_parent.map(|p| p.get()),
            )));
        }

        let rows = conn
            .execute(
                "UPDATE groups SET parent_id=?1, sort=?2 WHERE id=?3",
                rusqlite::params![new_parent.map(|p| p.get()), new_sort, id.get()],
            )
            .map_err(map_err)?;
        if rows == 0 {
            return Err(RepositoryError::NotFound);
        }
        Ok(())
    }

    // Credentials

    fn list_credentials(&self) -> Result<Vec<Credential>, RepositoryError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, folder_id, name, kind, username \
                 FROM credentials ORDER BY folder_id, id",
            )
            .map_err(map_err)?;
        let rows = stmt.query_map([], map_credential_row).map_err(map_err)?;
        rows.map(|r| r.map_err(map_err)).collect()
    }

    fn get_credential(&self, id: CredentialId) -> Result<Option<Credential>, RepositoryError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, folder_id, name, kind, username \
             FROM credentials WHERE id = ?1",
            [id.get()],
            map_credential_row,
        )
        .optional()
        .map_err(map_err)
    }

    fn upsert_credential(&self, cred: &Credential) -> Result<CredentialId, RepositoryError> {
        let conn = self.lock()?;
        let kind_str = credential_kind_str(cred.kind);

        if cred.id.is_unsaved() {
            conn.execute(
                "INSERT INTO credentials (folder_id, name, kind, username) \
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    cred.folder_id.map(|f| f.get()),
                    cred.name,
                    kind_str,
                    cred.username,
                ],
            )
            .map_err(map_err)?;
            Ok(CredentialId::new(conn.last_insert_rowid()))
        } else {
            let rows = conn
                .execute(
                    "UPDATE credentials SET folder_id=?1, name=?2, kind=?3, username=?4 \
                     WHERE id=?5",
                    rusqlite::params![
                        cred.folder_id.map(|f| f.get()),
                        cred.name,
                        kind_str,
                        cred.username,
                        cred.id.get(),
                    ],
                )
                .map_err(map_err)?;
            if rows == 0 {
                return Err(RepositoryError::NotFound);
            }
            Ok(cred.id)
        }
    }

    fn delete_credential(&self, id: CredentialId) -> Result<(), RepositoryError> {
        let conn = self.lock()?;
        // ON DELETE SET NULL on connections.credential_id and
        // groups.default_credential_id is handled by the FK constraint.
        let rows = conn
            .execute("DELETE FROM credentials WHERE id = ?1", [id.get()])
            .map_err(map_err)?;
        if rows == 0 {
            return Err(RepositoryError::NotFound);
        }
        Ok(())
    }

    // Credential folders

    fn list_credential_folders(&self) -> Result<Vec<CredentialFolder>, RepositoryError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, parent_id, name, sort \
                 FROM credential_folders ORDER BY parent_id, sort, id",
            )
            .map_err(map_err)?;
        let rows = stmt.query_map([], map_folder_row).map_err(map_err)?;
        rows.map(|r| r.map_err(map_err)).collect()
    }

    fn get_credential_folder(
        &self,
        id: CredentialFolderId,
    ) -> Result<Option<CredentialFolder>, RepositoryError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, parent_id, name, sort \
             FROM credential_folders WHERE id = ?1",
            [id.get()],
            map_folder_row,
        )
        .optional()
        .map_err(map_err)
    }

    fn upsert_credential_folder(
        &self,
        folder: &CredentialFolder,
    ) -> Result<CredentialFolderId, RepositoryError> {
        let conn = self.lock()?;

        if folder.id.is_unsaved() {
            conn.execute(
                "INSERT INTO credential_folders (parent_id, name, sort) \
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![folder.parent_id.map(|p| p.get()), folder.name, folder.sort,],
            )
            .map_err(map_err)?;
            Ok(CredentialFolderId::new(conn.last_insert_rowid()))
        } else {
            if would_create_folder_cycle(&conn, folder.id, folder.parent_id)? {
                return Err(RepositoryError::Conflict(format!(
                    "reparenting folder {} would create a cycle",
                    folder.id.get()
                )));
            }
            let rows = conn
                .execute(
                    "UPDATE credential_folders SET parent_id=?1, name=?2, sort=?3 \
                     WHERE id=?4",
                    rusqlite::params![
                        folder.parent_id.map(|p| p.get()),
                        folder.name,
                        folder.sort,
                        folder.id.get(),
                    ],
                )
                .map_err(map_err)?;
            if rows == 0 {
                return Err(RepositoryError::NotFound);
            }
            Ok(folder.id)
        }
    }

    fn delete_credential_folder(&self, id: CredentialFolderId) -> Result<(), RepositoryError> {
        let conn = self.lock()?;

        // Block if there are sub-folders.
        let sub_folders: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM credential_folders WHERE parent_id = ?1",
                [id.get()],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        if sub_folders > 0 {
            return Err(RepositoryError::Conflict(
                "folder has sub-folders; move or delete them first".into(),
            ));
        }

        // Block if there are credentials in the folder.
        let cred_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM credentials WHERE folder_id = ?1",
                [id.get()],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        if cred_count > 0 {
            return Err(RepositoryError::Conflict(
                "folder has credentials; move or delete them first".into(),
            ));
        }

        let rows = conn
            .execute("DELETE FROM credential_folders WHERE id = ?1", [id.get()])
            .map_err(map_err)?;
        if rows == 0 {
            return Err(RepositoryError::NotFound);
        }
        Ok(())
    }

    fn move_credential_folder(
        &self,
        id: CredentialFolderId,
        new_parent: Option<CredentialFolderId>,
        new_sort: i64,
    ) -> Result<(), RepositoryError> {
        let conn = self.lock()?;

        if would_create_folder_cycle(&conn, id, new_parent)? {
            return Err(RepositoryError::Conflict(format!(
                "moving folder {} under {:?} would create a cycle",
                id.get(),
                new_parent.map(|p| p.get()),
            )));
        }

        let rows = conn
            .execute(
                "UPDATE credential_folders SET parent_id=?1, sort=?2 WHERE id=?3",
                rusqlite::params![new_parent.map(|p| p.get()), new_sort, id.get()],
            )
            .map_err(map_err)?;
        if rows == 0 {
            return Err(RepositoryError::NotFound);
        }
        Ok(())
    }

    // Inheritance resolution

    fn resolve_effective_credential(
        &self,
        conn_id: ConnectionId,
    ) -> Result<Option<CredentialId>, RepositoryError> {
        let conn = self.lock()?;

        // Fetch the connection's own credential-source kind/id and its group.
        let row: Option<(String, Option<i64>, Option<i64>)> = conn
            .query_row(
                "SELECT cred_source_kind, credential_id, group_id FROM connections WHERE id = ?1",
                [conn_id.get()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(map_err)?;

        let (kind, explicit_cred, mut current_group) = row.ok_or(RepositoryError::NotFound)?;

        // An explicit, non-inherit source resolves (or doesn't) immediately —
        // mirrors `cm_core::resolve_effective_credential`'s match on
        // `CredentialSource`: `Object` wins directly, `Inline`/`Prompt` never
        // fall back to the group chain. Only `Inherit` (the default, and any
        // unrecognized/legacy value) falls through to the walk below.
        match kind.as_str() {
            "object" => return Ok(explicit_cred.map(CredentialId::new)),
            "inline" | "prompt" => return Ok(None),
            _ => {}
        }

        // Walk up the ancestor group chain, bounded for cycle safety.
        for _ in 0..MAX_TREE_DEPTH {
            let gid = match current_group {
                None => return Ok(None),
                Some(g) => g,
            };

            let group_row: Option<(Option<i64>, Option<i64>)> = conn
                .query_row(
                    "SELECT default_credential_id, parent_id FROM groups WHERE id = ?1",
                    [gid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(map_err)?;

            let (default_cred, parent_id) = match group_row {
                None => return Ok(None), // group row missing; treat as root
                Some(pair) => pair,
            };

            if let Some(cid) = default_cred {
                return Ok(Some(CredentialId::new(cid)));
            }
            current_group = parent_id;
        }

        // Exceeded MAX_TREE_DEPTH: assume no credential rather than looping.
        Ok(None)
    }

    // Recent connections

    fn record_recent(&self, id: ConnectionId, opened_at: i64) -> Result<(), RepositoryError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO recents (connection_id, opened_at) VALUES (?1, ?2) \
             ON CONFLICT(connection_id) DO UPDATE SET opened_at = excluded.opened_at",
            rusqlite::params![id.get(), opened_at],
        )
        .map_err(map_err)?;
        Ok(())
    }

    fn list_recents(&self, limit: usize) -> Result<Vec<(ConnectionId, i64)>, RepositoryError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT connection_id, opened_at FROM recents ORDER BY opened_at DESC LIMIT ?1",
            )
            .map_err(map_err)?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(rusqlite::params![limit], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(map_err)?;
        rows.map(|r| {
            r.map(|(id, ts)| (ConnectionId::new(id), ts))
                .map_err(map_err)
        })
        .collect()
    }
}

impl AppStateRepository for SqliteRepository {
    fn get_state(&self, key: &str) -> Result<Option<String>, RepositoryError> {
        let conn = self.lock()?;
        conn.query_row("SELECT value FROM app_state WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .optional()
        .map_err(map_err)
    }

    fn set_state(&self, key: &str, value: &str) -> Result<(), RepositoryError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO app_state (key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [key, value],
        )
        .map_err(map_err)?;
        Ok(())
    }

    fn delete_state(&self, key: &str) -> Result<(), RepositoryError> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM app_state WHERE key = ?1", [key])
            .map_err(map_err)?;
        Ok(())
    }
}

struct SqliteImportTransaction<'a> {
    conn: std::sync::MutexGuard<'a, rusqlite::Connection>,
    poisoned: &'a AtomicBool,
    completed: bool,
    #[cfg(test)]
    report_unknown_after_success: bool,
    #[cfg(test)]
    fail_rollback: &'a AtomicBool,
}

impl SqliteImportTransaction<'_> {
    fn rollback_and_confirm(&mut self) -> bool {
        #[cfg(test)]
        if self.fail_rollback.swap(false, Ordering::Relaxed) {
            return false;
        }
        self.conn.execute_batch("ROLLBACK").is_ok() && self.conn.is_autocommit()
    }

    fn poison(&self) {
        self.poisoned.store(true, Ordering::Release);
        tracing::error!("import metadata transaction outcome could not be confirmed");
    }
}

impl Drop for SqliteImportTransaction<'_> {
    fn drop(&mut self) {
        if !self.completed && !self.conn.is_autocommit() && !self.rollback_and_confirm() {
            self.poison();
        }
    }
}

impl ImportTransaction for SqliteImportTransaction<'_> {
    fn insert_credential_folder(
        &mut self,
        folder: &CredentialFolder,
    ) -> Result<CredentialFolderId, RepositoryError> {
        self.conn
            .execute(
                "INSERT INTO credential_folders (parent_id, name, sort) VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    folder.parent_id.map(|id| id.get()),
                    folder.name,
                    folder.sort
                ],
            )
            .map_err(map_err)?;
        Ok(CredentialFolderId::new(self.conn.last_insert_rowid()))
    }

    fn insert_credential(
        &mut self,
        credential: &Credential,
    ) -> Result<CredentialId, RepositoryError> {
        self.conn
            .execute(
                "INSERT INTO credentials (folder_id, name, kind, username) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    credential.folder_id.map(|id| id.get()),
                    credential.name,
                    credential_kind_str(credential.kind),
                    credential.username,
                ],
            )
            .map_err(map_err)?;
        Ok(CredentialId::new(self.conn.last_insert_rowid()))
    }

    fn insert_group(&mut self, group: &Group) -> Result<GroupId, RepositoryError> {
        self.conn
            .execute(
                "INSERT INTO groups (parent_id, name, sort, default_credential_id, color) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    group.parent_id.map(|id| id.get()),
                    group.name,
                    group.sort,
                    group.default_credential.map(|id| id.get()),
                    group.color.map(|label| label.as_str()),
                ],
            )
            .map_err(map_err)?;
        Ok(GroupId::new(self.conn.last_insert_rowid()))
    }

    fn insert_connection(
        &mut self,
        connection: &Connection,
    ) -> Result<ConnectionId, RepositoryError> {
        let settings_json = serde_json::to_string(&connection.settings)
            .map_err(|error| RepositoryError::Backend(error.to_string()))?;
        let (host, port) = extract_host_port(&connection.settings);
        let (source_kind, credential_id, username, domain, has_secret) =
            cred_source_columns(&connection.credential_source);
        self.conn
            .execute(
                "INSERT INTO connections \
                 (group_id, kind, name, host, port, settings_json, credential_id, \
                  cred_source_kind, inline_username, inline_domain, inline_has_secret, \
                  sort, created_at, updated_at, color) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                rusqlite::params![
                    connection.group_id.map(|id| id.get()),
                    connection_kind_str(connection.kind),
                    connection.name,
                    host,
                    port,
                    settings_json,
                    credential_id,
                    source_kind,
                    username,
                    domain,
                    has_secret,
                    connection.sort,
                    connection.created_at,
                    connection.updated_at,
                    connection.color.map(|label| label.as_str()),
                ],
            )
            .map_err(map_err)?;
        Ok(ConnectionId::new(self.conn.last_insert_rowid()))
    }

    fn rollback(mut self: Box<Self>) -> Result<(), RepositoryError> {
        if self.conn.is_autocommit() || self.rollback_and_confirm() {
            self.completed = true;
            return Ok(());
        }
        self.completed = true;
        self.poison();
        Err(import_transaction_error())
    }

    fn commit(mut self: Box<Self>) -> Result<(), ImportDatabaseCommitError> {
        if let Err(error) = self.conn.execute_batch("COMMIT") {
            let error = map_err(error);
            if !self.conn.is_autocommit() && self.rollback_and_confirm() {
                self.completed = true;
                return Err(ImportDatabaseCommitError::NotCommitted(error));
            }
            self.completed = true;
            self.poison();
            return Err(ImportDatabaseCommitError::Unknown);
        }
        self.completed = true;
        if !self.conn.is_autocommit() {
            self.poison();
            return Err(ImportDatabaseCommitError::Unknown);
        }
        #[cfg(test)]
        if self.report_unknown_after_success {
            self.poison();
            return Err(ImportDatabaseCommitError::Unknown);
        }
        Ok(())
    }
}

impl AtomicImportRepository for SqliteRepository {
    fn begin_import(&self) -> Result<Box<dyn ImportTransaction + '_>, RepositoryError> {
        let conn = self.lock()?;
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_err)?;
        Ok(Box::new(SqliteImportTransaction {
            conn,
            poisoned: &self.import_transaction_poisoned,
            completed: false,
            #[cfg(test)]
            report_unknown_after_success: self
                .import_commit_unknown_after_success
                .swap(false, Ordering::Relaxed),
            #[cfg(test)]
            fail_rollback: &self.fail_import_rollback,
        }))
    }
}

struct SqliteSecretMutationTransaction<'a> {
    conn: std::sync::MutexGuard<'a, rusqlite::Connection>,
    poisoned: &'a AtomicBool,
    completed: bool,
    #[cfg(test)]
    report_unknown_after_commit: bool,
    #[cfg(test)]
    fail_rollback: &'a AtomicBool,
}

impl SqliteSecretMutationTransaction<'_> {
    fn rollback_and_confirm(&mut self) -> bool {
        #[cfg(test)]
        if self.fail_rollback.swap(false, Ordering::Relaxed) {
            return false;
        }
        self.conn.execute_batch("ROLLBACK").is_ok() && self.conn.is_autocommit()
    }

    fn poison(&self) {
        self.poisoned.store(true, Ordering::Release);
        tracing::error!("credential metadata transaction could not confirm rollback");
    }
}

impl Drop for SqliteSecretMutationTransaction<'_> {
    fn drop(&mut self) {
        if !self.completed && !self.conn.is_autocommit() && !self.rollback_and_confirm() {
            self.poison();
        }
    }
}

impl SecretMutationTransaction for SqliteSecretMutationTransaction<'_> {
    fn get_connection(&self, id: ConnectionId) -> Result<Option<Connection>, RepositoryError> {
        self.conn
            .query_row(
                "SELECT id, group_id, kind, name, settings_json, credential_id, \
                 cred_source_kind, inline_username, inline_domain, inline_has_secret, \
                 sort, created_at, updated_at, color \
                 FROM connections WHERE id = ?1",
                [id.get()],
                map_connection_row,
            )
            .optional()
            .map_err(|_| secret_mutation_transaction_error())?
            .map(|row| row.into_connection())
            .transpose()
            .map_err(|_| secret_mutation_transaction_error())
    }

    fn upsert_connection(
        &mut self,
        connection: &Connection,
    ) -> Result<ConnectionId, RepositoryError> {
        let kind = connection_kind_str(connection.kind);
        let settings_json = serde_json::to_string(&connection.settings)
            .map_err(|_| secret_mutation_transaction_error())?;
        let (host, port) = extract_host_port(&connection.settings);
        let (source_kind, credential_id, inline_username, inline_domain, inline_has_secret) =
            cred_source_columns(&connection.credential_source);
        let color = connection.color.map(|label| label.as_str());

        if connection.id.is_unsaved() {
            self.conn
                .execute(
                    "INSERT INTO connections \
                     (group_id, kind, name, host, port, settings_json, credential_id, \
                      cred_source_kind, inline_username, inline_domain, inline_has_secret, \
                      sort, created_at, updated_at, color) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    rusqlite::params![
                        connection.group_id.map(|group| group.get()),
                        kind,
                        connection.name,
                        host,
                        port,
                        settings_json,
                        credential_id,
                        source_kind,
                        inline_username,
                        inline_domain,
                        inline_has_secret,
                        connection.sort,
                        connection.created_at,
                        connection.updated_at,
                        color,
                    ],
                )
                .map_err(|_| secret_mutation_transaction_error())?;
            Ok(ConnectionId::new(self.conn.last_insert_rowid()))
        } else {
            let rows = self
                .conn
                .execute(
                    "UPDATE connections SET \
                     group_id=?1, kind=?2, name=?3, host=?4, port=?5, \
                     settings_json=?6, credential_id=?7, cred_source_kind=?8, \
                     inline_username=?9, inline_domain=?10, inline_has_secret=?11, \
                     sort=?12, updated_at=?13, color=?14 \
                     WHERE id=?15",
                    rusqlite::params![
                        connection.group_id.map(|group| group.get()),
                        kind,
                        connection.name,
                        host,
                        port,
                        settings_json,
                        credential_id,
                        source_kind,
                        inline_username,
                        inline_domain,
                        inline_has_secret,
                        connection.sort,
                        connection.updated_at,
                        color,
                        connection.id.get(),
                    ],
                )
                .map_err(|_| secret_mutation_transaction_error())?;
            if rows == 0 {
                return Err(RepositoryError::NotFound);
            }
            Ok(connection.id)
        }
    }

    fn delete_connection(&mut self, id: ConnectionId) -> Result<(), RepositoryError> {
        let rows = self
            .conn
            .execute("DELETE FROM connections WHERE id = ?1", [id.get()])
            .map_err(|_| secret_mutation_transaction_error())?;
        if rows == 0 {
            return Err(RepositoryError::NotFound);
        }
        Ok(())
    }

    fn get_credential(&self, id: CredentialId) -> Result<Option<Credential>, RepositoryError> {
        self.conn
            .query_row(
                "SELECT id, folder_id, name, kind, username FROM credentials WHERE id = ?1",
                [id.get()],
                map_credential_row,
            )
            .optional()
            .map_err(|_| credential_transaction_error())
    }

    fn upsert_credential(
        &mut self,
        credential: &Credential,
    ) -> Result<CredentialId, RepositoryError> {
        let kind = credential_kind_str(credential.kind);
        if credential.id.is_unsaved() {
            self.conn
                .execute(
                    "INSERT INTO credentials (folder_id, name, kind, username) \
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        credential.folder_id.map(|id| id.get()),
                        credential.name,
                        kind,
                        credential.username,
                    ],
                )
                .map_err(|_| credential_transaction_error())?;
            Ok(CredentialId::new(self.conn.last_insert_rowid()))
        } else {
            let changed = self
                .conn
                .execute(
                    "UPDATE credentials SET folder_id=?1, name=?2, kind=?3, username=?4 \
                     WHERE id=?5",
                    rusqlite::params![
                        credential.folder_id.map(|id| id.get()),
                        credential.name,
                        kind,
                        credential.username,
                        credential.id.get(),
                    ],
                )
                .map_err(|_| credential_transaction_error())?;
            if changed == 0 {
                return Err(RepositoryError::NotFound);
            }
            Ok(credential.id)
        }
    }

    fn delete_credential(&mut self, id: CredentialId) -> Result<(), RepositoryError> {
        let changed = self
            .conn
            .execute("DELETE FROM credentials WHERE id = ?1", [id.get()])
            .map_err(|_| credential_transaction_error())?;
        if changed == 0 {
            return Err(RepositoryError::NotFound);
        }
        Ok(())
    }

    fn rollback(mut self: Box<Self>) -> Result<(), RepositoryError> {
        if self.conn.is_autocommit() || self.rollback_and_confirm() {
            self.completed = true;
            return Ok(());
        }
        self.completed = true;
        self.poison();
        Err(credential_transaction_error())
    }

    fn commit(mut self: Box<Self>) -> Result<(), SecretCommitError> {
        if self.conn.execute_batch("COMMIT").is_err() {
            if self.conn.is_autocommit() {
                self.completed = true;
                return Err(SecretCommitError::Unknown);
            }
            if self.rollback_and_confirm() {
                self.completed = true;
                return Err(SecretCommitError::NotCommitted(
                    credential_transaction_error(),
                ));
            }
            self.completed = true;
            self.poison();
            return Err(SecretCommitError::Unknown);
        }
        self.completed = true;
        if !self.conn.is_autocommit() {
            self.poison();
            return Err(SecretCommitError::Unknown);
        }
        #[cfg(test)]
        if self.report_unknown_after_commit {
            return Err(SecretCommitError::Unknown);
        }
        Ok(())
    }
}

impl SecretMutationRepository for SqliteRepository {
    fn begin_secret_mutation(
        &self,
    ) -> Result<Box<dyn SecretMutationTransaction + '_>, RepositoryError> {
        let conn = self.lock()?;
        let begin_result = conn.execute_batch("BEGIN IMMEDIATE");
        #[cfg(test)]
        let injected_begin_failure = self
            .fail_secret_begin_cleanup
            .swap(false, Ordering::Relaxed);
        #[cfg(not(test))]
        let injected_begin_failure = false;
        if begin_result.is_err() || injected_begin_failure {
            // BEGIN cannot commit metadata. If SQLite unexpectedly left a
            // transaction active, close it before releasing the mutex.
            if !conn.is_autocommit() {
                #[cfg(test)]
                let rollback_ok = !self.fail_secret_rollback.swap(false, Ordering::Relaxed)
                    && conn.execute_batch("ROLLBACK").is_ok()
                    && conn.is_autocommit();
                #[cfg(not(test))]
                let rollback_ok = conn.execute_batch("ROLLBACK").is_ok() && conn.is_autocommit();
                if !rollback_ok {
                    self.secret_mutation_poisoned.store(true, Ordering::Release);
                }
            }
            return Err(credential_transaction_error());
        }
        Ok(Box::new(SqliteSecretMutationTransaction {
            conn,
            poisoned: &self.secret_mutation_poisoned,
            completed: false,
            #[cfg(test)]
            report_unknown_after_commit: self
                .secret_commit_unknown_after_success
                .swap(false, std::sync::atomic::Ordering::Relaxed),
            #[cfg(test)]
            fail_rollback: &self.fail_secret_rollback,
        }))
    }
}

fn credential_transaction_error() -> RepositoryError {
    RepositoryError::Backend("credential metadata transaction failed".to_owned())
}

fn secret_mutation_transaction_error() -> RepositoryError {
    RepositoryError::Backend("secret-coordinated metadata transaction failed".to_owned())
}

fn import_transaction_error() -> RepositoryError {
    RepositoryError::Backend("import metadata transaction failed".to_owned())
}

// Row mappers

/// Intermediate representation of a `connections` row. Deferred conversion
/// to [`Connection`] lets us return [`rusqlite::Error`] from the closure and
/// propagate richer [`RepositoryError`]s later.
struct ConnectionRow {
    id: i64,
    group_id: Option<i64>,
    kind_str: String,
    name: String,
    settings_json: String,
    credential_id: Option<i64>,
    cred_source_kind: String,
    inline_username: Option<String>,
    inline_domain: Option<String>,
    inline_has_secret: i64,
    sort: i64,
    created_at: i64,
    updated_at: i64,
    color: Option<ColorLabel>,
}

impl ConnectionRow {
    fn into_connection(self) -> Result<Connection, RepositoryError> {
        let kind = parse_connection_kind(&self.kind_str)?;
        let mut settings: ConnectionSettings =
            serde_json::from_str(&self.settings_json).map_err(|e| {
                RepositoryError::Backend(format!(
                    "corrupt settings_json for connection {}: {e}",
                    self.id
                ))
            })?;
        if let ConnectionSettings::Ssh(ssh) = &mut settings {
            ssh.sanitize_from_storage();
        }
        let credential_source = parse_credential_source(
            &self.cred_source_kind,
            self.credential_id,
            self.inline_username,
            self.inline_domain,
            self.inline_has_secret,
        )
        .map_err(|e| {
            RepositoryError::Backend(format!(
                "corrupt credential source for connection {}: {e}",
                self.id
            ))
        })?;
        // Validate kind/settings agreement defensively (untrusted DB content).
        Connection::new(
            ConnectionId::new(self.id),
            self.group_id.map(GroupId::new),
            self.name,
            kind,
            settings,
            credential_source,
            self.sort,
            self.created_at,
            self.updated_at,
        )
        .map(|connection| connection.with_color(self.color))
        .map_err(|e| {
            RepositoryError::Backend(format!(
                "domain validation error for connection {}: {e}",
                self.id
            ))
        })
    }
}

fn map_connection_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConnectionRow> {
    Ok(ConnectionRow {
        id: row.get(0)?,
        group_id: row.get(1)?,
        kind_str: row.get(2)?,
        name: row.get(3)?,
        settings_json: row.get(4)?,
        credential_id: row.get(5)?,
        cred_source_kind: row.get(6)?,
        inline_username: row.get(7)?,
        inline_domain: row.get(8)?,
        inline_has_secret: row.get(9)?,
        sort: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
        color: parse_color_cell(row, 13)?,
    })
}

/// Fail-soft parser for a nullable `color TEXT` cell: unknown labels, non-UTF-8
/// bytes, or non-text SQLite values load as `None` without failing the query.
fn parse_color_cell(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<ColorLabel>> {
    match row.get_ref(index)? {
        ValueRef::Text(bytes) => Ok(std::str::from_utf8(bytes)
            .ok()
            .and_then(ColorLabel::from_str_lossy)),
        _ => Ok(None),
    }
}

/// Splits a [`CredentialSource`] into the 5 v4 columns that represent it:
/// `(cred_source_kind, credential_id, inline_username, inline_domain,
/// inline_has_secret)`.
fn cred_source_columns(
    source: &Option<CredentialSource>,
) -> (&'static str, Option<i64>, Option<&str>, Option<&str>, i64) {
    match source {
        None => ("inherit", None, None, None, 0),
        Some(CredentialSource::Object(id)) => ("object", Some(id.get()), None, None, 0),
        Some(CredentialSource::Inline {
            username,
            domain,
            has_secret,
        }) => (
            "inline",
            None,
            Some(username.as_str()),
            domain.as_deref(),
            i64::from(*has_secret),
        ),
        Some(CredentialSource::Prompt) => ("prompt", None, None, None, 0),
    }
}

/// The inverse of [`cred_source_columns`] — rebuilds `Option<CredentialSource>`
/// from the 4 raw column values read back from a row.
fn parse_credential_source(
    kind_str: &str,
    credential_id: Option<i64>,
    inline_username: Option<String>,
    inline_domain: Option<String>,
    inline_has_secret: i64,
) -> Result<Option<CredentialSource>, RepositoryError> {
    match kind_str {
        "inherit" => Ok(None),
        "object" => Ok(credential_id.map(|id| CredentialSource::Object(CredentialId::new(id)))),
        "inline" => Ok(Some(CredentialSource::Inline {
            username: inline_username.unwrap_or_default(),
            domain: inline_domain,
            has_secret: inline_has_secret != 0,
        })),
        "prompt" => Ok(Some(CredentialSource::Prompt)),
        other => Err(RepositoryError::Backend(format!(
            "unknown cred_source_kind '{other}' in database"
        ))),
    }
}

fn map_group_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Group> {
    Ok(Group {
        id: GroupId::new(row.get(0)?),
        parent_id: row.get::<_, Option<i64>>(1)?.map(GroupId::new),
        name: row.get(2)?,
        sort: row.get(3)?,
        default_credential: row.get::<_, Option<i64>>(4)?.map(CredentialId::new),
        color: parse_color_cell(row, 5)?,
    })
}

fn map_credential_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Credential> {
    let kind_str: String = row.get(3)?;
    let kind = parse_credential_kind_rusqlite(&kind_str)?;
    Ok(Credential {
        id: CredentialId::new(row.get(0)?),
        folder_id: row.get::<_, Option<i64>>(1)?.map(CredentialFolderId::new),
        name: row.get(2)?,
        kind,
        username: row.get(4)?,
    })
}

fn map_folder_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CredentialFolder> {
    Ok(CredentialFolder {
        id: CredentialFolderId::new(row.get(0)?),
        parent_id: row.get::<_, Option<i64>>(1)?.map(CredentialFolderId::new),
        name: row.get(2)?,
        sort: row.get(3)?,
    })
}

// Kind serialisation helpers

fn connection_kind_str(kind: ConnectionKind) -> &'static str {
    match kind {
        ConnectionKind::Rdp => "rdp",
        ConnectionKind::Ssh => "ssh",
        ConnectionKind::Telnet => "telnet",
        ConnectionKind::LocalTerminal => "local",
    }
}

fn parse_connection_kind(s: &str) -> Result<ConnectionKind, RepositoryError> {
    match s {
        "rdp" => Ok(ConnectionKind::Rdp),
        "ssh" => Ok(ConnectionKind::Ssh),
        "telnet" => Ok(ConnectionKind::Telnet),
        "local" => Ok(ConnectionKind::LocalTerminal),
        _ => Err(RepositoryError::Backend(format!(
            "unknown connection kind '{s}' in database"
        ))),
    }
}

fn invalid_stored_connection_kind() -> RepositoryError {
    RepositoryError::Backend("invalid stored connection kind".to_owned())
}

fn credential_kind_str(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::Password => "password",
        CredentialKind::SshKey => "ssh-key",
        CredentialKind::SshKeyWithPassphrase => "ssh-key-with-passphrase",
    }
}

/// Credential-kind parser returning `rusqlite::Error` for use inside row
/// closures.
fn parse_credential_kind_rusqlite(s: &str) -> rusqlite::Result<CredentialKind> {
    match s {
        "password" => Ok(CredentialKind::Password),
        "ssh-key" => Ok(CredentialKind::SshKey),
        "ssh-key-with-passphrase" => Ok(CredentialKind::SshKeyWithPassphrase),
        _ => Err(rusqlite::Error::InvalidColumnType(
            3,
            format!("unknown credential kind '{s}'"),
            rusqlite::types::Type::Text,
        )),
    }
}

// Misc helpers

fn extract_host_port(settings: &ConnectionSettings) -> (Option<String>, Option<i64>) {
    match settings {
        ConnectionSettings::Rdp(s) => (Some(s.host.clone()), Some(i64::from(s.port))),
        ConnectionSettings::Ssh(s) => (Some(s.host.clone()), Some(i64::from(s.port))),
        ConnectionSettings::Telnet(s) => (Some(s.host.clone()), Some(i64::from(s.port))),
        ConnectionSettings::Local(_) => (None, None),
    }
}

fn map_err(e: rusqlite::Error) -> RepositoryError {
    RepositoryError::Backend(e.to_string())
}

// Cycle detection

/// Returns `true` if making `id` a child of `proposed_parent` would create a
/// cycle in the group tree.
///
/// Algorithm: walk *upward* from `proposed_parent` through `parent_id` links.
/// If we encounter `id`, there is a cycle. The walk is bounded by
/// [`MAX_TREE_DEPTH`] to guard against already-corrupt trees.
fn would_create_group_cycle(
    conn: &rusqlite::Connection,
    id: GroupId,
    proposed_parent: Option<GroupId>,
) -> Result<bool, RepositoryError> {
    let Some(mut current) = proposed_parent else {
        return Ok(false); // moving to root is always safe
    };

    if current == id {
        return Ok(true); // direct self-parenting
    }

    for _ in 0..MAX_TREE_DEPTH {
        let maybe_parent: Option<Option<i64>> = conn
            .query_row(
                "SELECT parent_id FROM groups WHERE id = ?1",
                [current.get()],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;

        match maybe_parent {
            None => return Ok(false),       // current doesn't exist → no cycle
            Some(None) => return Ok(false), // reached root
            Some(Some(p)) => {
                current = GroupId::new(p);
                if current == id {
                    return Ok(true);
                }
            }
        }
    }

    // Exceeded depth — treat as cycle for safety.
    Ok(true)
}

/// Returns `true` if making `id` a child of `proposed_parent` would create a
/// cycle in the credential-folder tree.
fn would_create_folder_cycle(
    conn: &rusqlite::Connection,
    id: CredentialFolderId,
    proposed_parent: Option<CredentialFolderId>,
) -> Result<bool, RepositoryError> {
    let Some(mut current) = proposed_parent else {
        return Ok(false);
    };

    if current == id {
        return Ok(true);
    }

    for _ in 0..MAX_TREE_DEPTH {
        let maybe_parent: Option<Option<i64>> = conn
            .query_row(
                "SELECT parent_id FROM credential_folders WHERE id = ?1",
                [current.get()],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;

        match maybe_parent {
            None => return Ok(false),
            Some(None) => return Ok(false),
            Some(Some(p)) => {
                current = CredentialFolderId::new(p);
                if current == id {
                    return Ok(true);
                }
            }
        }
    }

    Ok(true)
}

// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cm_core::{CredentialError, Secret};

    #[derive(Default)]
    struct CredentialStoreSpy {
        calls: AtomicUsize,
    }

    impl CredentialStore for CredentialStoreSpy {
        fn store(&self, _key: &CredentialRef, _secret: &Secret) -> Result<(), CredentialError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn get(&self, _key: &CredentialRef) -> Result<Option<Secret>, CredentialError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(None)
        }

        fn delete(&self, _key: &CredentialRef) -> Result<(), CredentialError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    fn credential(id: CredentialId, name: &str, username: Option<&str>) -> Credential {
        Credential {
            id,
            name: name.to_owned(),
            kind: CredentialKind::Password,
            folder_id: None,
            username: username.map(str::to_owned),
        }
    }

    fn connection(id: ConnectionId, name: &str) -> Connection {
        let now = 1_800_000_000;
        Connection::new(
            id,
            None,
            name.to_owned(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(cm_core::SshSettings::new(
                "example.test",
                22,
                "alice",
                cm_core::SshAuthMethod::Password,
            )),
            None,
            0,
            now,
            now,
        )
        .expect("build connection")
    }

    #[test]
    fn import_transaction_explicit_rollback_confirms_autocommit_and_restores_state() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        let provisional = {
            let mut transaction = repo.begin_import().expect("begin import");
            let id = transaction
                .insert_credential(&credential(CredentialId::UNSAVED, "staged", None))
                .expect("stage credential");
            transaction.rollback().expect("confirm rollback");
            id
        };

        assert_eq!(
            repo.get_credential(provisional)
                .expect("read after rollback"),
            None
        );
        assert!(repo.lock().expect("lock after rollback").is_autocommit());
    }

    #[test]
    fn import_transaction_commit_failure_reports_confirmed_not_committed() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        repo.lock()
            .expect("repository lock")
            .execute_batch("PRAGMA defer_foreign_keys = ON")
            .expect("defer foreign keys for commit failure");
        let mut invalid = credential(CredentialId::UNSAVED, "invalid", None);
        invalid.folder_id = Some(CredentialFolderId::new(9999));
        let mut transaction = repo.begin_import().expect("begin import");
        transaction
            .insert_credential(&invalid)
            .expect("deferred foreign key permits provisional row");

        assert!(matches!(
            transaction.commit(),
            Err(ImportDatabaseCommitError::NotCommitted(_))
        ));
        assert!(
            repo.list_credentials()
                .expect("list after rollback")
                .is_empty()
        );
        assert!(repo.lock().expect("lock after rollback").is_autocommit());
    }

    #[test]
    fn import_transaction_unknown_after_commit_poisons_repository_access() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        repo.import_commit_unknown_after_success
            .store(true, Ordering::Relaxed);
        let mut transaction = repo.begin_import().expect("begin import");
        let id = transaction
            .insert_credential(&credential(CredentialId::UNSAVED, "committed", None))
            .expect("stage credential");

        assert!(matches!(
            transaction.commit(),
            Err(ImportDatabaseCommitError::Unknown)
        ));
        assert!(
            repo.list_credentials().is_err(),
            "unknown outcome fails closed"
        );
        let conn = repo.conn.lock().expect("inspect underlying connection");
        let persisted: i64 = conn
            .query_row(
                "SELECT count(*) FROM credentials WHERE id = ?1",
                [id.get()],
                |row| row.get(0),
            )
            .expect("inspect committed row");
        assert_eq!(persisted, 1);
        assert!(conn.is_autocommit());
    }

    #[test]
    fn import_transaction_unconfirmed_rollback_poisons_repository_access() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        repo.fail_import_rollback.store(true, Ordering::Relaxed);
        let mut transaction = repo.begin_import().expect("begin import");
        transaction
            .insert_credential(&credential(CredentialId::UNSAVED, "staged", None))
            .expect("stage credential");

        assert!(transaction.rollback().is_err());
        assert!(
            repo.list_credentials().is_err(),
            "unconfirmed rollback fails closed"
        );
        let conn = repo.conn.lock().expect("inspect underlying connection");
        assert!(
            !conn.is_autocommit(),
            "injected rollback failure leaves transaction open"
        );
    }

    #[test]
    fn secret_mutation_provisional_credential_rolls_back_on_drop() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        let provisional = {
            let mut transaction = repo.begin_secret_mutation().expect("begin secret mutation");
            let id = transaction
                .upsert_credential(&credential(CredentialId::UNSAVED, "new", Some("user")))
                .expect("stage credential");
            assert!(id.get() > 0);
            assert_eq!(
                transaction
                    .get_credential(id)
                    .expect("read staged credential"),
                Some(credential(id, "new", Some("user")))
            );
            id
        };

        assert_eq!(
            repo.get_credential(provisional)
                .expect("read after rollback"),
            None
        );
    }

    #[test]
    fn secret_mutation_explicit_rollback_confirms_autocommit_and_restores_state() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        let id = {
            let mut transaction = repo.begin_secret_mutation().expect("begin transaction");
            let id = transaction
                .upsert_credential(&credential(CredentialId::UNSAVED, "provisional", None))
                .expect("stage credential");
            transaction.rollback().expect("explicit rollback");
            id
        };
        assert_eq!(repo.get_credential(id).expect("read after rollback"), None);
        assert!(repo.lock().expect("lock after rollback").is_autocommit());
    }

    #[test]
    fn secret_mutation_connection_upsert_delete_and_rollback_are_transactional() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        let id = {
            let mut transaction = repo.begin_secret_mutation().expect("begin transaction");
            let id = transaction
                .upsert_connection(&connection(ConnectionId::UNSAVED, "provisional"))
                .expect("stage connection");
            assert!(id.get() > 0);
            assert_eq!(
                transaction
                    .get_connection(id)
                    .expect("read staged connection"),
                Some(connection(id, "provisional"))
            );
            let mut updated = connection(id, "updated");
            updated.updated_at += 1;
            assert_eq!(
                transaction
                    .upsert_connection(&updated)
                    .expect("update staged connection"),
                id
            );
            transaction.delete_connection(id).expect("stage delete");
            assert_eq!(
                transaction.get_connection(id).expect("read deleted row"),
                None
            );
            transaction.rollback().expect("confirm rollback");
            id
        };

        assert_eq!(repo.get_connection(id).expect("read after rollback"), None);
        assert!(repo.lock().expect("lock after rollback").is_autocommit());
    }

    #[test]
    fn secret_mutation_connection_unknown_commit_classification_reports_ambiguity() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        repo.secret_commit_unknown_after_success
            .store(true, Ordering::Relaxed);
        let mut transaction = repo.begin_secret_mutation().expect("begin transaction");
        let id = transaction
            .upsert_connection(&connection(ConnectionId::UNSAVED, "committed"))
            .expect("stage connection");

        assert!(matches!(
            transaction.commit(),
            Err(SecretCommitError::Unknown)
        ));
        assert_eq!(
            repo.get_connection(id)
                .expect("read after ambiguous commit"),
            Some(connection(id, "committed"))
        );
        let conn = repo.conn.lock().expect("inspect underlying connection");
        let persisted: i64 = conn
            .query_row(
                "SELECT count(*) FROM connections WHERE id = ?1",
                [id.get()],
                |row| row.get(0),
            )
            .expect("inspect committed row");
        assert_eq!(persisted, 1);
        assert!(conn.is_autocommit());
    }

    #[test]
    fn uncertain_secret_rollback_poisons_all_repository_access() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        let mut transaction = repo.begin_secret_mutation().expect("begin transaction");
        transaction
            .upsert_credential(&credential(CredentialId::UNSAVED, "provisional", None))
            .expect("stage credential");
        repo.fail_secret_rollback.store(true, Ordering::Relaxed);
        assert!(transaction.rollback().is_err());

        assert!(repo.list_credentials().is_err());
        assert!(repo.get_credential(CredentialId::new(1)).is_err());
        assert!(
            repo.upsert_credential(&credential(CredentialId::UNSAVED, "blocked", None))
                .is_err()
        );
        assert!(repo.begin_secret_mutation().is_err());
    }

    #[test]
    fn uncertain_drop_rollback_poisons_repository() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        let mut transaction = repo.begin_secret_mutation().expect("begin transaction");
        transaction
            .upsert_credential(&credential(CredentialId::UNSAVED, "provisional", None))
            .expect("stage credential");
        repo.fail_secret_rollback.store(true, Ordering::Relaxed);
        drop(transaction);
        assert!(repo.list_credentials().is_err());
    }

    #[test]
    fn failed_begin_cleanup_poisons_repository_when_rollback_is_uncertain() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        repo.fail_secret_begin_cleanup
            .store(true, Ordering::Relaxed);
        repo.fail_secret_rollback.store(true, Ordering::Relaxed);
        assert!(repo.begin_secret_mutation().is_err());
        assert!(repo.list_credentials().is_err());
        assert!(repo.begin_secret_mutation().is_err());
    }

    #[test]
    fn secret_mutation_delete_rollback_restores_credential_foreign_key() {
        use cm_core::{Group, GroupId};

        let repo = SqliteRepository::open_in_memory().expect("open repository");
        let credential_id = repo
            .upsert_credential(&credential(CredentialId::UNSAVED, "saved", None))
            .expect("insert credential");
        let group_id = repo
            .upsert_group(&Group {
                id: GroupId::UNSAVED,
                parent_id: None,
                name: "group".to_owned(),
                sort: 0,
                default_credential: Some(credential_id),
                color: None,
            })
            .expect("insert referencing group");

        {
            let mut transaction = repo.begin_secret_mutation().expect("begin secret mutation");
            transaction
                .delete_credential(credential_id)
                .expect("stage delete");
            assert_eq!(
                transaction
                    .get_credential(credential_id)
                    .expect("read staged delete"),
                None
            );
            transaction.rollback().expect("rollback credential delete");
        }

        assert!(
            repo.get_credential(credential_id)
                .expect("credential after rollback")
                .is_some()
        );
        assert_eq!(
            repo.get_group(group_id)
                .expect("read group")
                .expect("group exists")
                .default_credential,
            Some(credential_id)
        );
    }

    #[test]
    fn secret_mutation_existing_metadata_update_commits_without_changing_id_or_kind() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        let id = repo
            .upsert_credential(&credential(CredentialId::UNSAVED, "before", None))
            .expect("insert credential");
        let mut transaction = repo.begin_secret_mutation().expect("begin secret mutation");
        assert_eq!(
            transaction
                .upsert_credential(&credential(id, "after", Some("user")))
                .expect("stage metadata update"),
            id
        );
        transaction.commit().expect("commit metadata update");

        let updated = repo
            .get_credential(id)
            .expect("read updated credential")
            .expect("credential exists");
        assert_eq!(updated, credential(id, "after", Some("user")));
        assert_eq!(updated.kind, CredentialKind::Password);
    }

    #[test]
    fn secret_mutation_transaction_never_calls_ambient_credential_store() {
        let spy = Arc::new(CredentialStoreSpy::default());
        let repo = SqliteRepository::open_in_memory()
            .expect("open repository")
            .with_credential_store(spy.clone());
        let id = {
            let mut transaction = repo.begin_secret_mutation().expect("begin secret mutation");
            let id = transaction
                .upsert_credential(&credential(CredentialId::UNSAVED, "new", None))
                .expect("stage insert");
            transaction.commit().expect("commit insert");
            id
        };
        {
            let mut transaction = repo
                .begin_secret_mutation()
                .expect("begin delete transaction");
            transaction.delete_credential(id).expect("stage delete");
            transaction.commit().expect("commit delete");
        }
        assert_eq!(spy.calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn secret_mutation_commit_classifies_confirmed_rollback_and_unknown_outcome() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        repo.lock()
            .expect("repository lock")
            .execute_batch("PRAGMA defer_foreign_keys = ON")
            .expect("defer foreign keys for commit failure");
        let mut transaction = repo
            .begin_secret_mutation()
            .expect("begin transaction with deferred constraints");
        let invalid = Credential {
            folder_id: Some(cm_core::CredentialFolderId::new(9999)),
            ..credential(CredentialId::UNSAVED, "invalid", None)
        };
        transaction
            .upsert_credential(&invalid)
            .expect("deferred foreign key permits provisional row");
        assert!(matches!(
            transaction.commit(),
            Err(SecretCommitError::NotCommitted(_))
        ));

        let committed_id = {
            repo.secret_commit_unknown_after_success
                .store(true, Ordering::Relaxed);
            let mut transaction = repo
                .begin_secret_mutation()
                .expect("begin unknown-outcome transaction");
            let id = transaction
                .upsert_credential(&credential(
                    CredentialId::UNSAVED,
                    "possibly committed",
                    None,
                ))
                .expect("stage credential");
            assert!(matches!(
                transaction.commit(),
                Err(SecretCommitError::Unknown)
            ));
            id
        };
        assert!(
            repo.get_credential(committed_id)
                .expect("read after ambiguous commit")
                .is_some()
        );
    }

    #[test]
    fn saved_connection_kind_lookup_maps_all_supported_tags_and_missing_ids() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        let expected = [
            ("rdp", ConnectionKind::Rdp),
            ("ssh", ConnectionKind::Ssh),
            ("telnet", ConnectionKind::Telnet),
            ("local", ConnectionKind::LocalTerminal),
        ];
        for (index, (tag, kind)) in expected.into_iter().enumerate() {
            let id = ConnectionId::new(index as i64 + 1);
            repo.lock()
                .expect("repository lock")
                .execute(
                    "INSERT INTO connections(id, kind, name, settings_json) VALUES (?1, ?2, 'x', '{}')",
                    rusqlite::params![id.get(), tag],
                )
                .expect("insert kind");
            assert_eq!(
                repo.get_connection_kind(id).expect("lookup kind"),
                Some(kind)
            );
        }
        assert_eq!(
            repo.get_connection_kind(ConnectionId::new(100))
                .expect("missing lookup"),
            None
        );
    }

    #[test]
    fn saved_connection_kind_rejects_corrupt_tags_without_echoing_values() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        {
            let conn = repo.lock().expect("repository lock");
            conn.execute(
                "INSERT INTO connections(id, kind, name, settings_json) VALUES (1, 'secret-tag', 'x', '{}')",
                [],
            )
            .expect("insert unknown tag");
            conn.execute(
                "INSERT INTO connections(id, kind, name, settings_json) VALUES (2, X'FF', 'x', '{}')",
                [],
            )
            .expect("insert invalid utf8");
            conn.execute(
                "INSERT INTO connections(id, kind, name, settings_json) VALUES (3, 9, 'x', '{}')",
                [],
            )
            .expect("insert non-text kind");
        }

        for id in 1..=3 {
            let error = repo
                .get_connection_kind(ConnectionId::new(id))
                .expect_err("corrupt stored kind must fail");
            assert_eq!(
                error.to_string(),
                "storage backend error: invalid stored connection kind"
            );
            assert!(!error.to_string().contains("secret-tag"));
        }
    }

    #[test]
    fn saved_connection_kind_lookup_ignores_settings_json_and_uses_primary_key_index() {
        let repo = SqliteRepository::open_in_memory().expect("open repository");
        {
            let conn = repo.lock().expect("repository lock");
            conn.execute(
                "INSERT INTO connections(id, kind, name, settings_json) VALUES (1, 'ssh', 'x', ?1)",
                ["not valid JSON".repeat(32_768)],
            )
            .expect("insert malformed oversized settings");
            let plan: String = conn
                .query_row(
                    "EXPLAIN QUERY PLAN SELECT kind FROM connections WHERE id = ?1",
                    [1],
                    |row| row.get(3),
                )
                .expect("query plan");
            assert!(
                plan.contains("INTEGER PRIMARY KEY"),
                "unexpected lookup plan: {plan}"
            );
        }
        assert_eq!(
            repo.get_connection_kind(ConnectionId::new(1))
                .expect("lookup kind"),
            Some(ConnectionKind::Ssh)
        );
    }

    /// Write a group + connection + credential + setting to a file-backed DB,
    /// drop the repository, reopen the same file, and assert all data is still
    /// present.
    #[test]
    fn file_backed_persistence_round_trip() {
        use cm_core::{
            Connection, ConnectionId, ConnectionKind, ConnectionSettings, Credential, CredentialId,
            CredentialKind, Group, GroupId, SshAuthMethod, SshSettings,
        };

        let dir = tempfile::tempdir().expect("tmp dir");
        let db_path = dir.path().join("test.sqlite");

        let now: i64 = 1_700_000_000;

        // ── First open: write data ─────────────────────────────────────────
        {
            let repo = SqliteRepository::open(&db_path).expect("open");

            let gid = repo
                .upsert_group(&Group {
                    id: GroupId::UNSAVED,
                    parent_id: None,
                    name: "persist-group".to_owned(),
                    sort: 0,
                    default_credential: None,
                    color: None,
                })
                .expect("upsert group");

            let cred_id = repo
                .upsert_credential(&Credential {
                    id: CredentialId::UNSAVED,
                    folder_id: None,
                    name: "persist-cred".to_owned(),
                    kind: CredentialKind::Password,
                    username: Some("alice".to_owned()),
                })
                .expect("upsert credential");

            let conn = Connection::new(
                ConnectionId::UNSAVED,
                Some(gid),
                "persist-conn".to_owned(),
                ConnectionKind::Ssh,
                ConnectionSettings::Ssh(SshSettings::new(
                    "10.0.0.1",
                    22,
                    "alice",
                    SshAuthMethod::Password,
                )),
                Some(cm_core::CredentialSource::Object(cred_id)),
                0,
                now,
                now,
            )
            .expect("build connection");
            repo.upsert_connection(&conn).expect("upsert connection");

            repo.set_state("persist-key", "persist-value")
                .expect("set app state");
        } // repo dropped here — connection closed

        // ── Second open: verify data survives ─────────────────────────────
        {
            let repo = SqliteRepository::open(&db_path).expect("reopen");

            let groups = repo.list_groups().expect("list groups");
            assert_eq!(groups.len(), 1, "group count");
            assert_eq!(groups[0].name, "persist-group");

            let conns = repo.list_connections().expect("list connections");
            assert_eq!(conns.len(), 1, "connection count");
            assert_eq!(conns[0].name, "persist-conn");

            let creds = repo.list_credentials().expect("list credentials");
            assert_eq!(creds.len(), 1, "credential count");
            assert_eq!(creds[0].name, "persist-cred");

            let val = repo
                .get_state("persist-key")
                .expect("get app state")
                .expect("app state present");
            assert_eq!(val, "persist-value");
        }
    }

    // ──: recents ───────────────────────────────────────────────────

    fn mk_local_conn(repo: &SqliteRepository, name: &str) -> ConnectionId {
        use cm_core::{Connection, ConnectionKind, ConnectionSettings, LocalSettings};
        let conn = Connection::new(
            ConnectionId::UNSAVED,
            None,
            name.to_owned(),
            ConnectionKind::LocalTerminal,
            ConnectionSettings::Local(LocalSettings::default()),
            None,
            0,
            0,
            0,
        )
        .expect("build connection");
        repo.upsert_connection(&conn).expect("upsert connection")
    }

    #[test]
    fn list_recents_orders_most_recent_first() {
        let repo = SqliteRepository::open_in_memory().expect("open");
        let a = mk_local_conn(&repo, "a");
        let b = mk_local_conn(&repo, "b");
        let c = mk_local_conn(&repo, "c");

        repo.record_recent(a, 100).expect("record a");
        repo.record_recent(b, 300).expect("record b");
        repo.record_recent(c, 200).expect("record c");

        let recents = repo.list_recents(10).expect("list recents");
        assert_eq!(recents, vec![(b, 300), (c, 200), (a, 100)]);
    }

    #[test]
    fn record_recent_replaces_earlier_timestamp_not_duplicates() {
        let repo = SqliteRepository::open_in_memory().expect("open");
        let a = mk_local_conn(&repo, "a");

        repo.record_recent(a, 100).expect("record a first");
        repo.record_recent(a, 500).expect("record a again");

        let recents = repo.list_recents(10).expect("list recents");
        assert_eq!(recents, vec![(a, 500)], "one row, latest timestamp wins");
    }

    #[test]
    fn list_recents_respects_limit() {
        let repo = SqliteRepository::open_in_memory().expect("open");
        for i in 0..5 {
            let id = mk_local_conn(&repo, &format!("c{i}"));
            repo.record_recent(id, i64::from(i)).expect("record");
        }
        let recents = repo.list_recents(2).expect("list recents");
        assert_eq!(recents.len(), 2);
    }

    #[test]
    fn deleting_a_connection_removes_its_recents_row() {
        let repo = SqliteRepository::open_in_memory().expect("open");
        let a = mk_local_conn(&repo, "a");
        repo.record_recent(a, 100).expect("record a");
        repo.delete_connection(a).expect("delete connection");
        let recents = repo.list_recents(10).expect("list recents");
        assert!(recents.is_empty(), "cascade-deleted recents row");
    }
}
