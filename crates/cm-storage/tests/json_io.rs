//! Integration tests for [`cm_storage::json_io`].
//!
//! Each test opens a fresh in-memory [`SqliteRepository`] so tests are fully
//! independent.  Tests cover:
//!
//! - Round-trip: export → import preserves the full tree minus secrets.
//! - Secrets excluded by default; included and transported only when gated.
//! - ID remap correctness: imported records receive fresh IDs; links are
//!   rewritten correctly.
//! - Malformed JSON handled without panic.
//! - Old / unsupported version rejected without panic.
//! - Cyclic parent references in untrusted input do not panic or loop.
//! - Empty export round-trips cleanly.

use std::collections::HashMap;
use std::sync::Mutex;

use cm_core::{
    AppStateRepository, Connection, ConnectionId, ConnectionKind, ConnectionRepository,
    ConnectionSettings, Credential, CredentialError, CredentialFolder, CredentialFolderId,
    CredentialId, CredentialKind, CredentialPurpose, CredentialRef, CredentialSource,
    CredentialStore, Group, GroupId, LocalSettings, RdpSettings, Secret, SshAuthMethod,
    SshSettings, TelnetSettings,
};
use cm_storage::{
    ENVELOPE_VERSION, ExportOptions, ImportExportError, ImportStats, SqliteRepository, export,
    export_to_json, import, import_from_json,
};

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn repo() -> SqliteRepository {
    SqliteRepository::open_in_memory().expect("open in-memory DB")
}

fn mk_group(name: &str, parent: Option<GroupId>, default_cred: Option<CredentialId>) -> Group {
    Group {
        id: GroupId::UNSAVED,
        parent_id: parent,
        name: name.to_string(),
        sort: 0,
        default_credential: default_cred,
        color: None,
    }
}

fn mk_folder(name: &str, parent: Option<CredentialFolderId>) -> CredentialFolder {
    CredentialFolder {
        id: CredentialFolderId::UNSAVED,
        parent_id: parent,
        name: name.to_string(),
        sort: 0,
    }
}

fn mk_cred(name: &str, kind: CredentialKind, folder: Option<CredentialFolderId>) -> Credential {
    Credential {
        id: CredentialId::UNSAVED,
        name: name.to_string(),
        kind,
        folder_id: folder,
        username: Some("testuser".to_string()),
    }
}

fn mk_rdp_conn(name: &str, group_id: Option<GroupId>, cred: Option<CredentialId>) -> Connection {
    Connection::new(
        ConnectionId::UNSAVED,
        group_id,
        name.to_string(),
        ConnectionKind::Rdp,
        ConnectionSettings::Rdp(RdpSettings {
            host: "10.0.0.1".to_string(),
            port: RdpSettings::DEFAULT_PORT,
            domain: None,
            username: Some("admin".to_string()),
            ..RdpSettings::default()
        }),
        cred.map(CredentialSource::Object),
        0,
        1_000,
        1_000,
    )
    .expect("mk_rdp_conn")
}

fn mk_ssh_conn(name: &str, group_id: Option<GroupId>, cred: Option<CredentialId>) -> Connection {
    Connection::new(
        ConnectionId::UNSAVED,
        group_id,
        name.to_string(),
        ConnectionKind::Ssh,
        ConnectionSettings::Ssh(SshSettings::new(
            "ssh.example.com",
            SshSettings::DEFAULT_PORT,
            "deploy",
            SshAuthMethod::Password,
        )),
        cred.map(CredentialSource::Object),
        0,
        2_000,
        2_000,
    )
    .expect("mk_ssh_conn")
}

fn mk_local_conn(name: &str, group_id: Option<GroupId>) -> Connection {
    Connection::new(
        ConnectionId::UNSAVED,
        group_id,
        name.to_string(),
        ConnectionKind::LocalTerminal,
        ConnectionSettings::Local(LocalSettings::default()),
        None,
        0,
        0,
        0,
    )
    .expect("mk_local_conn")
}

fn mk_telnet_conn(name: &str, group_id: Option<GroupId>) -> Connection {
    Connection::new(
        ConnectionId::UNSAVED,
        group_id,
        name.to_string(),
        ConnectionKind::Telnet,
        ConnectionSettings::Telnet(TelnetSettings {
            host: "serial-console.example".to_string(),
            port: TelnetSettings::DEFAULT_PORT,
        }),
        Some(CredentialSource::Prompt),
        0,
        3_000,
        3_000,
    )
    .expect("mk_telnet_conn")
}

// ---------------------------------------------------------------------------
// Mock credential store for testing gated-secrets path.
// ---------------------------------------------------------------------------

/// A thread-safe in-memory credential store backed by a HashMap.
struct MockStore {
    data: Mutex<HashMap<(String, String), Vec<u8>>>,
}

impl MockStore {
    fn new() -> Self {
        Self {
            data: Mutex::new(HashMap::new()),
        }
    }

    fn seed(&self, cred_id: CredentialId, purpose: CredentialPurpose, secret: &[u8]) {
        let key = CredentialRef::new(cred_id, purpose);
        self.data.lock().expect("lock").insert(
            (key.service().to_string(), key.account().to_string()),
            secret.to_vec(),
        );
    }

    fn get_raw(&self, cred_id: CredentialId, purpose: CredentialPurpose) -> Option<Vec<u8>> {
        let key = CredentialRef::new(cred_id, purpose);
        self.data
            .lock()
            .expect("lock")
            .get(&(key.service().to_string(), key.account().to_string()))
            .cloned()
    }

    fn seed_connection(
        &self,
        connection_id: ConnectionId,
        purpose: CredentialPurpose,
        secret: &[u8],
    ) {
        let key = CredentialRef::for_connection(connection_id, purpose);
        self.data.lock().expect("lock").insert(
            (key.service().to_string(), key.account().to_string()),
            secret.to_vec(),
        );
    }

    fn entry_count(&self) -> usize {
        self.data.lock().expect("lock").len()
    }
}

impl CredentialStore for MockStore {
    fn store(&self, key: &CredentialRef, secret: &Secret) -> Result<(), CredentialError> {
        self.data.lock().expect("lock").insert(
            (key.service().to_string(), key.account().to_string()),
            secret.expose().to_vec(),
        );
        Ok(())
    }

    fn get(&self, key: &CredentialRef) -> Result<Option<Secret>, CredentialError> {
        let data = self.data.lock().expect("lock");
        let raw = data.get(&(key.service().to_string(), key.account().to_string()));
        Ok(raw.map(|v| Secret::new(v.clone())))
    }

    fn delete(&self, key: &CredentialRef) -> Result<(), CredentialError> {
        self.data
            .lock()
            .expect("lock")
            .remove(&(key.service().to_string(), key.account().to_string()));
        Ok(())
    }
}

struct FailingReadStore;

impl CredentialStore for FailingReadStore {
    fn store(&self, _key: &CredentialRef, _secret: &Secret) -> Result<(), CredentialError> {
        Ok(())
    }

    fn get(&self, _key: &CredentialRef) -> Result<Option<Secret>, CredentialError> {
        Err(CredentialError::Backend("test read failure".to_owned()))
    }

    fn delete(&self, _key: &CredentialRef) -> Result<(), CredentialError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests: round-trip preserves tree minus secrets
// ---------------------------------------------------------------------------

#[test]
fn round_trip_full_tree() {
    // ---- Source repo -------------------------------------------------------
    let src = repo();

    // Credential folder
    let folder_id = src
        .upsert_credential_folder(&mk_folder("Work", None))
        .expect("folder");

    // Credential inside that folder
    let cred_id = src
        .upsert_credential(&mk_cred(
            "deploy-key",
            CredentialKind::SshKey,
            Some(folder_id),
        ))
        .expect("cred");

    // Groups: Servers → Production (nested)
    let servers_id = src
        .upsert_group(&mk_group("Servers", None, Some(cred_id)))
        .expect("group-servers");
    let prod_id = src
        .upsert_group(&mk_group("Production", Some(servers_id), None))
        .expect("group-prod");

    // Connections
    let _c1 = src
        .upsert_connection(&mk_rdp_conn("rdp-host", Some(prod_id), Some(cred_id)))
        .expect("conn-rdp");
    let _c2 = src
        .upsert_connection(&mk_ssh_conn("ssh-host", Some(servers_id), None))
        .expect("conn-ssh");

    // ---- Export (no secrets) -----------------------------------------------
    let opts = ExportOptions::default();
    let envelope = export(&src, &opts, None).expect("export");

    assert_eq!(envelope.conman_export_version, ENVELOPE_VERSION);
    assert_eq!(envelope.credential_folders.len(), 1);
    assert_eq!(envelope.credentials.len(), 1);
    assert_eq!(envelope.groups.len(), 2);
    assert_eq!(envelope.connections.len(), 2);
    assert!(
        envelope.credential_secrets.is_empty(),
        "secrets excluded by default"
    );

    // ---- Import into a fresh repo ------------------------------------------
    let dst = repo();
    let stats = import(&envelope, &dst, None).expect("import");

    assert_eq!(stats.credential_folders_imported, 1);
    assert_eq!(stats.credentials_imported, 1);
    assert_eq!(stats.groups_imported, 2);
    assert_eq!(stats.connections_imported, 2);
    assert_eq!(stats.secrets_imported, 0);

    // ---- Verify structure in destination -----------------------------------
    let dst_folders = dst.list_credential_folders().expect("list folders");
    let dst_creds = dst.list_credentials().expect("list creds");
    let dst_groups = dst.list_groups().expect("list groups");
    let dst_conns = dst.list_connections().expect("list conns");

    assert_eq!(dst_folders.len(), 1);
    assert_eq!(dst_folders[0].name, "Work");
    assert_eq!(dst_folders[0].parent_id, None);

    assert_eq!(dst_creds.len(), 1);
    assert_eq!(dst_creds[0].name, "deploy-key");
    assert_eq!(dst_creds[0].kind, CredentialKind::SshKey);
    // Credential is in the imported folder.
    assert_eq!(dst_creds[0].folder_id, Some(dst_folders[0].id));

    // Two groups; find them by name.
    let dst_servers = dst_groups
        .iter()
        .find(|g| g.name == "Servers")
        .expect("Servers group");
    let dst_prod = dst_groups
        .iter()
        .find(|g| g.name == "Production")
        .expect("Production group");

    // Parent / credential links were rewritten to new IDs.
    assert_eq!(dst_servers.parent_id, None);
    assert_eq!(
        dst_servers.default_credential,
        Some(dst_creds[0].id),
        "Servers.default_credential relinked to new cred ID"
    );
    assert_eq!(
        dst_prod.parent_id,
        Some(dst_servers.id),
        "Production.parent_id relinked to new Servers ID"
    );

    // Two connections; check group linkage.
    let rdp = dst_conns
        .iter()
        .find(|c| c.name == "rdp-host")
        .expect("rdp");
    let ssh = dst_conns
        .iter()
        .find(|c| c.name == "ssh-host")
        .expect("ssh");

    assert_eq!(rdp.group_id, Some(dst_prod.id), "rdp-host in Production");
    assert_eq!(
        rdp.credential_source,
        Some(CredentialSource::Object(dst_creds[0].id)),
        "rdp-host credential relinked"
    );
    assert_eq!(ssh.group_id, Some(dst_servers.id), "ssh-host in Servers");
    assert_eq!(
        ssh.credential_source, None,
        "ssh-host has no explicit credential"
    );
}

#[test]
fn round_trip_via_json_string() {
    let src = repo();
    src.upsert_group(&mk_group("G", None, None)).expect("group");
    src.upsert_connection(&mk_local_conn("C", None))
        .expect("conn");

    let json = export_to_json(&src, &ExportOptions::default(), None).expect("export_to_json");

    let dst = repo();
    let stats = import_from_json(&json, &dst, None).expect("import_from_json");

    assert_eq!(stats.groups_imported, 1);
    assert_eq!(stats.connections_imported, 1);
}

#[test]
fn telnet_round_trips_via_native_json() {
    let src = repo();
    src.upsert_connection(&mk_telnet_conn("console", None))
        .expect("insert telnet connection");

    let json = export_to_json(&src, &ExportOptions::default(), None).expect("export telnet");
    assert!(json.contains("\"telnet\""));

    let dst = repo();
    let stats = import_from_json(&json, &dst, None).expect("import telnet");
    assert_eq!(stats.connections_imported, 1);
    let connections = dst.list_connections().expect("list connections");
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0].kind, ConnectionKind::Telnet);
    assert_eq!(
        connections[0].credential_source,
        Some(CredentialSource::Prompt)
    );
    assert_eq!(
        connections[0].settings,
        ConnectionSettings::Telnet(TelnetSettings {
            host: "serial-console.example".to_string(),
            port: 23,
        })
    );
}

#[test]
fn native_json_rejects_telnet_profiles_with_non_prompt_credentials_before_mutation() {
    let invalid_sources = [
        serde_json::Value::Null,
        serde_json::json!({ "kind": "object", "value": 41 }),
        serde_json::json!({
            "kind": "inline",
            "value": { "username": "admin", "domain": null, "has_secret": true }
        }),
    ];

    for credential_source in invalid_sources {
        let json = serde_json::json!({
            "conman_export_version": ENVELOPE_VERSION,
            "exported_at": 0,
            "credential_folders": [],
            "credentials": [{
                "id": 41,
                "name": "must-not-be-inserted",
                "kind": "password",
                "folder_id": null,
                "username": "admin"
            }],
            "groups": [],
            "connections": [{
                "id": 7,
                "group_id": null,
                "name": "malicious Telnet",
                "kind": "telnet",
                "settings": { "telnet": { "host": "console.example", "port": 23 } },
                "credential_source": credential_source,
                "sort": 0,
                "created_at": 0,
                "updated_at": 0
            }]
        })
        .to_string();

        let dst = repo();
        let result = import_from_json(&json, &dst, None);
        assert!(
            matches!(result, Err(ImportExportError::Malformed(_))),
            "non-Prompt Telnet credential source must be rejected: {result:?}"
        );
        assert!(dst.list_connections().expect("list connections").is_empty());
        assert!(
            dst.list_credentials().expect("list credentials").is_empty(),
            "validation must occur before any envelope records are inserted"
        );
    }
}

#[test]
fn native_json_rejects_empty_and_whitespace_telnet_hosts() {
    for host in ["", "  \t\n"] {
        let json = serde_json::json!({
            "conman_export_version": ENVELOPE_VERSION,
            "exported_at": 0,
            "credential_folders": [],
            "credentials": [],
            "groups": [],
            "connections": [{
                "id": 7,
                "group_id": null,
                "name": "hostless Telnet",
                "kind": "telnet",
                "settings": { "telnet": { "host": host, "port": 23 } },
                "credential_source": { "kind": "prompt" },
                "sort": 0,
                "created_at": 0,
                "updated_at": 0
            }]
        })
        .to_string();

        let dst = repo();
        let result = import_from_json(&json, &dst, None);
        assert!(
            matches!(result, Err(ImportExportError::Malformed(_))),
            "empty/whitespace Telnet host must be rejected: {result:?}"
        );
        assert!(dst.list_connections().expect("list connections").is_empty());
    }
}

#[test]
fn native_json_ignores_connection_scoped_secrets_for_valid_telnet_profiles() {
    let json = serde_json::json!({
        "conman_export_version": ENVELOPE_VERSION,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": [],
        "connections": [{
            "id": 7,
            "group_id": null,
            "name": "valid Telnet",
            "kind": "telnet",
            "settings": { "telnet": { "host": "console.example", "port": 23 } },
            "credential_source": { "kind": "prompt" },
            "sort": 0,
            "created_at": 0,
            "updated_at": 0
        }],
        "connection_secrets": [{
            "connection_id": 7,
            "purpose": "password",
            "secret_hex": "6d616c6963696f75732d736563726574"
        }]
    })
    .to_string();

    let dst = repo();
    let store = MockStore::new();
    let stats = import_from_json(&json, &dst, Some(&store)).expect("valid Telnet import");
    assert_eq!(stats.connections_imported, 1);
    assert_eq!(
        stats.secrets_imported, 0,
        "Prompt-only Telnet profiles cannot accept connection-scoped secrets"
    );
    assert_eq!(store.entry_count(), 0, "secret must not reach the store");
}

#[test]
fn secrets_inclusive_export_never_collects_telnet_connection_secrets() {
    let src = repo();
    let connection_id = src
        .upsert_connection(&mk_telnet_conn("console", None))
        .expect("insert Telnet connection");
    let store = MockStore::new();
    store.seed_connection(
        connection_id,
        CredentialPurpose::Password,
        b"must-not-be-exported",
    );

    let envelope = export(
        &src,
        &ExportOptions {
            include_secrets: true,
        },
        Some(&store),
    )
    .expect("export Telnet");
    assert!(envelope.connection_secrets.is_empty());
    let serialized = serde_json::to_string(&envelope.envelope).expect("serialize envelope");
    assert!(!serialized.contains("must-not-be-exported"));
    assert!(!serialized.contains("connection_secrets"));
}

#[test]
fn round_trip_empty_repo() {
    let src = repo();
    let json = export_to_json(&src, &ExportOptions::default(), None).expect("export empty");
    let dst = repo();
    let stats = import_from_json(&json, &dst, None).expect("import empty");

    assert_eq!(stats, ImportStats::default(), "empty export → empty import");
}

// ---------------------------------------------------------------------------
// Tests: secrets excluded by default + gated inclusion
// ---------------------------------------------------------------------------

#[test]
fn secrets_excluded_by_default() {
    let src = repo();
    let cred_id = src
        .upsert_credential(&mk_cred("pw", CredentialKind::Password, None))
        .expect("cred");

    // Seed a secret in a mock store.
    let store = MockStore::new();
    store.seed(cred_id, CredentialPurpose::Password, b"hunter2");

    // Export without include_secrets — even with the store provided.
    let opts = ExportOptions {
        include_secrets: false,
    };
    let envelope = export(&src, &opts, Some(&store)).expect("export");

    assert!(
        envelope.credential_secrets.is_empty(),
        "credential_secrets must be absent when include_secrets = false"
    );

    // The serialised JSON must not contain the field at all.
    let json = serde_json::to_string(&envelope.envelope).expect("to_json");
    assert!(
        !json.contains("credential_secrets"),
        "skip_serializing_if must suppress the field"
    );
}

#[test]
fn gated_secrets_export_and_import() {
    let src = repo();
    let cred_id = src
        .upsert_credential(&mk_cred("pw-cred", CredentialKind::Password, None))
        .expect("cred");

    let src_store = MockStore::new();
    src_store.seed(cred_id, CredentialPurpose::Password, b"s3cr3t!");

    // Export WITH secrets.
    let opts = ExportOptions {
        include_secrets: true,
    };
    let envelope = export(&src, &opts, Some(&src_store)).expect("export with secrets");

    assert_eq!(envelope.secret_report.attempted, 1);
    assert_eq!(envelope.secret_report.included, 1);
    assert_eq!(envelope.secret_report.failures, 0);
    assert_eq!(envelope.credential_secrets.len(), 1);
    assert_eq!(envelope.credential_secrets[0].purpose, "password");
    // Hex of b"s3cr3t!" — verify it round-trips.
    let hex: String = b"s3cr3t!".iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(envelope.credential_secrets[0].secret_hex, hex);

    // Import into a fresh repo + store.
    let dst = repo();
    let dst_store = MockStore::new();
    let stats = import(&envelope, &dst, Some(&dst_store)).expect("import with secrets");

    assert_eq!(stats.credentials_imported, 1);
    assert_eq!(
        stats.secrets_imported, 1,
        "one secret written to the keychain"
    );

    // Retrieve the new credential ID and verify the secret landed there.
    let dst_creds = dst.list_credentials().expect("list");
    assert_eq!(dst_creds.len(), 1);
    let new_cred_id = dst_creds[0].id;

    let recovered = dst_store
        .get_raw(new_cred_id, CredentialPurpose::Password)
        .expect("secret must be present under new ID");
    assert_eq!(recovered, b"s3cr3t!", "secret round-tripped correctly");
}

#[test]
fn gated_secrets_ssh_key_with_passphrase() {
    let src = repo();
    let cred_id = src
        .upsert_credential(&mk_cred(
            "key-cred",
            CredentialKind::SshKeyWithPassphrase,
            None,
        ))
        .expect("cred");

    let src_store = MockStore::new();
    src_store.seed(
        cred_id,
        CredentialPurpose::SshKey,
        b"---BEGIN PRIVATE KEY---",
    );
    src_store.seed(cred_id, CredentialPurpose::SshPassphrase, b"passphrase123");

    let opts = ExportOptions {
        include_secrets: true,
    };
    let envelope = export(&src, &opts, Some(&src_store)).expect("export");

    // Two secrets for one SshKeyWithPassphrase credential.
    assert_eq!(
        envelope.credential_secrets.len(),
        2,
        "ssh-key + ssh-passphrase"
    );

    let dst = repo();
    let dst_store = MockStore::new();
    let stats = import(&envelope, &dst, Some(&dst_store)).expect("import");

    assert_eq!(stats.secrets_imported, 2);

    let dst_creds = dst.list_credentials().expect("list");
    let new_id = dst_creds[0].id;

    assert_eq!(
        dst_store.get_raw(new_id, CredentialPurpose::SshKey),
        Some(b"---BEGIN PRIVATE KEY---".to_vec())
    );
    assert_eq!(
        dst_store.get_raw(new_id, CredentialPurpose::SshPassphrase),
        Some(b"passphrase123".to_vec())
    );
}

#[test]
fn include_secrets_without_store_fails_closed() {
    let src = repo();
    src.upsert_credential(&mk_cred("pw", CredentialKind::Password, None))
        .expect("cred");

    let opts = ExportOptions {
        include_secrets: true,
    };
    assert!(matches!(
        export(&src, &opts, None),
        Err(ImportExportError::IncompleteSecretExport {
            attempted: 1,
            included: 0,
            failures: 1,
        })
    ));
}

#[test]
fn include_secrets_with_missing_secret_fails_closed() {
    let src = repo();
    src.upsert_credential(&mk_cred("pw", CredentialKind::Password, None))
        .expect("cred");

    let store = MockStore::new();
    let result = export_to_json(
        &src,
        &ExportOptions {
            include_secrets: true,
        },
        Some(&store),
    );
    assert!(matches!(
        result,
        Err(ImportExportError::IncompleteSecretExport {
            attempted: 1,
            included: 0,
            failures: 1,
        })
    ));
}

#[test]
fn include_secrets_with_unreadable_secret_fails_closed() {
    let src = repo();
    src.upsert_credential(&mk_cred("pw", CredentialKind::Password, None))
        .expect("cred");

    let result = export_to_json(
        &src,
        &ExportOptions {
            include_secrets: true,
        },
        Some(&FailingReadStore),
    );
    assert!(matches!(
        result,
        Err(ImportExportError::IncompleteSecretExport {
            attempted: 1,
            included: 0,
            failures: 1,
        })
    ));
}

#[test]
fn one_missing_secret_rejects_the_entire_backup_document() {
    let src = repo();
    let credential_id = src
        .upsert_credential(&mk_cred("key", CredentialKind::SshKeyWithPassphrase, None))
        .expect("credential");
    let store = MockStore::new();
    store.seed(credential_id, CredentialPurpose::SshKey, b"private-key");

    let result = export_to_json(
        &src,
        &ExportOptions {
            include_secrets: true,
        },
        Some(&store),
    );
    assert!(matches!(
        result,
        Err(ImportExportError::IncompleteSecretExport {
            attempted: 2,
            included: 1,
            failures: 1,
        })
    ));
}

// ---------------------------------------------------------------------------
// Tests: ID remap correctness
// ---------------------------------------------------------------------------

#[test]
fn id_remap_group_hierarchy() {
    // src: folder → cred → (Servers(default_cred=cred) → Production(parent=Servers))
    //      connection "prod-rdp" in Production, cred=cred
    let src = repo();
    let src_cred = src
        .upsert_credential(&mk_cred("cred", CredentialKind::Password, None))
        .expect("cred");
    let src_servers = src
        .upsert_group(&mk_group("Servers", None, Some(src_cred)))
        .expect("Servers");
    let src_prod = src
        .upsert_group(&mk_group("Production", Some(src_servers), None))
        .expect("Production");
    let _conn = src
        .upsert_connection(&mk_rdp_conn("prod-rdp", Some(src_prod), Some(src_cred)))
        .expect("conn");

    let envelope = export(&src, &ExportOptions::default(), None).expect("export");

    // Pre-populate dst so that its auto-assigned IDs will differ from src.
    let dst = repo();
    {
        // Insert and delete a record to advance the row counter.
        let tmp = dst
            .upsert_group(&mk_group("_tmp", None, None))
            .expect("tmp");
        dst.delete_group(tmp).expect("del tmp");
        // Now the next INSERT will get id=2 (SQLite does not reuse row ids of
        // deleted rows when using INTEGER PRIMARY KEY without AUTOINCREMENT,
        // but it *can* reuse — however dst now has a higher rowcount, so in
        // practice after delete the next id would be max+1 = 2).
        // The test validates structural correctness regardless of exact IDs.
    }

    let stats = import(&envelope, &dst, None).expect("import");
    assert_eq!(stats.groups_imported, 2);
    assert_eq!(stats.connections_imported, 1);
    assert_eq!(stats.credentials_imported, 1);

    let dst_creds = dst.list_credentials().expect("creds");
    let dst_groups = dst.list_groups().expect("groups");
    let dst_conns = dst.list_connections().expect("conns");

    let dst_servers = dst_groups
        .iter()
        .find(|g| g.name == "Servers")
        .expect("Servers");
    let dst_prod = dst_groups
        .iter()
        .find(|g| g.name == "Production")
        .expect("Production");
    let dst_cred = &dst_creds[0];
    let dst_conn = &dst_conns[0];

    // src IDs and dst IDs are independent; only structural correctness matters.
    assert_eq!(dst_servers.parent_id, None);
    assert_eq!(dst_servers.default_credential, Some(dst_cred.id));
    assert_eq!(dst_prod.parent_id, Some(dst_servers.id));
    assert_eq!(dst_conn.group_id, Some(dst_prod.id));
    assert_eq!(
        dst_conn.credential_source,
        Some(CredentialSource::Object(dst_cred.id))
    );
}

#[test]
fn id_remap_credential_folder_hierarchy() {
    let src = repo();
    let src_root = src
        .upsert_credential_folder(&mk_folder("Root", None))
        .expect("root");
    let src_sub = src
        .upsert_credential_folder(&mk_folder("Sub", Some(src_root)))
        .expect("sub");
    let _cred = src
        .upsert_credential(&mk_cred("c", CredentialKind::Password, Some(src_sub)))
        .expect("cred");

    let envelope = export(&src, &ExportOptions::default(), None).expect("export");
    let dst = repo();
    let stats = import(&envelope, &dst, None).expect("import");

    assert_eq!(stats.credential_folders_imported, 2);
    assert_eq!(stats.credentials_imported, 1);

    let dst_folders = dst.list_credential_folders().expect("folders");
    let dst_creds = dst.list_credentials().expect("creds");

    let dst_root = dst_folders.iter().find(|f| f.name == "Root").expect("Root");
    let dst_sub = dst_folders.iter().find(|f| f.name == "Sub").expect("Sub");

    assert_eq!(dst_root.parent_id, None);
    assert_eq!(dst_sub.parent_id, Some(dst_root.id));
    assert_eq!(dst_creds[0].folder_id, Some(dst_sub.id));
}

// ---------------------------------------------------------------------------
// Tests: malformed / old-version input handled without panic
// ---------------------------------------------------------------------------

#[test]
fn malformed_json_returns_error_no_panic() {
    let dst = repo();
    let result = import_from_json("{not valid json", &dst, None);
    assert!(
        matches!(result, Err(ImportExportError::Json(_))),
        "expected Json error, got: {result:?}"
    );
}

#[test]
fn empty_input_returns_malformed_error() {
    let dst = repo();
    let result = import_from_json("", &dst, None);
    assert!(
        matches!(result, Err(ImportExportError::Malformed(_))),
        "expected Malformed error, got: {result:?}"
    );
}

#[test]
fn whitespace_only_input_returns_malformed_error() {
    let dst = repo();
    let result = import_from_json("   \t\n  ", &dst, None);
    assert!(
        matches!(result, Err(ImportExportError::Malformed(_))),
        "expected Malformed error"
    );
}

#[test]
fn unsupported_version_too_high() {
    let dst = repo();
    let json = serde_json::json!({
        "conman_export_version": 999,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": [],
        "connections": []
    })
    .to_string();

    let result = import_from_json(&json, &dst, None);
    assert!(
        matches!(
            result,
            Err(ImportExportError::UnsupportedVersion {
                found: 999,
                supported: ENVELOPE_VERSION
            })
        ),
        "got: {result:?}"
    );
}

#[test]
fn unsupported_version_zero() {
    let dst = repo();
    let json = serde_json::json!({
        "conman_export_version": 0,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": [],
        "connections": []
    })
    .to_string();

    let result = import_from_json(&json, &dst, None);
    assert!(
        matches!(
            result,
            Err(ImportExportError::UnsupportedVersion { found: 0, .. })
        ),
        "got: {result:?}"
    );
}

#[test]
fn missing_required_field_returns_json_error() {
    let dst = repo();
    // "connections" key missing.
    let json = serde_json::json!({
        "conman_export_version": 1,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": []
        // "connections" is absent — serde should error
    })
    .to_string();

    let result = import_from_json(&json, &dst, None);
    assert!(
        matches!(result, Err(ImportExportError::Json(_))),
        "expected Json error for missing field, got: {result:?}"
    );
}

#[test]
fn unknown_connection_kind_returns_json_error() {
    let dst = repo();
    // "kind" has an unrecognised value.
    let json = r#"{
        "conman_export_version": 1,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": [],
        "connections": [{
            "id": 1, "group_id": null,
            "name": "bad",
            "kind": "telepathy",
            "settings": {"rdp": {"host": "x", "port": 3389, "domain": null, "username": null}},
            "credential_source": null,
            "sort": 0, "created_at": 0, "updated_at": 0
        }]
    }"#;

    let result = import_from_json(json, &dst, None);
    assert!(
        matches!(result, Err(ImportExportError::Json(_))),
        "expected Json error for unknown kind, got: {result:?}"
    );
}

#[test]
fn deprecated_connection_credential_field_is_rejected_before_any_import() {
    let dst = repo();
    let json = serde_json::json!({
        "conman_export_version": ENVELOPE_VERSION,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [{
            "id": 1,
            "folder_id": null,
            "name": "must-not-import",
            "kind": "password",
            "username": "admin"
        }],
        "groups": [{
            "id": 1,
            "parent_id": null,
            "name": "must-not-import",
            "sort": 0,
            "default_credential": null
        }],
        "connections": [{
            "id": 1,
            "group_id": 1,
            "name": "legacy-shape",
            "kind": "local",
            "settings": {
                "local": { "program": null, "args": [], "working_dir": null, "env": [] }
            },
            "credential_source": null,
            "credential": 1,
            "sort": 0,
            "created_at": 0,
            "updated_at": 0
        }]
    })
    .to_string();

    assert!(matches!(
        import_from_json(&json, &dst, None),
        Err(ImportExportError::Json(_))
    ));
    assert!(dst.list_credential_folders().expect("folders").is_empty());
    assert!(dst.list_credentials().expect("credentials").is_empty());
    assert!(dst.list_groups().expect("groups").is_empty());
    assert!(dst.list_connections().expect("connections").is_empty());
}

#[test]
fn missing_current_credential_source_field_is_rejected() {
    let dst = repo();
    let json = serde_json::json!({
        "conman_export_version": ENVELOPE_VERSION,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": [],
        "connections": [{
            "id": 1,
            "group_id": null,
            "name": "missing-current-field",
            "kind": "local",
            "settings": {
                "local": { "program": null, "args": [], "working_dir": null, "env": [] }
            },
            "sort": 0,
            "created_at": 0,
            "updated_at": 0
        }]
    })
    .to_string();

    assert!(matches!(
        import_from_json(&json, &dst, None),
        Err(ImportExportError::Json(_))
    ));
    assert!(dst.list_connections().expect("connections").is_empty());
}

// ---------------------------------------------------------------------------
// Tests: cyclic import data does not panic
// ---------------------------------------------------------------------------

#[test]
fn cyclic_group_parent_does_not_panic() {
    // Two groups forming a cycle: A.parent = B, B.parent = A.
    let json = serde_json::json!({
        "conman_export_version": 1,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": [
            { "id": 1, "parent_id": 2, "name": "A", "sort": 0, "default_credential": null },
            { "id": 2, "parent_id": 1, "name": "B", "sort": 0, "default_credential": null }
        ],
        "connections": []
    })
    .to_string();

    let dst = repo();
    // Must not panic; must either succeed (cycle broken) or return a structured error.
    let result = import_from_json(&json, &dst, None);
    assert!(
        result.is_ok(),
        "cyclic groups should be imported (cycle broken), got: {result:?}"
    );

    let stats = result.unwrap();
    assert_eq!(
        stats.groups_imported, 2,
        "both groups imported despite cycle"
    );
}

#[test]
fn cyclic_folder_parent_does_not_panic() {
    let json = serde_json::json!({
        "conman_export_version": 1,
        "exported_at": 0,
        "credential_folders": [
            { "id": 10, "parent_id": 11, "name": "X", "sort": 0 },
            { "id": 11, "parent_id": 10, "name": "Y", "sort": 0 }
        ],
        "credentials": [],
        "groups": [],
        "connections": []
    })
    .to_string();

    let dst = repo();
    let result = import_from_json(&json, &dst, None);
    assert!(
        result.is_ok(),
        "cyclic folders should be imported (cycle broken), got: {result:?}"
    );
    assert_eq!(result.unwrap().credential_folders_imported, 2);
}

#[test]
fn self_referential_group_parent_does_not_panic() {
    // A group that is its own parent.
    let json = serde_json::json!({
        "conman_export_version": 1,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": [
            { "id": 1, "parent_id": 1, "name": "SelfRef", "sort": 0, "default_credential": null }
        ],
        "connections": []
    })
    .to_string();

    let dst = repo();
    let result = import_from_json(&json, &dst, None);
    assert!(
        result.is_ok(),
        "self-referential group must not panic: {result:?}"
    );
    assert_eq!(result.unwrap().groups_imported, 1);
}

// ---------------------------------------------------------------------------
// Tests: dangling links are silently set to None
// ---------------------------------------------------------------------------

#[test]
fn dangling_group_parent_becomes_root() {
    // Connection references a group_id=99 that does not exist in the envelope.
    let json = serde_json::json!({
        "conman_export_version": 1,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": [
            { "id": 1, "parent_id": 99, "name": "Orphan", "sort": 0, "default_credential": null }
        ],
        "connections": []
    })
    .to_string();

    let dst = repo();
    let stats = import_from_json(&json, &dst, None).expect("import");
    assert_eq!(stats.groups_imported, 1);

    // The orphaned group should be inserted at root level.
    let groups = dst.list_groups().expect("list");
    assert_eq!(groups[0].name, "Orphan");
    assert_eq!(groups[0].parent_id, None, "dangling parent → root");
}

#[test]
fn dangling_credential_reference_becomes_none() {
    // Connection references credential_id=42 which is not in the envelope.
    let json = serde_json::json!({
        "conman_export_version": 1,
        "exported_at": 0,
        "credential_folders": [],
        "credentials": [],
        "groups": [],
        "connections": [{
            "id": 1,
            "group_id": null,
            "name": "no-cred",
            "kind": "local",
            "settings": {"local": {"program": null, "args": [], "working_dir": null, "env": []}},
            "credential_source": { "kind": "object", "value": 42 },
            "sort": 0,
            "created_at": 0,
            "updated_at": 0
        }]
    })
    .to_string();

    let dst = repo();
    let stats = import_from_json(&json, &dst, None).expect("import");
    assert_eq!(stats.connections_imported, 1);

    let conns = dst.list_connections().expect("list");
    assert_eq!(
        conns[0].credential_source, None,
        "dangling credential ref → None"
    );
}

// ---------------------------------------------------------------------------
// Tests: additive semantics (import does not clobber existing data)
// ---------------------------------------------------------------------------

#[test]
fn import_is_additive() {
    let db = repo();

    // Pre-existing data.
    let existing_group = db
        .upsert_group(&mk_group("Existing", None, None))
        .expect("existing");
    let _existing_conn = db
        .upsert_connection(&mk_local_conn("existing-conn", Some(existing_group)))
        .expect("existing conn");

    // Now export a different repo and import into db.
    let src = repo();
    src.upsert_group(&mk_group("Imported", None, None))
        .expect("src group");

    let json = export_to_json(&src, &ExportOptions::default(), None).expect("export");
    import_from_json(&json, &db, None).expect("import");

    // Both the pre-existing and the imported data should coexist.
    let groups = db.list_groups().expect("list groups");
    let names: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
    assert!(
        names.contains(&"Existing"),
        "pre-existing group must remain"
    );
    assert!(names.contains(&"Imported"), "imported group must be added");
    assert_eq!(groups.len(), 2, "exactly two groups");

    let conns = db.list_connections().expect("list conns");
    assert_eq!(conns.len(), 1, "only the pre-existing connection");
}

#[test]
fn repository_failure_rolls_back_the_entire_import_before_keychain_writes() {
    let src = repo();
    let credential_id = src
        .upsert_credential(&mk_cred("credential", CredentialKind::Password, None))
        .expect("source credential");
    let group_id = src
        .upsert_group(&mk_group("group", None, Some(credential_id)))
        .expect("source group");
    src.upsert_connection(&mk_rdp_conn(
        "connection",
        Some(group_id),
        Some(credential_id),
    ))
    .expect("source connection");

    let source_store = MockStore::new();
    source_store.seed(
        credential_id,
        CredentialPurpose::Password,
        b"must-not-be-adopted",
    );
    let envelope = export(
        &src,
        &ExportOptions {
            include_secrets: true,
        },
        Some(&source_store),
    )
    .expect("source export")
    .envelope;

    let directory = tempfile::tempdir().expect("temporary directory");
    let database_path = directory.path().join("atomic.sqlite");
    let dst = SqliteRepository::open(&database_path).expect("destination repository");
    let injector = rusqlite::Connection::open(&database_path).expect("failure injector");
    injector
        .execute_batch(
            "CREATE TRIGGER fail_imported_connection \
             BEFORE INSERT ON connections \
             BEGIN SELECT RAISE(ABORT, 'injected import failure'); END;",
        )
        .expect("install failure trigger");

    let destination_store = MockStore::new();
    assert!(matches!(
        import(&envelope, &dst, Some(&destination_store)),
        Err(ImportExportError::Repository(_))
    ));

    assert!(dst.list_credential_folders().expect("folders").is_empty());
    assert!(dst.list_credentials().expect("credentials").is_empty());
    assert!(dst.list_groups().expect("groups").is_empty());
    assert!(dst.list_connections().expect("connections").is_empty());
    assert_eq!(
        destination_store.entry_count(),
        0,
        "a rolled-back database import must not adopt any keychain secret"
    );
}

// ---------------------------------------------------------------------------
// Tests: envelope schema fields
// ---------------------------------------------------------------------------

#[test]
fn exported_at_is_nonzero() {
    let src = repo();
    let envelope = export(&src, &ExportOptions::default(), None).expect("export");
    assert!(
        envelope.exported_at > 0,
        "exported_at should be a valid epoch timestamp"
    );
}

#[test]
fn envelope_version_constant_matches_serialised() {
    let src = repo();
    let json = export_to_json(&src, &ExportOptions::default(), None).expect("export_to_json");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");
    assert_eq!(
        parsed["conman_export_version"].as_u64().expect("u64"),
        u64::from(ENVELOPE_VERSION)
    );
}

// ---------------------------------------------------------------------------
// Tests: connection-only envelope and strict current schema
// ---------------------------------------------------------------------------

#[test]
fn app_state_never_travels_with_connections() {
    let src = repo();
    src.set_state("active-panel", "settings")
        .expect("set source state");
    let json = export_to_json(&src, &ExportOptions::default(), None).expect("export");
    assert!(!json.contains("active-panel"));
    assert!(!json.contains("app_state"));

    let dst = repo();
    dst.set_state("active-panel", "connections")
        .expect("set destination state");
    import_from_json(&json, &dst, None).expect("import");
    assert_eq!(
        dst.get_state("active-panel")
            .expect("get destination state")
            .as_deref(),
        Some("connections")
    );
}

#[test]
fn superseded_envelope_version_is_rejected() {
    let json = serde_json::json!({
        "conman_export_version": 2,
        "exported_at": 123,
        "credential_folders": [],
        "credentials": [],
        "groups": [],
        "connections": []
    })
    .to_string();

    let dst = repo();
    assert!(matches!(
        import_from_json(&json, &dst, None),
        Err(ImportExportError::UnsupportedVersion {
            found: 2,
            supported: 1
        })
    ));
}

#[test]
fn obsolete_settings_field_is_rejected() {
    let json = serde_json::json!({
        "conman_export_version": ENVELOPE_VERSION,
        "exported_at": 123,
        "credential_folders": [],
        "credentials": [],
        "groups": [],
        "connections": [],
        "settings": [["theme", "dark"]]
    })
    .to_string();

    let dst = repo();
    assert!(matches!(
        import_from_json(&json, &dst, None),
        Err(ImportExportError::Json(_))
    ));
}

#[test]
fn color_labels_round_trip_and_follow_o1_v1_compatibility() {
    use cm_core::ColorLabel;

    // 1. O1: an export with no colours set keeps ENVELOPE_VERSION = 1 and omits "color" keys.
    let uncolored_src = repo();
    let gid = uncolored_src
        .upsert_group(&mk_group("plain-group", None, None))
        .expect("insert group");
    uncolored_src
        .upsert_connection(&mk_local_conn("plain-conn", Some(gid)))
        .expect("insert conn");

    let uncolored_json =
        export_to_json(&uncolored_src, &ExportOptions::default(), None).expect("export");
    assert_eq!(ENVELOPE_VERSION, 1);
    assert!(
        !uncolored_json.contains("\"color\""),
        "new v1 export without colours must omit \"color\": {}",
        uncolored_json.json
    );

    // 2. O1: an old v1 export without "color" keys imports cleanly with color == None.
    let legacy_v1 = serde_json::json!({
        "conman_export_version": 1,
        "exported_at": 1_700_000_000,
        "credential_folders": [],
        "credentials": [],
        "groups": [{
            "id": 10,
            "parent_id": null,
            "name": "legacy-group",
            "sort": 0,
            "default_credential": null
        }],
        "connections": [{
            "id": 20,
            "group_id": 10,
            "name": "legacy-conn",
            "kind": "local",
            "settings": { "local": { "program": null, "args": [], "working_dir": null, "env": [] } },
            "credential_source": null,
            "sort": 0,
            "created_at": 0,
            "updated_at": 0
        }]
    })
    .to_string();
    let legacy_dst = repo();
    let stats = import_from_json(&legacy_v1, &legacy_dst, None).expect("import legacy v1");
    assert_eq!(stats.groups_imported, 1);
    assert_eq!(stats.connections_imported, 1);
    assert_eq!(legacy_dst.list_groups().unwrap()[0].color, None);
    assert_eq!(legacy_dst.list_connections().unwrap()[0].color, None);

    // 3. Round-trip with explicit colours on groups and connections.
    let colored_src = repo();
    let g_red = colored_src
        .upsert_group(&mk_group("red-group", None, None).with_color(Some(ColorLabel::Red)))
        .expect("insert red group");
    let g_none = colored_src
        .upsert_group(&mk_group("plain-child", Some(g_red), None))
        .expect("insert plain group");
    colored_src
        .upsert_connection(
            &mk_local_conn("teal-conn", Some(g_red)).with_color(Some(ColorLabel::Teal)),
        )
        .expect("insert teal conn");
    colored_src
        .upsert_connection(&mk_local_conn("inherited-conn", Some(g_none)))
        .expect("insert inherited conn");

    let colored_json =
        export_to_json(&colored_src, &ExportOptions::default(), None).expect("export colored");
    assert!(colored_json.contains("\"color\": \"red\""));
    assert!(colored_json.contains("\"color\": \"teal\""));

    let colored_dst = repo();
    import_from_json(&colored_json, &colored_dst, None).expect("import colored");
    let groups = colored_dst.list_groups().unwrap();
    let conns = colored_dst.list_connections().unwrap();
    assert_eq!(
        groups.iter().find(|g| g.name == "red-group").unwrap().color,
        Some(ColorLabel::Red)
    );
    assert_eq!(
        groups
            .iter()
            .find(|g| g.name == "plain-child")
            .unwrap()
            .color,
        None
    );
    assert_eq!(
        conns.iter().find(|c| c.name == "teal-conn").unwrap().color,
        Some(ColorLabel::Teal)
    );
    assert_eq!(
        conns
            .iter()
            .find(|c| c.name == "inherited-conn")
            .unwrap()
            .color,
        None
    );

    // 4. Unknown colour label in JSON import is rejected cleanly.
    let bad_json = colored_json.json.replace("\"teal\"", "\"magenta\"");
    let bad_dst = repo();
    assert!(matches!(
        import_from_json(&bad_json, &bad_dst, None),
        Err(ImportExportError::Json(_))
    ));
}

#[test]
fn ssh_options_round_trip_o1_compatibility_and_strict_import_validation() {
    // 1. O1: new export with both None omits both keys and keeps ENVELOPE_VERSION = 1.
    let plain_src = repo();
    plain_src
        .upsert_connection(&mk_ssh_conn("plain-ssh", None, None))
        .expect("insert plain ssh");
    let plain_json =
        export_to_json(&plain_src, &ExportOptions::default(), None).expect("export plain");
    assert_eq!(ENVELOPE_VERSION, 1);
    assert!(!plain_json.contains("\"keepalive_secs\""));
    assert!(!plain_json.contains("\"startup_command\""));

    // 2. Old-shape v1 export without keepalive_secs / startup_command imports unchanged.
    let legacy_v1 = serde_json::json!({
        "conman_export_version": 1,
        "exported_at": 1_700_000_000,
        "credential_folders": [],
        "credentials": [],
        "groups": [],
        "connections": [{
            "id": 1,
            "group_id": null,
            "name": "legacy-ssh",
            "kind": "ssh",
            "settings": {
                "ssh": {
                    "host": "legacy.example",
                    "port": 22,
                    "username": "ops",
                    "auth_method": { "method": "password" }
                }
            },
            "credential_source": null,
            "sort": 0,
            "created_at": 0,
            "updated_at": 0
        }]
    })
    .to_string();
    let legacy_dst = repo();
    let stats = import_from_json(&legacy_v1, &legacy_dst, None).expect("import legacy v1");
    assert_eq!(stats.connections_imported, 1);
    let ConnectionSettings::Ssh(legacy_ssh) = &legacy_dst.list_connections().unwrap()[0].settings
    else {
        panic!("expected ssh");
    };
    assert_eq!(legacy_ssh.keepalive_secs, None);
    assert_eq!(legacy_ssh.startup_command, None);

    // 3. Round-trip with valid boundary values (10, 3600, 1024 B command).
    let max_cmd = "z".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES);
    let src = repo();
    let mut c_min = mk_ssh_conn("ssh-min", None, None);
    c_min.settings = ConnectionSettings::Ssh(
        SshSettings::new("a.example", 22, "ops", SshAuthMethod::Agent)
            .with_keepalive_secs(Some(SshSettings::KEEPALIVE_MIN_SECS))
            .with_startup_command(Some("tmux attach".to_owned())),
    );
    let mut c_max = mk_ssh_conn("ssh-max", None, None);
    c_max.settings = ConnectionSettings::Ssh(
        SshSettings::new("b.example", 22, "ops", SshAuthMethod::Password)
            .with_keepalive_secs(Some(SshSettings::KEEPALIVE_MAX_SECS))
            .with_startup_command(Some(max_cmd.clone())),
    );
    src.upsert_connection(&c_min).unwrap();
    src.upsert_connection(&c_max).unwrap();

    let exported = export_to_json(&src, &ExportOptions::default(), None).expect("export");
    let dst = repo();
    import_from_json(&exported, &dst, None).expect("import round trip");
    let conns = dst.list_connections().unwrap();
    let got_min = conns.iter().find(|c| c.name == "ssh-min").unwrap();
    let ConnectionSettings::Ssh(s_min) = &got_min.settings else {
        panic!("expected ssh");
    };
    assert_eq!(s_min.keepalive_secs, Some(10));
    assert_eq!(s_min.startup_command.as_deref(), Some("tmux attach"));
    let got_max = conns.iter().find(|c| c.name == "ssh-max").unwrap();
    let ConnectionSettings::Ssh(s_max) = &got_max.settings else {
        panic!("expected ssh");
    };
    assert_eq!(s_max.keepalive_secs, Some(3600));
    assert_eq!(s_max.startup_command.as_deref(), Some(max_cmd.as_str()));

    // 4. Empty startup_command normalizes to None on import.
    let make_doc = |keepalive: serde_json::Value, startup: serde_json::Value| {
        serde_json::json!({
            "conman_export_version": 1,
            "exported_at": 1_700_000_000,
            "credential_folders": [],
            "credentials": [],
            "groups": [],
            "connections": [{
                "id": 1,
                "group_id": null,
                "name": "ssh-case",
                "kind": "ssh",
                "settings": {
                    "ssh": {
                        "host": "case.example",
                        "port": 22,
                        "username": "ops",
                        "auth_method": { "method": "password" },
                        "keepalive_secs": keepalive,
                        "startup_command": startup
                    }
                },
                "credential_source": null,
                "sort": 0,
                "created_at": 0,
                "updated_at": 0
            }]
        })
        .to_string()
    };

    let empty_dst = repo();
    import_from_json(
        &make_doc(serde_json::json!(null), serde_json::json!("")),
        &empty_dst,
        None,
    )
    .expect("empty startup_command normalizes");
    let ConnectionSettings::Ssh(empty_ssh) = &empty_dst.list_connections().unwrap()[0].settings
    else {
        panic!("expected ssh");
    };
    assert_eq!(empty_ssh.startup_command, None);

    // 5. Out-of-range keepalive rejected strictly on import (not silently dropped).
    for bad_ka in [0_u16, 9, 3601] {
        let bad_dst = repo();
        let err = import_from_json(
            &make_doc(serde_json::json!(bad_ka), serde_json::json!(null)),
            &bad_dst,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, ImportExportError::Malformed(_)),
            "expected Malformed for keepalive {bad_ka}, got {err:?}"
        );
        assert!(bad_dst.list_connections().unwrap().is_empty());
    }

    // 6. Over-limit (1025 B) and control/line-separator startup_command rejected strictly.
    let over_cmd = "a".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES + 1);
    for bad_cmd in [
        over_cmd.as_str(),
        "echo a\necho b",
        "echo a\recho b",
        "echo a\0b",
        "echo\ta",
        "echo \x1b[31m",
        "echo \u{2028}x",
        "echo \u{2029}y",
    ] {
        let bad_dst = repo();
        let err = import_from_json(
            &make_doc(serde_json::json!(60), serde_json::json!(bad_cmd)),
            &bad_dst,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, ImportExportError::Malformed(_)),
            "expected Malformed for startup_command {bad_cmd:?}, got {err:?}"
        );
        assert!(bad_dst.list_connections().unwrap().is_empty());
    }
}
