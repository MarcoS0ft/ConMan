//! Public-surface tests for the `cm-core` domain model and ports.
//!
//! These run as an external crate, so they exercise only the public API and, in
//! particular, prove that `ConnectionRepository` is object-safe.

use std::{collections::HashSet, sync::Mutex};

use cm_core::{
    Connection, ConnectionId, ConnectionKind, ConnectionRepository, ConnectionSettings, Credential,
    CredentialFolder, CredentialFolderId, CredentialId, CredentialKind, CredentialPurpose,
    CredentialRef, CredentialSource, DomainError, Group, GroupId, LocalSettings, RdpSettings,
    RepositoryError, Secret, SshAuthMethod, SshSettings, TelnetSettings,
    resolve_effective_credential,
};

fn rdp_settings() -> ConnectionSettings {
    ConnectionSettings::Rdp(RdpSettings {
        host: "host.example".to_string(),
        port: RdpSettings::DEFAULT_PORT,
        domain: Some("CORP".to_string()),
        username: Some("alice".to_string()),
        ..RdpSettings::default()
    })
}

fn ssh_settings(auth: SshAuthMethod) -> ConnectionSettings {
    ConnectionSettings::Ssh(SshSettings::new(
        "ssh.example",
        SshSettings::DEFAULT_PORT,
        "bob",
        auth,
    ))
}

fn telnet_settings() -> ConnectionSettings {
    ConnectionSettings::Telnet(TelnetSettings {
        host: "console.example".to_string(),
        port: TelnetSettings::DEFAULT_PORT,
    })
}

fn make_group(id: i64, parent_id: Option<i64>, default_credential: Option<i64>) -> Group {
    Group {
        id: GroupId::new(id),
        parent_id: parent_id.map(GroupId::new),
        name: format!("group-{id}"),
        sort: 0,
        default_credential: default_credential.map(CredentialId::new),
        color: None,
    }
}

fn make_connection(group_id: Option<i64>, credential: Option<i64>) -> Connection {
    Connection::new(
        ConnectionId::UNSAVED,
        group_id.map(GroupId::new),
        "test-conn".to_string(),
        ConnectionKind::LocalTerminal,
        ConnectionSettings::Local(LocalSettings::default()),
        credential.map(|id| CredentialSource::Object(CredentialId::new(id))),
        0,
        0,
        0,
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// ID newtype behaviour
// ---------------------------------------------------------------------------

#[test]
fn id_newtype_behavior() {
    assert_eq!(ConnectionId::UNSAVED.get(), 0);
    assert!(ConnectionId::UNSAVED.is_unsaved());
    assert!(!ConnectionId::new(7).is_unsaved());
    assert_eq!(ConnectionId::new(7).get(), 7);

    assert_eq!(GroupId::UNSAVED.get(), 0);
    assert!(GroupId::UNSAVED.is_unsaved());
    assert!(!GroupId::new(3).is_unsaved());

    // `#[serde(transparent)]` — serializes as the bare integer.
    assert_eq!(serde_json::to_string(&ConnectionId::new(42)).unwrap(), "42");
    assert_eq!(
        serde_json::from_str::<ConnectionId>("42").unwrap(),
        ConnectionId::new(42)
    );
}

#[test]
fn credential_id_newtype_behavior() {
    assert_eq!(CredentialId::UNSAVED.get(), 0);
    assert!(CredentialId::UNSAVED.is_unsaved());
    assert!(!CredentialId::new(1).is_unsaved());
    assert_eq!(CredentialId::new(99).get(), 99);

    // Transparent serde.
    assert_eq!(serde_json::to_string(&CredentialId::new(7)).unwrap(), "7");
    assert_eq!(
        serde_json::from_str::<CredentialId>("7").unwrap(),
        CredentialId::new(7)
    );
}

#[test]
fn credential_folder_id_newtype_behavior() {
    assert_eq!(CredentialFolderId::UNSAVED.get(), 0);
    assert!(CredentialFolderId::UNSAVED.is_unsaved());
    assert!(!CredentialFolderId::new(2).is_unsaved());
    assert_eq!(CredentialFolderId::new(42).get(), 42);

    assert_eq!(
        serde_json::to_string(&CredentialFolderId::new(5)).unwrap(),
        "5"
    );
    assert_eq!(
        serde_json::from_str::<CredentialFolderId>("5").unwrap(),
        CredentialFolderId::new(5)
    );
}

// ---------------------------------------------------------------------------
// CredentialKind serde tags (pinned)
// ---------------------------------------------------------------------------

#[test]
fn credential_kind_tag_strings_are_pinned() {
    assert_eq!(
        serde_json::to_string(&CredentialKind::Password).unwrap(),
        "\"password\""
    );
    assert_eq!(
        serde_json::to_string(&CredentialKind::SshKey).unwrap(),
        "\"ssh-key\""
    );
    assert_eq!(
        serde_json::to_string(&CredentialKind::SshKeyWithPassphrase).unwrap(),
        "\"ssh-key-with-passphrase\""
    );

    assert_eq!(
        serde_json::from_str::<CredentialKind>("\"password\"").unwrap(),
        CredentialKind::Password
    );
    assert_eq!(
        serde_json::from_str::<CredentialKind>("\"ssh-key\"").unwrap(),
        CredentialKind::SshKey
    );
    assert_eq!(
        serde_json::from_str::<CredentialKind>("\"ssh-key-with-passphrase\"").unwrap(),
        CredentialKind::SshKeyWithPassphrase
    );
}

// ---------------------------------------------------------------------------
// Credential and CredentialFolder round-trips
// ---------------------------------------------------------------------------

#[test]
fn credential_round_trips_through_json() {
    let cred = Credential {
        id: CredentialId::new(3),
        name: "prod-server-key".to_string(),
        kind: CredentialKind::SshKeyWithPassphrase,
        folder_id: Some(CredentialFolderId::new(1)),
        username: Some("deploy".to_string()),
    };
    let json = serde_json::to_string(&cred).unwrap();
    assert_eq!(serde_json::from_str::<Credential>(&json).unwrap(), cred);

    // No folder, no username.
    let cred2 = Credential {
        id: CredentialId::new(7),
        name: "vpn-pass".to_string(),
        kind: CredentialKind::Password,
        folder_id: None,
        username: None,
    };
    let json2 = serde_json::to_string(&cred2).unwrap();
    assert_eq!(serde_json::from_str::<Credential>(&json2).unwrap(), cred2);
}

#[test]
fn credential_folder_round_trips_through_json() {
    let folder = CredentialFolder {
        id: CredentialFolderId::new(2),
        parent_id: Some(CredentialFolderId::new(1)),
        name: "Work".to_string(),
        sort: 10,
    };
    let json = serde_json::to_string(&folder).unwrap();
    assert_eq!(
        serde_json::from_str::<CredentialFolder>(&json).unwrap(),
        folder
    );

    // Root-level folder.
    let root = CredentialFolder {
        id: CredentialFolderId::new(1),
        parent_id: None,
        name: "Root".to_string(),
        sort: 0,
    };
    let json = serde_json::to_string(&root).unwrap();
    assert_eq!(
        serde_json::from_str::<CredentialFolder>(&json).unwrap(),
        root
    );
}

// ---------------------------------------------------------------------------
// CredentialPurpose / CredentialRef (re-keyed)
// ---------------------------------------------------------------------------

#[test]
fn credential_ref_format_is_pinned() {
    // Account format is now "cred:<credential-id>:<purpose>".
    let cref = CredentialRef::new(CredentialId::new(12), CredentialPurpose::Password);
    assert_eq!(cref.service(), "conman");
    assert_eq!(cref.service(), CredentialRef::SERVICE);
    assert_eq!(cref.account(), "cred:12:password");

    assert_eq!(CredentialPurpose::SshKey.as_str(), "ssh-key");
    assert_eq!(CredentialPurpose::SshPassphrase.as_str(), "ssh-passphrase");

    // All purposes produce the correct prefix.
    let ssh_key = CredentialRef::new(CredentialId::new(5), CredentialPurpose::SshKey);
    assert_eq!(ssh_key.account(), "cred:5:ssh-key");

    let passphrase = CredentialRef::new(CredentialId::new(5), CredentialPurpose::SshPassphrase);
    assert_eq!(passphrase.account(), "cred:5:ssh-passphrase");

    // Round-trip.
    let json = serde_json::to_string(&cref).unwrap();
    assert_eq!(serde_json::from_str::<CredentialRef>(&json).unwrap(), cref);
}

#[test]
fn credential_ref_for_connection_format_and_purpose_str() {
    // Connection-scoped refs use "conn:" not "cred:", so they never
    // collide with an object credential's keychain slot.
    let inline = CredentialRef::for_connection(ConnectionId::new(7), CredentialPurpose::Password);
    assert_eq!(inline.service(), "conman");
    assert_eq!(inline.account(), "conn:7:password");

    // purpose_str() is the one piece of a CredentialRef that's safe to log
    // — never the full account(), which encodes id material.
    assert_eq!(inline.purpose_str(), Some("password"));
    let object = CredentialRef::new(CredentialId::new(9), CredentialPurpose::SshPassphrase);
    assert_eq!(object.purpose_str(), Some("ssh-passphrase"));
}

// ---------------------------------------------------------------------------
// ConnectionKind / SshAuthMethod
// ---------------------------------------------------------------------------

#[test]
fn connection_kind_tag_strings_are_pinned() {
    assert_eq!(
        serde_json::to_string(&ConnectionKind::Rdp).unwrap(),
        "\"rdp\""
    );
    assert_eq!(
        serde_json::to_string(&ConnectionKind::Ssh).unwrap(),
        "\"ssh\""
    );
    assert_eq!(
        serde_json::to_string(&ConnectionKind::Telnet).unwrap(),
        "\"telnet\""
    );
    assert_eq!(
        serde_json::to_string(&ConnectionKind::LocalTerminal).unwrap(),
        "\"local\""
    );

    assert_eq!(
        serde_json::from_str::<ConnectionKind>("\"local\"").unwrap(),
        ConnectionKind::LocalTerminal
    );
    assert_eq!(
        serde_json::from_str::<ConnectionKind>("\"telnet\"").unwrap(),
        ConnectionKind::Telnet
    );
}

#[test]
fn ssh_auth_method_tag_strings_are_pinned() {
    let password = serde_json::to_value(SshAuthMethod::Password).unwrap();
    assert_eq!(password["method"], "password");

    let agent = serde_json::to_value(SshAuthMethod::Agent).unwrap();
    assert_eq!(agent["method"], "agent");

    let keyboard_interactive = serde_json::to_value(SshAuthMethod::KeyboardInteractive).unwrap();
    assert_eq!(keyboard_interactive["method"], "keyboard_interactive");

    // CredentialRef now keyed by CredentialId.
    let key_ref = CredentialRef::new(CredentialId::new(5), CredentialPurpose::SshKey);
    let public_key = serde_json::to_value(SshAuthMethod::PublicKey {
        key_ref: key_ref.clone(),
    })
    .unwrap();
    assert_eq!(public_key["method"], "public_key");

    // Round-trips back to the same value.
    let restored: SshAuthMethod = serde_json::from_value(public_key).unwrap();
    assert_eq!(restored, SshAuthMethod::PublicKey { key_ref });
}

#[test]
fn connection_settings_external_tags_are_pinned() {
    let rdp = serde_json::to_value(rdp_settings()).unwrap();
    assert!(rdp.get("rdp").is_some());

    let local = serde_json::to_value(ConnectionSettings::Local(LocalSettings::default())).unwrap();
    assert!(local.get("local").is_some());

    let ssh = serde_json::to_value(ssh_settings(SshAuthMethod::Agent)).unwrap();
    assert!(ssh.get("ssh").is_some());

    let telnet = serde_json::to_value(telnet_settings()).unwrap();
    assert!(telnet.get("telnet").is_some());
    assert_eq!(
        serde_json::from_value::<ConnectionSettings>(telnet).unwrap(),
        telnet_settings()
    );
}

#[test]
fn telnet_settings_kind_and_default_port_are_pinned() {
    assert_eq!(TelnetSettings::DEFAULT_PORT, 23);
    assert_eq!(telnet_settings().kind(), ConnectionKind::Telnet);
}

// ---------------------------------------------------------------------------
// Connection validation and round-trips
// ---------------------------------------------------------------------------

#[test]
fn connection_rejects_kind_settings_mismatch() {
    // ssh kind with rdp settings must be rejected.
    let err = Connection::new(
        ConnectionId::UNSAVED,
        None,
        "mismatch".to_string(),
        ConnectionKind::Ssh,
        rdp_settings(),
        None,
        0,
        0,
        0,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        DomainError::SettingsKindMismatch {
            expected: ConnectionKind::Ssh,
            found: ConnectionKind::Rdp,
        }
    ));

    // Matching kind/settings is accepted.
    let ok = Connection::new(
        ConnectionId::UNSAVED,
        None,
        "good".to_string(),
        ConnectionKind::Rdp,
        rdp_settings(),
        None,
        0,
        0,
        0,
    );
    assert!(ok.is_ok());
}

#[test]
fn validate_catches_tampered_deserialized_connection() {
    // Simulate untrusted input: kind says ssh, settings say local.
    let json = r#"{
        "id": 0,
        "group_id": null,
        "name": "tampered",
        "kind": "ssh",
        "settings": { "local": { "program": null, "args": [], "working_dir": null, "env": [] } },
        "credential_source": null,
        "sort": 0,
        "created_at": 0,
        "updated_at": 0
    }"#;
    let conn: Connection = serde_json::from_str(json).unwrap();
    assert!(conn.validate().is_err());
}

#[test]
fn telnet_connection_requires_a_non_empty_host() {
    for host in ["", "   \t\n"] {
        let err = Connection::new(
            ConnectionId::UNSAVED,
            None,
            "invalid Telnet".to_string(),
            ConnectionKind::Telnet,
            ConnectionSettings::Telnet(TelnetSettings {
                host: host.to_string(),
                port: TelnetSettings::DEFAULT_PORT,
            }),
            Some(CredentialSource::Prompt),
            0,
            0,
            0,
        )
        .expect_err("empty and whitespace-only Telnet hosts must be rejected");
        assert!(matches!(err, DomainError::TelnetHostEmpty));
    }
}

#[test]
fn telnet_connection_requires_prompt_credential_source() {
    let invalid_sources = [
        None,
        Some(CredentialSource::Object(CredentialId::new(7))),
        Some(CredentialSource::Inline {
            username: "admin".to_string(),
            domain: None,
            has_secret: true,
        }),
    ];

    for source in invalid_sources {
        let err = Connection::new(
            ConnectionId::UNSAVED,
            None,
            "invalid Telnet".to_string(),
            ConnectionKind::Telnet,
            telnet_settings(),
            source,
            0,
            0,
            0,
        )
        .expect_err("every non-Prompt Telnet credential source must be rejected");
        assert!(matches!(err, DomainError::TelnetCredentialSourceMustPrompt));
    }
}

#[test]
fn connection_round_trips_through_json() {
    // Connection with an explicit credential id and SSH PublicKey method.
    let original = Connection::new(
        ConnectionId::new(99),
        Some(GroupId::new(4)),
        "prod-jump".to_string(),
        ConnectionKind::Ssh,
        ssh_settings(SshAuthMethod::PublicKey {
            key_ref: CredentialRef::new(CredentialId::new(5), CredentialPurpose::SshKey),
        }),
        Some(CredentialSource::Object(CredentialId::new(5))),
        2,
        1_700_000_000,
        1_700_000_001,
    )
    .unwrap();

    let json = serde_json::to_string(&original).unwrap();
    let restored: Connection = serde_json::from_str(&json).unwrap();
    assert_eq!(restored, original);
    assert!(restored.validate().is_ok());
}

#[test]
fn group_round_trips_through_json() {
    // Group with a default credential.
    let group = Group {
        id: GroupId::new(1),
        parent_id: None,
        name: "root".to_string(),
        sort: 0,
        default_credential: Some(CredentialId::new(3)),
        color: None,
    };
    let json = serde_json::to_string(&group).unwrap();
    assert!(!json.contains("\"color\""));
    assert_eq!(serde_json::from_str::<Group>(&json).unwrap(), group);

    // Group with no default credential, and with an explicit colour.
    let group_no_cred = Group {
        id: GroupId::new(2),
        parent_id: Some(GroupId::new(1)),
        name: "sub".to_string(),
        sort: 1,
        default_credential: None,
        color: Some(cm_core::ColorLabel::Teal),
    };
    let json2 = serde_json::to_string(&group_no_cred).unwrap();
    assert!(json2.contains("\"color\":\"teal\""));
    assert_eq!(
        serde_json::from_str::<Group>(&json2).unwrap(),
        group_no_cred
    );
}

// ---------------------------------------------------------------------------
// resolve_effective_credential
// ---------------------------------------------------------------------------

#[test]
fn resolve_uses_connection_credential_when_set() {
    let groups = [make_group(1, None, Some(10))];
    let conn = make_connection(Some(1), Some(42));
    // Connection has explicit credential — ignore group default.
    assert_eq!(
        resolve_effective_credential(&conn, &groups),
        Some(CredentialId::new(42))
    );
}

#[test]
fn resolve_inherits_from_direct_group() {
    let groups = [make_group(1, None, Some(10))];
    let conn = make_connection(Some(1), None);
    assert_eq!(
        resolve_effective_credential(&conn, &groups),
        Some(CredentialId::new(10))
    );
}

#[test]
fn resolve_inherits_from_ancestor_group() {
    // grandparent(id=1, cred=7) <- parent(id=2, cred=None) <- conn(group=2)
    let groups = [make_group(1, None, Some(7)), make_group(2, Some(1), None)];
    let conn = make_connection(Some(2), None);
    assert_eq!(
        resolve_effective_credential(&conn, &groups),
        Some(CredentialId::new(7))
    );
}

#[test]
fn resolve_connection_credential_overrides_ancestor() {
    // grandparent(id=1, cred=7) <- parent(id=2, cred=10) <- conn(group=2, cred=99)
    let groups = [
        make_group(1, None, Some(7)),
        make_group(2, Some(1), Some(10)),
    ];
    let conn = make_connection(Some(2), Some(99));
    assert_eq!(
        resolve_effective_credential(&conn, &groups),
        Some(CredentialId::new(99))
    );
}

#[test]
fn resolve_nearest_ancestor_wins() {
    // grandparent(id=1, cred=7) <- parent(id=2, cred=10) <- conn(group=2)
    // Parent is nearer than grandparent: cred 10 should win.
    let groups = [
        make_group(1, None, Some(7)),
        make_group(2, Some(1), Some(10)),
    ];
    let conn = make_connection(Some(2), None);
    assert_eq!(
        resolve_effective_credential(&conn, &groups),
        Some(CredentialId::new(10))
    );
}

#[test]
fn resolve_returns_none_when_no_credential_anywhere() {
    let groups = [make_group(1, None, None), make_group(2, Some(1), None)];
    let conn = make_connection(Some(2), None);
    assert_eq!(resolve_effective_credential(&conn, &groups), None);
}

#[test]
fn resolve_returns_none_for_root_connection_with_no_credential() {
    // Connection at root level (no group) with no credential.
    let conn = make_connection(None, None);
    assert_eq!(resolve_effective_credential(&conn, &[]), None);
}

#[test]
fn resolve_is_cycle_safe() {
    // Fabricate a cycle: group 1 parent → 2, group 2 parent → 1.
    // Neither has a default_credential. The bounded walk must terminate.
    let groups = [make_group(1, Some(2), None), make_group(2, Some(1), None)];
    let conn = make_connection(Some(1), None);
    // Should return None (not hang) even though the parent chain is cyclic.
    assert_eq!(resolve_effective_credential(&conn, &groups), None);
}

// ---------------------------------------------------------------------------
// Secret hygiene
// ---------------------------------------------------------------------------

#[test]
fn secret_redacts_and_does_not_leak() {
    let secret = Secret::from_string("hunter2".to_string());

    assert_eq!(secret.expose(), b"hunter2");

    let debug = format!("{secret:?}");
    let display = format!("{secret}");
    assert!(!debug.contains("hunter2"));
    assert!(!display.contains("hunter2"));
    assert!(debug.contains("redacted"));
    assert!(display.contains("redacted"));

    // Byte constructor preserves arbitrary (non-utf8) content.
    let raw = Secret::new(vec![0u8, 159, 146, 150]);
    assert_eq!(raw.expose(), &[0u8, 159, 146, 150]);
    assert!(!format!("{raw:?}").contains("159"));
}

// ---------------------------------------------------------------------------
// ConnectionRepository object-safety and ergonomics
// ---------------------------------------------------------------------------

/// Test-only in-memory fake proving `ConnectionRepository` is object-safe and
/// ergonomic. Not a deliverable adapter.
#[derive(Debug, Default)]
struct InMemoryRepo {
    groups: Mutex<Vec<Group>>,
    connections: Mutex<Vec<Connection>>,
    next_group_id: Mutex<i64>,
    next_conn_id: Mutex<i64>,
}

impl InMemoryRepo {
    fn delete_group_subtree(
        &self,
        id: GroupId,
        reject_inline_secrets: bool,
    ) -> Result<(), RepositoryError> {
        let mut groups = self.groups.lock().unwrap();
        if !groups.iter().any(|group| group.id == id) {
            return Err(RepositoryError::NotFound);
        }
        let mut subtree = HashSet::from([id]);
        loop {
            let previous_len = subtree.len();
            for group in groups.iter() {
                if group
                    .parent_id
                    .is_some_and(|parent| subtree.contains(&parent))
                {
                    subtree.insert(group.id);
                }
            }
            if subtree.len() == previous_len {
                break;
            }
        }

        let mut connections = self.connections.lock().unwrap();
        if reject_inline_secrets
            && connections.iter().any(|connection| {
                connection
                    .group_id
                    .is_some_and(|group| subtree.contains(&group))
                    && matches!(
                        connection.credential_source.as_ref(),
                        Some(CredentialSource::Inline {
                            has_secret: true,
                            ..
                        })
                    )
            })
        {
            return Err(RepositoryError::Conflict(
                "group subtree contains connection-scoped secrets".to_owned(),
            ));
        }

        connections.retain(|connection| {
            !connection
                .group_id
                .is_some_and(|group| subtree.contains(&group))
        });
        groups.retain(|group| !subtree.contains(&group.id));
        Ok(())
    }
}

impl ConnectionRepository for InMemoryRepo {
    // --- Connections ---

    fn list_connections(&self) -> Result<Vec<Connection>, RepositoryError> {
        Ok(self.connections.lock().unwrap().clone())
    }

    fn get_connection(&self, id: ConnectionId) -> Result<Option<Connection>, RepositoryError> {
        Ok(self
            .connections
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.id == id)
            .cloned())
    }

    fn upsert_connection(&self, conn: &Connection) -> Result<ConnectionId, RepositoryError> {
        let mut conns = self.connections.lock().unwrap();
        if conn.id.is_unsaved() {
            let mut next = self.next_conn_id.lock().unwrap();
            *next += 1;
            let id = ConnectionId::new(*next);
            let mut stored = conn.clone();
            stored.id = id;
            conns.push(stored);
            Ok(id)
        } else if let Some(slot) = conns.iter_mut().find(|c| c.id == conn.id) {
            *slot = conn.clone();
            Ok(conn.id)
        } else {
            Err(RepositoryError::NotFound)
        }
    }

    fn delete_connection(&self, id: ConnectionId) -> Result<(), RepositoryError> {
        self.connections.lock().unwrap().retain(|c| c.id != id);
        Ok(())
    }

    fn move_connection(
        &self,
        id: ConnectionId,
        new_group: Option<GroupId>,
        new_sort: i64,
    ) -> Result<(), RepositoryError> {
        let mut conns = self.connections.lock().unwrap();
        let slot = conns
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or(RepositoryError::NotFound)?;
        slot.group_id = new_group;
        slot.sort = new_sort;
        Ok(())
    }

    // --- Groups ---

    fn list_groups(&self) -> Result<Vec<Group>, RepositoryError> {
        Ok(self.groups.lock().unwrap().clone())
    }

    fn get_group(&self, id: GroupId) -> Result<Option<Group>, RepositoryError> {
        Ok(self
            .groups
            .lock()
            .unwrap()
            .iter()
            .find(|g| g.id == id)
            .cloned())
    }

    fn upsert_group(&self, group: &Group) -> Result<GroupId, RepositoryError> {
        let mut groups = self.groups.lock().unwrap();
        if group.id.is_unsaved() {
            let mut next = self.next_group_id.lock().unwrap();
            *next += 1;
            let id = GroupId::new(*next);
            let mut stored = group.clone();
            stored.id = id;
            groups.push(stored);
            Ok(id)
        } else if let Some(slot) = groups.iter_mut().find(|g| g.id == group.id) {
            *slot = group.clone();
            Ok(group.id)
        } else {
            Err(RepositoryError::NotFound)
        }
    }

    fn delete_group(&self, id: GroupId) -> Result<(), RepositoryError> {
        self.delete_group_subtree(id, false)
    }

    fn delete_group_metadata_only(&self, id: GroupId) -> Result<(), RepositoryError> {
        self.delete_group_subtree(id, true)
    }

    fn move_group(
        &self,
        id: GroupId,
        new_parent: Option<GroupId>,
        new_sort: i64,
    ) -> Result<(), RepositoryError> {
        let mut groups = self.groups.lock().unwrap();
        let slot = groups
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or(RepositoryError::NotFound)?;
        slot.parent_id = new_parent;
        slot.sort = new_sort;
        Ok(())
    }

    // --- Credentials (stubs — this fake does not store credentials) ---

    fn list_credentials(&self) -> Result<Vec<Credential>, RepositoryError> {
        Ok(Vec::new())
    }

    fn get_credential(&self, _id: CredentialId) -> Result<Option<Credential>, RepositoryError> {
        Ok(None)
    }

    fn upsert_credential(&self, _cred: &Credential) -> Result<CredentialId, RepositoryError> {
        Err(RepositoryError::Backend(
            "not implemented in InMemoryRepo".into(),
        ))
    }

    fn delete_credential(&self, _id: CredentialId) -> Result<(), RepositoryError> {
        Ok(())
    }

    // --- Credential folders (stubs) ---

    fn list_credential_folders(&self) -> Result<Vec<CredentialFolder>, RepositoryError> {
        Ok(Vec::new())
    }

    fn get_credential_folder(
        &self,
        _id: CredentialFolderId,
    ) -> Result<Option<CredentialFolder>, RepositoryError> {
        Ok(None)
    }

    fn upsert_credential_folder(
        &self,
        _folder: &CredentialFolder,
    ) -> Result<CredentialFolderId, RepositoryError> {
        Err(RepositoryError::Backend(
            "not implemented in InMemoryRepo".into(),
        ))
    }

    fn delete_credential_folder(&self, _id: CredentialFolderId) -> Result<(), RepositoryError> {
        Ok(())
    }

    fn move_credential_folder(
        &self,
        _id: CredentialFolderId,
        _new_parent: Option<CredentialFolderId>,
        _new_sort: i64,
    ) -> Result<(), RepositoryError> {
        Err(RepositoryError::NotFound)
    }

    // --- Inheritance resolution (stub) ---

    fn resolve_effective_credential(
        &self,
        _conn_id: ConnectionId,
    ) -> Result<Option<CredentialId>, RepositoryError> {
        Ok(None)
    }

    // --- Recents (stub) ---

    fn record_recent(&self, _id: ConnectionId, _opened_at: i64) -> Result<(), RepositoryError> {
        Ok(())
    }

    fn list_recents(&self, _limit: usize) -> Result<Vec<(ConnectionId, i64)>, RepositoryError> {
        Ok(Vec::new())
    }
}

#[test]
fn repository_is_object_safe_and_ergonomic() {
    let repo: Box<dyn ConnectionRepository> = Box::new(InMemoryRepo::default());

    let gid = repo
        .upsert_group(&Group {
            id: GroupId::UNSAVED,
            parent_id: None,
            name: "servers".to_string(),
            sort: 0,
            default_credential: None,
            color: None,
        })
        .unwrap();
    assert_eq!(gid, GroupId::new(1));

    let conn = Connection::new(
        ConnectionId::UNSAVED,
        Some(gid),
        "box".to_string(),
        ConnectionKind::LocalTerminal,
        ConnectionSettings::Local(LocalSettings::default()),
        None,
        0,
        0,
        0,
    )
    .unwrap();
    let cid = repo.upsert_connection(&conn).unwrap();
    assert_eq!(cid, ConnectionId::new(1));

    assert_eq!(repo.list_groups().unwrap().len(), 1);
    assert_eq!(repo.get_connection(cid).unwrap().unwrap().id, cid);

    repo.move_connection(cid, None, 5).unwrap();
    let moved = repo.get_connection(cid).unwrap().unwrap();
    assert_eq!(moved.group_id, None);
    assert_eq!(moved.sort, 5);

    assert!(matches!(
        repo.move_group(GroupId::new(999), None, 0),
        Err(RepositoryError::NotFound)
    ));

    repo.delete_connection(cid).unwrap();
    assert!(repo.get_connection(cid).unwrap().is_none());
}

// ---------------------------------------------------------------------------
// ColorLabel & effective_color inheritance
// ---------------------------------------------------------------------------

#[test]
fn color_label_all_variants_round_trip_string_and_json() {
    use cm_core::ColorLabel;

    let expected = [
        (ColorLabel::Red, "red"),
        (ColorLabel::Orange, "orange"),
        (ColorLabel::Yellow, "yellow"),
        (ColorLabel::Green, "green"),
        (ColorLabel::Teal, "teal"),
        (ColorLabel::Blue, "blue"),
        (ColorLabel::Purple, "purple"),
        (ColorLabel::Gray, "gray"),
    ];
    assert_eq!(ColorLabel::ALL.len(), expected.len());
    for (idx, (variant, text)) in expected.into_iter().enumerate() {
        assert_eq!(ColorLabel::ALL[idx], variant);
        assert_eq!(variant.as_str(), text);
        assert_eq!(variant.to_string(), text);
        assert_eq!(ColorLabel::from_str_lossy(text), Some(variant));
        assert_eq!(text.parse::<ColorLabel>(), Ok(variant));
        let json = serde_json::to_string(&variant).unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(serde_json::from_str::<ColorLabel>(&json).unwrap(), variant);
    }

    for invalid in ["", "RED", "magenta", "grey", " red", "blue "] {
        assert_eq!(ColorLabel::from_str_lossy(invalid), None);
        assert!(invalid.parse::<ColorLabel>().is_err());
        assert!(serde_json::from_str::<ColorLabel>(&format!("\"{invalid}\"")).is_err());
    }
}

#[test]
fn connection_and_group_color_o1_json_omission_and_builders() {
    use cm_core::ColorLabel;

    let plain = make_connection(None, None);
    assert_eq!(plain.color, None);
    let plain_json = serde_json::to_string(&plain).unwrap();
    assert!(
        !plain_json.contains("\"color\""),
        "color: None must omit the JSON key for O1 v1 compatibility: {plain_json}"
    );
    assert_eq!(
        serde_json::from_str::<Connection>(&plain_json).unwrap(),
        plain
    );

    let colored = plain.clone().with_color(Some(ColorLabel::Purple));
    assert_eq!(colored.color, Some(ColorLabel::Purple));
    let colored_json = serde_json::to_string(&colored).unwrap();
    assert!(colored_json.contains("\"color\":\"purple\""));
    assert_eq!(
        serde_json::from_str::<Connection>(&colored_json).unwrap(),
        colored
    );
    assert_eq!(colored.with_color(None).color, None);

    let null_color_json = colored_json.replace("\"purple\"", "null");
    assert_eq!(
        serde_json::from_str::<Connection>(&null_color_json)
            .unwrap()
            .color,
        None
    );

    let bad_color_json = colored_json.replace("\"purple\"", "\"magenta\"");
    assert!(serde_json::from_str::<Connection>(&bad_color_json).is_err());

    let g = make_group(1, None, None).with_color(Some(ColorLabel::Orange));
    assert_eq!(g.color, Some(ColorLabel::Orange));
    let g_json = serde_json::to_string(&g).unwrap();
    assert!(g_json.contains("\"color\":\"orange\""));
    assert_eq!(serde_json::from_str::<Group>(&g_json).unwrap(), g);
    let g_cleared_json = serde_json::to_string(&g.with_color(None)).unwrap();
    assert!(!g_cleared_json.contains("\"color\""));
}

#[test]
fn effective_color_precedence_nesting_and_cycle_safety() {
    use cm_core::{ColorLabel, effective_color, effective_group_color};

    let grandparent = make_group(1, None, None).with_color(Some(ColorLabel::Blue));
    let parent = make_group(2, Some(1), None);
    let child = make_group(3, Some(2), None).with_color(Some(ColorLabel::Green));
    let child_plain = make_group(4, Some(2), None);
    let uncolored_root = make_group(5, None, None);
    let groups = [grandparent, parent, child, child_plain, uncolored_root];

    // 1. Explicit connection colour overrides direct and ancestor group colours.
    let explicit = make_connection(Some(3), None).with_color(Some(ColorLabel::Red));
    assert_eq!(effective_color(&explicit, &groups), Some(ColorLabel::Red));

    // 2. Inherit from direct group.
    let direct = make_connection(Some(3), None);
    assert_eq!(effective_color(&direct, &groups), Some(ColorLabel::Green));

    // 3. Inherit from grandparent through uncoloured intermediate groups.
    let deep = make_connection(Some(4), None);
    assert_eq!(effective_color(&deep, &groups), Some(ColorLabel::Blue));
    assert_eq!(
        effective_group_color(GroupId::new(4), &groups),
        Some(ColorLabel::Blue)
    );

    // 4. None when neither connection nor ancestors have a colour, or root/missing group.
    assert_eq!(
        effective_color(&make_connection(Some(5), None), &groups),
        None
    );
    assert_eq!(effective_color(&make_connection(None, None), &groups), None);
    assert_eq!(
        effective_color(&make_connection(Some(999), None), &groups),
        None
    );

    // 5. Self-cycle terminates safely.
    let self_cycle_none = [make_group(10, Some(10), None)];
    assert_eq!(
        effective_color(&make_connection(Some(10), None), &self_cycle_none),
        None
    );
    let self_cycle_colored = [make_group(10, Some(10), None).with_color(Some(ColorLabel::Teal))];
    assert_eq!(
        effective_color(&make_connection(Some(10), None), &self_cycle_colored),
        Some(ColorLabel::Teal)
    );

    // 6. Multi-node cycle terminates safely without infinite loop.
    let cycle_none = [
        make_group(1, Some(3), None),
        make_group(2, Some(1), None),
        make_group(3, Some(2), None),
    ];
    assert_eq!(
        effective_color(&make_connection(Some(1), None), &cycle_none),
        None
    );

    // Multi-node cycle where one node on the cycle carries a colour still resolves it.
    let cycle_with_color = [
        make_group(1, Some(2), None),
        make_group(2, Some(3), None),
        make_group(3, Some(1), None).with_color(Some(ColorLabel::Yellow)),
    ];
    assert_eq!(
        effective_color(&make_connection(Some(1), None), &cycle_with_color),
        Some(ColorLabel::Yellow)
    );
}

#[test]
fn ssh_options_constants_o1_serde_and_normalization() {
    assert_eq!(SshSettings::KEEPALIVE_MIN_SECS, 10);
    assert_eq!(SshSettings::KEEPALIVE_MAX_SECS, 3600);
    assert_eq!(SshSettings::STARTUP_COMMAND_MAX_BYTES, 1024);

    let plain = SshSettings::new("ssh.example", 22, "ops", SshAuthMethod::Password);
    assert_eq!(plain.keepalive_secs, None);
    assert_eq!(plain.startup_command, None);

    // O1: unset optional fields are omitted from JSON.
    let plain_json = serde_json::to_string(&plain).unwrap();
    assert!(!plain_json.contains("keepalive_secs"));
    assert!(!plain_json.contains("startup_command"));
    assert_eq!(
        serde_json::from_str::<SshSettings>(&plain_json).unwrap(),
        plain
    );

    // Explicit null and empty startup_command normalize to None.
    let with_nulls = r#"{"host":"ssh.example","port":22,"username":"ops","auth_method":{"method":"password"},"keepalive_secs":null,"startup_command":null}"#;
    assert_eq!(
        serde_json::from_str::<SshSettings>(with_nulls).unwrap(),
        plain
    );
    let with_empty = r#"{"host":"ssh.example","port":22,"username":"ops","auth_method":{"method":"password"},"startup_command":""}"#;
    assert_eq!(
        serde_json::from_str::<SshSettings>(with_empty).unwrap(),
        plain
    );

    // Builder and Connection::new normalize Some("") -> None.
    let via_builder = SshSettings::new("ssh.example", 22, "ops", SshAuthMethod::Password)
        .with_startup_command(Some(String::new()));
    assert_eq!(via_builder.startup_command, None);

    let mut manual = SshSettings::new("ssh.example", 22, "ops", SshAuthMethod::Password);
    manual.startup_command = Some(String::new());
    let conn = Connection::new(
        ConnectionId::new(1),
        None,
        "ssh-empty".to_string(),
        ConnectionKind::Ssh,
        ConnectionSettings::Ssh(manual),
        None,
        0,
        0,
        0,
    )
    .expect("empty startup_command normalizes to None");
    let ConnectionSettings::Ssh(stored) = &conn.settings else {
        panic!("expected ssh settings");
    };
    assert_eq!(stored.startup_command, None);

    // Set values round-trip cleanly.
    let configured = SshSettings::new("ssh.example", 22, "ops", SshAuthMethod::Agent)
        .with_keepalive_secs(Some(30))
        .with_startup_command(Some("tmux attach -t main || tmux new -s main".to_owned()));
    let configured_json = serde_json::to_string(&configured).unwrap();
    assert!(configured_json.contains("\"keepalive_secs\":30"));
    assert!(
        configured_json.contains("\"startup_command\":\"tmux attach -t main || tmux new -s main\"")
    );
    assert_eq!(
        serde_json::from_str::<SshSettings>(&configured_json).unwrap(),
        configured
    );
}

#[test]
fn ssh_options_validation_boundaries_and_rejections() {
    let make_ssh = |keepalive_secs: Option<u16>, startup_command: Option<String>| {
        let mut ssh = SshSettings::new("ssh.example", 22, "ops", SshAuthMethod::Password);
        ssh.keepalive_secs = keepalive_secs;
        ssh.startup_command = startup_command;
        Connection::new(
            ConnectionId::new(1),
            None,
            "ssh".to_string(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(ssh),
            None,
            0,
            0,
            0,
        )
    };

    // Valid boundaries: None, min (10), max (3600), empty -> None, 1024 B command.
    assert!(make_ssh(None, None).is_ok());
    assert!(make_ssh(Some(SshSettings::KEEPALIVE_MIN_SECS), None).is_ok());
    assert!(make_ssh(Some(SshSettings::KEEPALIVE_MAX_SECS), None).is_ok());
    assert!(make_ssh(Some(60), Some(String::new())).is_ok());
    let max_cmd = "a".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES);
    let max_conn = make_ssh(Some(10), Some(max_cmd.clone())).expect("1024 B command valid");
    assert_eq!(
        match &max_conn.settings {
            ConnectionSettings::Ssh(s) => s.startup_command.as_deref(),
            _ => None,
        },
        Some(max_cmd.as_str())
    );

    // Out-of-range keepalive rejected.
    for bad_ka in [0_u16, 1, 9, 3601, u16::MAX] {
        let err = make_ssh(Some(bad_ka), None).unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::SshKeepaliveOutOfRange {
                    value,
                    min: SshSettings::KEEPALIVE_MIN_SECS,
                    max: SshSettings::KEEPALIVE_MAX_SECS,
                } if value == bad_ka
            ),
            "expected SshKeepaliveOutOfRange for {bad_ka}, got {err:?}"
        );
    }

    // Over-limit startup_command rejected (never truncated).
    let over_cmd = "a".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES + 1);
    let err = make_ssh(None, Some(over_cmd)).unwrap_err();
    assert!(matches!(
        err,
        DomainError::SshStartupCommandTooLong {
            len: 1025,
            max: SshSettings::STARTUP_COMMAND_MAX_BYTES,
        }
    ));

    // Control characters and line separators rejected.
    for bad_cmd in [
        "echo hi\necho bye",
        "echo hi\recho bye",
        "echo hi\0bye",
        "echo\thi",
        "echo \x1b[31mred",
        "echo \x7f",
        "echo \u{0085}next",
        "echo \u{2028}line",
        "echo \u{2029}para",
    ] {
        let err = make_ssh(None, Some(bad_cmd.to_owned())).unwrap_err();
        assert!(
            matches!(err, DomainError::SshStartupCommandInvalidChars),
            "expected SshStartupCommandInvalidChars for {bad_cmd:?}, got {err:?}"
        );
    }

    // sanitize_from_storage fails soft for out-of-range keepalive and empty command.
    for bad_ka in [0_u16, 5, 9, 3601, 9999] {
        let mut ssh = SshSettings::new("ssh.example", 22, "ops", SshAuthMethod::Password);
        ssh.keepalive_secs = Some(bad_ka);
        ssh.startup_command = Some(String::new());
        ssh.sanitize_from_storage();
        assert_eq!(ssh.keepalive_secs, None);
        assert_eq!(ssh.startup_command, None);
    }
    let mut valid_ssh = SshSettings::new("ssh.example", 22, "ops", SshAuthMethod::Password)
        .with_keepalive_secs(Some(45))
        .with_startup_command(Some("ls -la".to_owned()));
    valid_ssh.sanitize_from_storage();
    assert_eq!(valid_ssh.keepalive_secs, Some(45));
    assert_eq!(valid_ssh.startup_command.as_deref(), Some("ls -la"));
}
