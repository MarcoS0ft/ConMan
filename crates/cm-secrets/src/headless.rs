//! Promptless Secret Service credential access for unattended processes.
//!
//! This adapter uses the same persistent default collection and canonical
//! `(service, username, target=default)` attributes as the Linux keyring
//! backend. Every operation verifies that the collection and any matching
//! item are already unlocked; it never sends an unlock request.

use std::collections::HashMap;
use std::sync::Mutex;

use cm_core::{CredentialError, CredentialRef, CredentialStore, Secret};
use dbus_secret_service::{
    Collection, EncryptionType, Error as SecretServiceError, Item, SecretService,
};

const DEFAULT_TARGET: &str = "default";
const ITEM_LABEL: &str = "ConMan credential";

/// Linux Secret Service adapter that fails closed instead of requesting UI
/// prompts when a collection or item is locked.
pub struct HeadlessSecretStore {
    io: Mutex<()>,
}

impl HeadlessSecretStore {
    pub fn new() -> Self {
        Self { io: Mutex::new(()) }
    }

    fn lock_io(&self) -> std::sync::MutexGuard<'_, ()> {
        self.io
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Default for HeadlessSecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for HeadlessSecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeadlessSecretStore")
            .finish_non_exhaustive()
    }
}

impl CredentialStore for HeadlessSecretStore {
    fn store(&self, key: &CredentialRef, secret: &Secret) -> Result<(), CredentialError> {
        let _io = self.lock_io();
        let service = connect_without_prompts()?;
        let collection = unlocked_default_collection(&service)?;
        match unique_item(matching_items(&collection, key)?)? {
            Some(item) => {
                ensure_item_unlocked(&item)?;
                item.set_secret(secret.expose(), "text/plain")
                    .map_err(operation_error)
            }
            None => collection
                .create_item(
                    ITEM_LABEL,
                    canonical_attributes(key),
                    secret.expose(),
                    true,
                    "text/plain",
                )
                .map(|_| ())
                .map_err(operation_error),
        }
    }

    fn get(&self, key: &CredentialRef) -> Result<Option<Secret>, CredentialError> {
        let _io = self.lock_io();
        let service = connect_without_prompts()?;
        let collection = unlocked_default_collection(&service)?;
        match unique_item(matching_items(&collection, key)?)? {
            None => Ok(None),
            Some(item) => {
                ensure_item_unlocked(&item)?;
                item.get_secret()
                    .map(Secret::new)
                    .map(Some)
                    .map_err(operation_error)
            }
        }
    }

    fn delete(&self, key: &CredentialRef) -> Result<(), CredentialError> {
        let _io = self.lock_io();
        let service = connect_without_prompts()?;
        let collection = unlocked_default_collection(&service)?;
        match unique_item(matching_items(&collection, key)?)? {
            None => Ok(()),
            Some(item) => {
                ensure_item_unlocked(&item)?;
                match item.delete() {
                    Ok(()) | Err(SecretServiceError::NoResult) => Ok(()),
                    Err(error) => Err(operation_error(error)),
                }
            }
        }
    }
}

fn connect_without_prompts() -> Result<SecretService, CredentialError> {
    SecretService::connect_with_max_prompt_timeout(EncryptionType::Dh, 0)
        .map_err(super::linux::readiness_error)
}

fn unlocked_default_collection<'a>(
    service: &'a SecretService,
) -> Result<Collection<'a>, CredentialError> {
    let collection = service
        .get_default_collection()
        .map_err(super::linux::readiness_error)?;
    if collection
        .is_locked()
        .map_err(super::linux::readiness_error)?
    {
        return Err(CredentialError::Backend(
            "Linux Secret Service default collection is locked; unlock the gateway user's credential wallet".to_owned(),
        ));
    }
    Ok(collection)
}

fn matching_items<'a>(
    collection: &'a Collection<'_>,
    key: &CredentialRef,
) -> Result<Vec<Item<'a>>, CredentialError> {
    collection
        .search_items(canonical_attributes(key))
        .map_err(operation_error)
}

fn operation_error(error: SecretServiceError) -> CredentialError {
    match error {
        SecretServiceError::NoResult => CredentialError::Backend(
            "Linux Secret Service credential entry changed during the operation".to_owned(),
        ),
        other => super::linux::readiness_error(other),
    }
}

fn unique_item<T>(mut items: Vec<T>) -> Result<Option<T>, CredentialError> {
    if items.len() > 1 {
        return Err(ambiguous_entry());
    }
    Ok(items.pop())
}

fn canonical_attributes(key: &CredentialRef) -> HashMap<&str, &str> {
    HashMap::from([
        ("service", key.service()),
        ("username", key.account()),
        ("target", DEFAULT_TARGET),
    ])
}

fn ensure_item_unlocked(item: &Item<'_>) -> Result<(), CredentialError> {
    if item.is_locked().map_err(operation_error)? {
        return Err(CredentialError::Backend(
            "Linux Secret Service credential item is locked; unlock the gateway user's credential wallet".to_owned(),
        ));
    }
    Ok(())
}

fn ambiguous_entry() -> CredentialError {
    CredentialError::Backend(
        "multiple Linux Secret Service entries match one credential reference".to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::{CredentialId, CredentialPurpose};

    #[test]
    fn matching_is_exact_to_current_default_collection_attributes() {
        let key = CredentialRef::new(CredentialId::new(41), CredentialPurpose::SshKey);
        let attributes = canonical_attributes(&key);
        assert_eq!(attributes.len(), 3);
        assert_eq!(attributes.get("service"), Some(&CredentialRef::SERVICE));
        assert_eq!(attributes.get("username"), Some(&"cred:41:ssh-key"));
        assert_eq!(attributes.get("target"), Some(&DEFAULT_TARGET));
    }

    #[test]
    fn unique_item_preserves_absent_and_single_entry_semantics_and_rejects_duplicates() {
        assert_eq!(unique_item::<u8>(Vec::new()).unwrap(), None);
        assert_eq!(unique_item(vec![9]).unwrap(), Some(9));
        assert!(matches!(
            unique_item(vec![1, 2]),
            Err(CredentialError::Backend(message))
                if message.contains("multiple") && message.contains("match")
        ));
    }
}
