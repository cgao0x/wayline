use keyring::{Entry, Error as KeyringErr};
use zeroize::Zeroizing;

use ot_core::{models::SecretKind, AppError, AppResult};

/// OS Keyring service namespace shared across macOS Keychain, Windows Credential Manager,
/// and Linux Secret Service.
pub const KEYRING_SERVICE: &str = "opentruth.v1";

/// Write-only / memory-only credential boundary backed by the OS native keyring.
/// Plaintext secrets never touch SQLite.
#[derive(Debug, Default, Clone)]
pub struct SecretStore {
    service: String,
}

impl SecretStore {
    pub fn new() -> Self {
        Self {
            service: KEYRING_SERVICE.to_string(),
        }
    }

    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// Map `(SecretKind, id)` into the canonical Keyring account key.
    pub fn account_key(kind: SecretKind, id: &str) -> AppResult<String> {
        let trimmed = id.trim();
        match kind {
            SecretKind::SyncMasterKey => Ok("sync_master_key".to_string()),
            SecretKind::SshKey => {
                Self::require_non_empty("id", trimmed)?;
                Ok(format!("ssh_key:{trimmed}"))
            }
            SecretKind::SubUrl => {
                Self::require_non_empty("id", trimmed)?;
                Ok(format!("sub_url:{trimmed}"))
            }
            SecretKind::AiKey => {
                Self::require_non_empty("id", trimmed)?;
                Ok(format!("ai_key:{trimmed}"))
            }
            SecretKind::CfToken => {
                Self::require_non_empty("id", trimmed)?;
                Ok(format!("cf_token:{trimmed}"))
            }
        }
    }

    fn require_non_empty(field: &str, val: &str) -> AppResult<()> {
        if val.is_empty() {
            return Err(AppError::ValidationError {
                field: field.to_string(),
                reason: "secret identifier cannot be empty".to_string(),
            });
        }
        Ok(())
    }

    /// Store a secret in the OS keyring and return its opaque reference ID.
    /// Never echoes the plaintext back to callers.
    pub fn set_secret(
        &self,
        kind: SecretKind,
        id: &str,
        plaintext_secret: &str,
    ) -> AppResult<String> {
        if plaintext_secret.trim().is_empty() {
            return Err(AppError::ValidationError {
                field: "plaintext_secret".to_string(),
                reason: "secret value cannot be empty".to_string(),
            });
        }
        let account = Self::account_key(kind, id)?;
        let entry = Entry::new(&self.service, &account).map_err(|e| AppError::KeyringError {
            message: format!("failed to initialize keyring entry {account}: {e}"),
        })?;
        entry
            .set_password(plaintext_secret)
            .map_err(|e| AppError::KeyringError {
                message: format!("failed to store secret {account}: {e}"),
            })?;
        Ok(account)
    }

    /// Retrieve a secret wrapped in `Zeroizing<String>` so memory is wiped on drop.
    pub fn get_secret(
        &self,
        kind: SecretKind,
        id: &str,
    ) -> AppResult<Option<Zeroizing<String>>> {
        let account = Self::account_key(kind, id)?;
        let entry = Entry::new(&self.service, &account).map_err(|e| AppError::KeyringError {
            message: format!("failed to initialize keyring entry {account}: {e}"),
        })?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(KeyringErr::NoEntry) => Ok(None),
            Err(e) => Err(AppError::KeyringError {
                message: format!("failed to read secret {account}: {e}"),
            }),
        }
    }

    /// Check whether a secret exists without returning its value.
    pub fn has_secret(&self, kind: SecretKind, id: &str) -> AppResult<bool> {
        Ok(self.get_secret(kind, id)?.is_some())
    }

    /// Remove a secret from the OS keyring if present.
    pub fn delete_secret(&self, kind: SecretKind, id: &str) -> AppResult<()> {
        let account = Self::account_key(kind, id)?;
        let entry = Entry::new(&self.service, &account).map_err(|e| AppError::KeyringError {
            message: format!("failed to initialize keyring entry {account}: {e}"),
        })?;
        match entry.delete_credential() {
            Ok(()) | Err(KeyringErr::NoEntry) => Ok(()),
            Err(e) => Err(AppError::KeyringError {
                message: format!("failed to delete secret {account}: {e}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_canonical_account_keys() {
        assert_eq!(
            SecretStore::account_key(SecretKind::SshKey, "srv-tokyo").unwrap(),
            "ssh_key:srv-tokyo"
        );
        assert_eq!(
            SecretStore::account_key(SecretKind::SubUrl, "sub1").unwrap(),
            "sub_url:sub1"
        );
        assert_eq!(
            SecretStore::account_key(SecretKind::AiKey, "gemini").unwrap(),
            "ai_key:gemini"
        );
        assert_eq!(
            SecretStore::account_key(SecretKind::CfToken, "acc-1").unwrap(),
            "cf_token:acc-1"
        );
        assert_eq!(
            SecretStore::account_key(SecretKind::SyncMasterKey, "").unwrap(),
            "sync_master_key"
        );
    }

    #[test]
    fn rejects_empty_identifier_for_scoped_secrets() {
        let err = SecretStore::account_key(SecretKind::AiKey, "   ").unwrap_err();
        assert!(matches!(err, AppError::ValidationError { .. }));
    }
}
