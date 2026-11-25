//! OS Keyring boundary (`opentruth.v1`), Argon2id + XChaCha20-Poly1305 E2EE primitives,
//! and tombstone-aware multi-device snapshot synchronization.

pub mod crypto;
pub mod secrets;
pub mod sync;

pub use crypto::{
    decrypt_with_key, decrypt_with_passphrase, derive_key_argon2id, encrypt_with_key,
    encrypt_with_passphrase, EncryptedEnvelope,
};
pub use secrets::{SecretStore, KEYRING_SERVICE};
pub use sync::{SyncManager, SyncSnapshot};
