use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use ot_core::{AppError, AppResult};

pub const ENVELOPE_VERSION: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const XNONCE_LEN: usize = 24;

/// Versioned end-to-end encrypted sync payload (`Argon2id` + `XChaCha20-Poly1305`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub version: u8,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Derive a 256-bit symmetric key from a user passphrase using Argon2id.
pub fn derive_key_argon2id(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
) -> AppResult<Zeroizing<[u8; KEY_LEN]>> {
    if passphrase.is_empty() {
        return Err(AppError::ValidationError {
            field: "passphrase".to_string(),
            reason: "sync passphrase cannot be empty".to_string(),
        });
    }

    // Balanced Argon2id parameters: 19 MiB memory, 2 iterations, 1 lane.
    let params = Params::new(19 * 1024, 2, 1, Some(KEY_LEN)).map_err(|e| {
        AppError::KeyringError {
            message: format!("invalid Argon2id parameters: {e}"),
        }
    })?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| AppError::KeyringError {
            message: format!("Argon2id key derivation failed: {e}"),
        })?;
    Ok(key)
}

/// Encrypt `plaintext` using a 32-byte key and a fresh random 24-byte `XNonce`.
pub fn encrypt_with_key(
    key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    plaintext: &[u8],
) -> AppResult<EncryptedEnvelope> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|e| AppError::KeyringError {
        message: format!("failed to initialize XChaCha20-Poly1305 cipher: {e}"),
    })?;

    let mut nonce_bytes = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| AppError::KeyringError {
            message: format!("XChaCha20-Poly1305 encryption failed: {e}"),
        })?;

    Ok(EncryptedEnvelope {
        version: ENVELOPE_VERSION,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

/// Decrypt an `EncryptedEnvelope` using a 32-byte key, returning `Zeroizing<Vec<u8>>`.
pub fn decrypt_with_key(
    key: &[u8; KEY_LEN],
    envelope: &EncryptedEnvelope,
) -> AppResult<Zeroizing<Vec<u8>>> {
    if envelope.version != ENVELOPE_VERSION {
        return Err(AppError::ValidationError {
            field: "version".to_string(),
            reason: format!("unsupported sync envelope version: {}", envelope.version),
        });
    }

    let nonce_bytes = B64
        .decode(&envelope.nonce_b64)
        .map_err(|e| AppError::ValidationError {
            field: "nonce_b64".to_string(),
            reason: format!("invalid base64 nonce: {e}"),
        })?;
    if nonce_bytes.len() != XNONCE_LEN {
        return Err(AppError::ValidationError {
            field: "nonce_b64".to_string(),
            reason: format!("expected {XNONCE_LEN}-byte XNonce, got {}", nonce_bytes.len()),
        });
    }

    let ciphertext = B64
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| AppError::ValidationError {
            field: "ciphertext_b64".to_string(),
            reason: format!("invalid base64 ciphertext: {e}"),
        })?;

    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|e| AppError::KeyringError {
        message: format!("failed to initialize XChaCha20-Poly1305 cipher: {e}"),
    })?;
    let nonce = XNonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_slice())
        .map_err(|_| AppError::KeyringError {
            message: "decryption failed: invalid key or corrupted ciphertext".to_string(),
        })?;

    Ok(Zeroizing::new(plaintext))
}

/// Derive a fresh random salt + Argon2id key and encrypt `plaintext`.
pub fn encrypt_with_passphrase(passphrase: &str, plaintext: &[u8]) -> AppResult<EncryptedEnvelope> {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let key = derive_key_argon2id(passphrase.as_bytes(), &salt)?;
    encrypt_with_key(&key, &salt, plaintext)
}

/// Re-derive the Argon2id key from `envelope.salt_b64` and decrypt `envelope`.
pub fn decrypt_with_passphrase(
    passphrase: &str,
    envelope: &EncryptedEnvelope,
) -> AppResult<Zeroizing<Vec<u8>>> {
    let salt_vec = B64
        .decode(&envelope.salt_b64)
        .map_err(|e| AppError::ValidationError {
            field: "salt_b64".to_string(),
            reason: format!("invalid base64 salt: {e}"),
        })?;
    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| AppError::ValidationError {
            field: "salt_b64".to_string(),
            reason: format!("expected {SALT_LEN}-byte Argon2id salt"),
        })?;
    let key = derive_key_argon2id(passphrase.as_bytes(), &salt)?;
    decrypt_with_key(&key, envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_xchacha20_roundtrip_and_tamper_detection() {
        let secret = b"opentruth-e2ee-snapshot-payload";
        let env = encrypt_with_passphrase("correct-horse-battery-staple", secret)
            .expect("encryption must succeed");

        let dec = decrypt_with_passphrase("correct-horse-battery-staple", &env)
            .expect("decryption must succeed");
        assert_eq!(dec.as_slice(), secret);

        let wrong = decrypt_with_passphrase("wrong-passphrase", &env);
        assert!(matches!(wrong, Err(AppError::KeyringError { .. })));
    }
}
