use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD_NO_PAD as B64_NO_PAD, Engine as _};
use chrono::Utc;
use russh::client::{self, Handle};
use russh::ChannelMsg;
use russh_keys::key::PublicKey;
use russh_keys::PublicKeyBase64;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use wl_core::models::{HostKeyChallenge, KnownHostEntry, SecretKind, SshAuthMethod};
use wl_core::{AppError, AppResult, Database};
use wl_sync::SecretStore;

/// Output returned by a single non-interactive SSH command execution.
#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

#[derive(Debug, Clone)]
struct ObservedHostKey {
    algorithm: String,
    sha256_fingerprint: String,
    mismatch_expected_fp: Option<String>,
}

/// `russh` client handler enforcing Trust-On-First-Use (TOFU) host key verification
/// against `known_hosts` in SQLite.
pub struct TofuClientHandler {
    server_id: String,
    host: String,
    port: u16,
    db: Database,
    probe_only: bool,
    trusted_fp: Option<String>,
    observed: Arc<Mutex<Option<ObservedHostKey>>>,
}

#[async_trait]
impl client::Handler for TofuClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let algorithm = server_public_key.name().to_string();
        let public_key_b64 = server_public_key.public_key_base64();
        let key_bytes = server_public_key.public_key_bytes();
        let digest = Sha256::digest(&key_bytes);
        let sha256_fingerprint = format!("SHA256:{}", B64_NO_PAD.encode(digest));

        // Check ALL known_hosts entries for this (host, port) endpoint to prevent
        // MITM downgrade/bypass by switching host key algorithms.
        let endpoint_entries = self
            .db
            .list_known_hosts_for_endpoint(&self.host, self.port)
            .unwrap_or_default();
        let (existing_same_algo, mismatch_expected_fp) =
            evaluate_endpoint_known_hosts(&endpoint_entries, &algorithm, &sha256_fingerprint);

        {
            let mut obs = self.observed.lock().await;
            *obs = Some(ObservedHostKey {
                algorithm: algorithm.clone(),
                sha256_fingerprint: sha256_fingerprint.clone(),
                mismatch_expected_fp: mismatch_expected_fp.clone(),
            });
        }

        if self.probe_only {
            // Abort handshake immediately after capturing the host key.
            return Ok(false);
        }

        if mismatch_expected_fp.is_some() {
            return Ok(false);
        }

        if let Some(expected_trusted) = &self.trusted_fp {
            if expected_trusted != &sha256_fingerprint {
                return Ok(false);
            }
        }

        // Persist or refresh last_verified_at in `known_hosts`.
        let now = Utc::now().timestamp();
        let first_seen = existing_same_algo.map(|e| e.first_seen_at).unwrap_or(now);
        let _ = self.db.upsert_known_host(&KnownHostEntry {
            host: self.host.clone(),
            port: self.port,
            algorithm,
            public_key_b64,
            sha256_fingerprint,
            first_seen_at: first_seen,
            last_verified_at: now,
        });

        let _ = &self.server_id;
        Ok(true)
    }
}

/// Async `russh` connection pool keyed by `server_id`.
#[derive(Clone, Default)]
pub struct SshPool {
    handles: Arc<RwLock<HashMap<String, Arc<Handle<TofuClientHandler>>>>>,
}

impl SshPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-flight TOFU probe: connects to `host:port`, captures the server's public key
    /// fingerprint, and returns a `HostKeyChallenge` without authenticating or running commands.
    pub async fn verify_host_key(
        &self,
        db: &Database,
        host: &str,
        port: u16,
    ) -> AppResult<HostKeyChallenge> {
        let clean_host = host.trim();
        if clean_host.is_empty() || port == 0 {
            return Err(AppError::ValidationError {
                field: "host".to_string(),
                reason: "invalid SSH host or port".to_string(),
            });
        }

        let observed = Arc::new(Mutex::new(None));
        let handler = TofuClientHandler {
            server_id: "probe".to_string(),
            host: clean_host.to_string(),
            port,
            db: db.clone(),
            probe_only: true,
            trusted_fp: None,
            observed: Arc::clone(&observed),
        };

        let config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(10)),
            ..Default::default()
        });

        let connect_res = tokio::time::timeout(
            Duration::from_secs(8),
            client::connect(config, (clean_host, port), handler),
        )
        .await;

        let obs = observed.lock().await.clone();
        match obs {
            Some(key_info) => {
                let is_known = !db.list_known_hosts_for_endpoint(clean_host, port)?.is_empty();
                Ok(HostKeyChallenge {
                    host: clean_host.to_string(),
                    port,
                    algorithm: key_info.algorithm,
                    sha256_fingerprint: key_info.sha256_fingerprint,
                    is_known,
                    mismatch: key_info.mismatch_expected_fp.is_some(),
                    previous_fingerprint: key_info.mismatch_expected_fp,
                })
            }
            None => {
                let err_detail = match connect_res {
                    Err(_) => "SSH host key probe timed out".to_string(),
                    Ok(Err(e)) => format!("SSH TCP/handshake failed: {e}"),
                    Ok(Ok(_)) => "server did not present a host key".to_string(),
                };
                Err(AppError::SshError {
                    message: err_detail,
                })
            }
        }
    }

    /// Pin a user-verified TOFU fingerprint into `known_hosts` before adding a server.
    pub fn record_trusted_fingerprint(
        db: &Database,
        host: &str,
        port: u16,
        algorithm: &str,
        sha256_fingerprint: &str,
    ) -> AppResult<()> {
        let now = Utc::now().timestamp();
        db.upsert_known_host(&KnownHostEntry {
            host: host.to_string(),
            port,
            algorithm: algorithm.to_string(),
            public_key_b64: String::new(),
            sha256_fingerprint: sha256_fingerprint.to_string(),
            first_seen_at: now,
            last_verified_at: now,
        })
    }

    /// Obtain or establish a pooled, authenticated `russh` session handle for `server_id`.
    pub async fn get_or_connect(
        &self,
        db: &Database,
        secrets: &SecretStore,
        server_id: &str,
    ) -> AppResult<Arc<Handle<TofuClientHandler>>> {
        if let Some(existing) = self.handles.read().await.get(server_id).cloned() {
            if !existing.is_closed() {
                return Ok(existing);
            }
            self.handles.write().await.remove(server_id);
        }

        let meta = db.get_server_credential_meta(server_id)?;
        let observed = Arc::new(Mutex::new(None));
        let handler = TofuClientHandler {
            server_id: meta.id.clone(),
            host: meta.host.clone(),
            port: meta.port,
            db: db.clone(),
            probe_only: false,
            trusted_fp: None,
            observed: Arc::clone(&observed),
        };

        let config = Arc::new(client::Config {
            keepalive_interval: Some(Duration::from_secs(15)),
            keepalive_max: 3,
            ..Default::default()
        });

        let mut handle = match tokio::time::timeout(
            Duration::from_secs(12),
            client::connect(config, (meta.host.as_str(), meta.port), handler),
        )
        .await
        {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => {
                if let Some(obs) = observed.lock().await.clone() {
                    if let Some(expected_fp) = obs.mismatch_expected_fp {
                        return Err(AppError::SshHostKeyMismatch {
                            server_id: server_id.to_string(),
                            expected_fp,
                            actual_fp: obs.sha256_fingerprint,
                        });
                    }
                }
                return Err(AppError::SshError {
                    message: format!("SSH connect to {} failed: {e}", meta.host),
                });
            }
            Err(_) => {
                return Err(AppError::SshError {
                    message: format!("SSH connect to {}:{} timed out", meta.host, meta.port),
                });
            }
        };

        self.authenticate(&mut handle, secrets, &meta.username, &meta.auth_method)
            .await?;

        let shared = Arc::new(handle);
        self.handles
            .write()
            .await
            .insert(server_id.to_string(), Arc::clone(&shared));
        Ok(shared)
    }

    async fn authenticate(
        &self,
        handle: &mut Handle<TofuClientHandler>,
        secrets: &SecretStore,
        username: &str,
        auth_method: &SshAuthMethod,
    ) -> AppResult<()> {
        match auth_method {
            SshAuthMethod::ManagedEd25519 { key_ref_id } => {
                let raw = secrets
                    .get_secret(SecretKind::SshKey, key_ref_id)?
                    .ok_or_else(|| AppError::KeyringError {
                        message: format!("SSH private key not found in Keyring: {key_ref_id}"),
                    })?;
                let pem = resolve_private_key_material(raw.as_str())?;
                let passphrase = secrets
                    .get_secret(SecretKind::SshKey, &format!("{key_ref_id}:passphrase"))?;
                let key_pair = russh_keys::decode_secret_key(
                    &pem,
                    passphrase.as_ref().map(|p| p.as_str()),
                )
                .map_err(|e| AppError::SshError {
                    message: format!("failed to decode SSH private key: {e}"),
                })?;
                let auth_ok = handle
                    .authenticate_publickey(username, Arc::new(key_pair))
                    .await
                    .map_err(|e| AppError::SshError {
                        message: format!("SSH publickey auth failed: {e}"),
                    })?;
                if !auth_ok {
                    return Err(AppError::SshError {
                        message: format!("SSH server rejected publickey for user {username}"),
                    });
                }
                Ok(())
            }
            SshAuthMethod::Password { key_ref_id } => {
                let pw = secrets
                    .get_secret(SecretKind::SshKey, key_ref_id)?
                    .ok_or_else(|| AppError::KeyringError {
                        message: format!("SSH password not found in Keyring: {key_ref_id}"),
                    })?;
                let auth_ok = handle
                    .authenticate_password(username, pw.as_str())
                    .await
                    .map_err(|e| AppError::SshError {
                        message: format!("SSH password auth failed: {e}"),
                    })?;
                if !auth_ok {
                    return Err(AppError::SshError {
                        message: format!("SSH server rejected password for user {username}"),
                    });
                }
                Ok(())
            }
            SshAuthMethod::SshAgent => {
                #[cfg(unix)]
                {
                    let mut agent = russh_keys::agent::client::AgentClient::connect_env()
                        .await
                        .map_err(|e| AppError::SshError {
                            message: format!("failed to connect ssh-agent: {e}"),
                        })?;
                    let keys = agent.request_identities().await.map_err(|e| AppError::SshError {
                        message: format!("failed to list ssh-agent identities: {e}"),
                    })?;
                    for key in keys {
                        let (next_agent, res) =
                            handle.authenticate_future(username, key, agent).await;
                        agent = next_agent;
                        if res.is_ok_and(|ok| ok) {
                            return Ok(());
                        }
                    }
                    Err(AppError::SshError {
                        message: "no ssh-agent identity accepted by server".to_string(),
                    })
                }
                #[cfg(not(unix))]
                {
                    Err(AppError::SshError {
                        message: "Windows 暂不支持 ssh-agent 转发，请选择密码或私钥认证".to_string(),
                    })
                }
            }
        }
    }

    /// Execute a command on `server_id` over a single SSH exec channel.
    /// Automatically evicts a stale pooled handle and retries once on connection drop.
    pub async fn exec_command(
        &self,
        db: &Database,
        secrets: &SecretStore,
        server_id: &str,
        command: &str,
    ) -> AppResult<ExecOutput> {
        self.exec_command_cancellable(db, secrets, server_id, command, std::future::pending())
            .await
    }

    /// Execute a command on `server_id` with cancellation support: on cancellation,
    /// sends best-effort SSH `SIGINT` + `EOF` + `Close` to the remote channel.
    pub async fn exec_command_cancellable<F>(
        &self,
        db: &Database,
        secrets: &SecretStore,
        server_id: &str,
        command: &str,
        cancel_fut: F,
    ) -> AppResult<ExecOutput>
    where
        F: std::future::Future<Output = ()> + Send,
    {
        tokio::pin!(cancel_fut);
        let had_cached = self.handles.read().await.contains_key(server_id);
        match self
            .exec_command_once(db, secrets, server_id, command, &mut cancel_fut)
            .await
        {
            Ok(out) => Ok(out),
            Err(err) if had_cached && is_retryable_connection_error(&err) => {
                self.evict_handle(server_id).await;
                self.exec_command_once(db, secrets, server_id, command, &mut cancel_fut)
                    .await
            }
            Err(err) => {
                if is_retryable_connection_error(&err) {
                    self.evict_handle(server_id).await;
                }
                Err(err)
            }
        }
    }

    async fn exec_command_once<F>(
        &self,
        db: &Database,
        secrets: &SecretStore,
        server_id: &str,
        command: &str,
        cancel_fut: &mut std::pin::Pin<&mut F>,
    ) -> AppResult<ExecOutput>
    where
        F: std::future::Future<Output = ()> + Send,
    {
        let handle = tokio::select! {
            _ = cancel_fut.as_mut() => {
                return Err(AppError::SshError {
                    message: "execution aborted via CancellationToken".to_string(),
                });
            }
            res = self.get_or_connect(db, secrets, server_id) => res?,
        };

        let mut channel = tokio::select! {
            _ = cancel_fut.as_mut() => {
                return Err(AppError::SshError {
                    message: "execution aborted via CancellationToken".to_string(),
                });
            }
            res = tokio::time::timeout(Duration::from_secs(10), handle.channel_open_session()) => {
                res.map_err(|_| AppError::SshError {
                    message: "timed out opening SSH exec channel".to_string(),
                })?
                .map_err(|e| AppError::SshError {
                    message: format!("failed to open SSH exec channel: {e}"),
                })?
            }
        };

        tokio::select! {
            _ = cancel_fut.as_mut() => {
                let _ = channel.signal(russh::Sig::INT).await;
                let _ = channel.eof().await;
                let _ = channel.close().await;
                return Err(AppError::SshError {
                    message: "execution aborted via CancellationToken".to_string(),
                });
            }
            res = tokio::time::timeout(Duration::from_secs(10), channel.exec(true, command)) => {
                res.map_err(|_| AppError::SshError {
                    message: "timed out starting SSH command".to_string(),
                })?
                .map_err(|e| AppError::SshError {
                    message: format!("failed to execute SSH command: {e}"),
                })?;
            }
        }

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: i32 = 0;
        let mut saw_exit_or_eof = false;

        loop {
            tokio::select! {
                _ = cancel_fut.as_mut() => {
                    let _ = channel.signal(russh::Sig::INT).await;
                    let _ = channel.eof().await;
                    let _ = channel.close().await;
                    return Err(AppError::SshError {
                        message: "execution aborted via CancellationToken".to_string(),
                    });
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) => stdout.extend_from_slice(&data),
                        Some(ChannelMsg::ExtendedData { data, ext }) if ext == 1 => {
                            stderr.extend_from_slice(&data)
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => {
                            exit_code = exit_status as i32;
                            saw_exit_or_eof = true;
                        }
                        Some(ChannelMsg::Eof) => {
                            saw_exit_or_eof = true;
                        }
                        None => break,
                        _ => {}
                    }
                }
            }
        }

        if !saw_exit_or_eof && stdout.is_empty() && stderr.is_empty() {
            return Err(AppError::SshError {
                message: "SSH channel closed unexpectedly before command completion".to_string(),
            });
        }

        Ok(ExecOutput {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            exit_code,
        })
    }

    /// Evict a cached handle without waiting for remote disconnect.
    pub async fn evict_handle(&self, server_id: &str) {
        self.handles.write().await.remove(server_id);
    }

    /// Disconnect and evict a pooled SSH handle (e.g. when removing a server).
    pub async fn disconnect_server(&self, server_id: &str) {
        if let Some(handle) = self.handles.write().await.remove(server_id) {
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "server removed", "en")
                .await;
        }
    }
}

fn is_retryable_connection_error(err: &AppError) -> bool {
    match err {
        AppError::SshError { message } => {
            !message.contains("aborted via CancellationToken")
                && !message.contains("auth failed")
                && !message.contains("rejected")
        }
        _ => false,
    }
}

fn evaluate_endpoint_known_hosts(
    endpoint_entries: &[KnownHostEntry],
    algorithm: &str,
    sha256_fingerprint: &str,
) -> (Option<KnownHostEntry>, Option<String>) {
    let existing_same_algo = endpoint_entries
        .iter()
        .find(|e| e.algorithm == algorithm)
        .cloned();

    let mismatch_expected_fp = if let Some(entry) = &existing_same_algo {
        if entry.sha256_fingerprint != sha256_fingerprint {
            Some(entry.sha256_fingerprint.clone())
        } else {
            None
        }
    } else if let Some(other) = endpoint_entries.first() {
        Some(format!("{} ({})", other.sha256_fingerprint, other.algorithm))
    } else {
        None
    };

    (existing_same_algo, mismatch_expected_fp)
}

fn resolve_private_key_material(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.contains("BEGIN ") {
        return Ok(trimmed.to_string());
    }
    let path = if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|h| std::path::PathBuf::from(h).join(rest))
            .unwrap_or_else(|| std::path::PathBuf::from(trimmed))
    } else {
        std::path::PathBuf::from(trimmed)
    };
    if path.exists() {
        std::fs::read_to_string(&path).map_err(|e| AppError::SshError {
            message: format!("无法读取 SSH 私钥文件 {}: {e}", path.display()),
        })
    } else {
        Ok(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_tofu_algorithm_switch_and_fingerprint_mismatch() {
        let pinned = vec![KnownHostEntry {
            host: "10.0.0.1".to_string(),
            port: 22,
            algorithm: "ssh-ed25519".to_string(),
            public_key_b64: String::new(),
            sha256_fingerprint: "SHA256:AAAA".to_string(),
            first_seen_at: 100,
            last_verified_at: 100,
        }];

        // Same algo, same fp -> OK
        let (same, mismatch) = evaluate_endpoint_known_hosts(&pinned, "ssh-ed25519", "SHA256:AAAA");
        assert!(same.is_some());
        assert!(mismatch.is_none());

        // Same algo, changed fp -> Mismatch
        let (_, mismatch) = evaluate_endpoint_known_hosts(&pinned, "ssh-ed25519", "SHA256:BBBB");
        assert_eq!(mismatch.as_deref(), Some("SHA256:AAAA"));

        // Different algo (MITM downgrade attempt) -> Mismatch
        let (same, mismatch) = evaluate_endpoint_known_hosts(&pinned, "ssh-rsa", "SHA256:CCCC");
        assert!(same.is_none());
        assert_eq!(mismatch.as_deref(), Some("SHA256:AAAA (ssh-ed25519)"));

        // Unknown host -> OK
        let (_, mismatch) = evaluate_endpoint_known_hosts(&[], "ssh-ed25519", "SHA256:AAAA");
        assert!(mismatch.is_none());
    }
}
