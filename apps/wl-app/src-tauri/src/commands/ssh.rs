use tauri::ipc::Channel;
use tauri::State;
use uuid::Uuid;

use wl_core::models::{HostKeyChallenge, ServerOverview, SshAuthMethod};
use wl_core::{AppError, AppResult, BusEvent};
use wl_ssh::{refresh_server_telemetry, reload_service_and_refresh, SshPool};

use crate::state::AppState;

#[tauri::command]
#[specta::specta]
pub async fn ssh_list_servers(state: State<'_, AppState>) -> AppResult<Vec<ServerOverview>> {
    state.db.list_servers()
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_verify_host_key(
    state: State<'_, AppState>,
    host: String,
    port: u16,
) -> AppResult<HostKeyChallenge> {
    state.ssh_pool.verify_host_key(&state.db, &host, port).await
}

#[allow(clippy::too_many_arguments)]
#[tauri::command(rename_all = "snake_case")]
// Note: specta 2.0.0-rc.22 only implements SpectaFn up to 10 parameters (including State),
// so ssh_add_server (11 args with passphrase) is dispatched via tauri::generate_handler!.
pub async fn ssh_add_server(
    state: State<'_, AppState>,
    name: String,
    host: String,
    port: u16,
    username: String,
    region: String,
    spec: String,
    auth: SshAuthMethod,
    trusted_fp: String,
    secret_material: Option<String>,
    passphrase: Option<String>,
) -> AppResult<ServerOverview> {
    if name.trim().is_empty() || host.trim().is_empty() || trusted_fp.trim().is_empty() {
        return Err(AppError::ValidationError {
            field: "trusted_fp".to_string(),
            reason: "name, host, and TOFU trusted fingerprint are required".to_string(),
        });
    }

    let (algo, raw_fp) = match trusted_fp.trim().split_once('|') {
        Some((a, fp)) if !a.trim().is_empty() && !fp.trim().is_empty() => (a.trim(), fp.trim()),
        _ => ("ssh-ed25519", trusted_fp.trim()),
    };

    let server_id = format!("srv-{}", &Uuid::new_v4().to_string()[..8]);
    let normalized_auth = match auth {
        SshAuthMethod::ManagedEd25519 { key_ref_id } => {
            let ref_id = if key_ref_id.trim().is_empty() {
                format!("ssh-key-{server_id}")
            } else {
                key_ref_id
            };
            let raw_secret = secret_material
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::ValidationError {
                    field: "secret_material".to_string(),
                    reason: "请输入 SSH 私钥内容或本地私钥路径（如 ~/.ssh/id_ed25519）".to_string(),
                })?;
            let resolved_pem = if raw_secret.contains("BEGIN ") {
                raw_secret.to_string()
            } else {
                let expanded = if let Some(rest) = raw_secret.strip_prefix("~/").or_else(|| raw_secret.strip_prefix("~\\")) {
                    std::env::var_os("USERPROFILE")
                        .or_else(|| std::env::var_os("HOME"))
                        .map(|h| std::path::PathBuf::from(h).join(rest))
                        .unwrap_or_else(|| std::path::PathBuf::from(raw_secret))
                } else {
                    std::path::PathBuf::from(raw_secret)
                };
                std::fs::read_to_string(&expanded).map_err(|e| AppError::ValidationError {
                    field: "secret_material".to_string(),
                    reason: format!("无法读取私钥文件 {}: {e}", expanded.display()),
                })?
            };
            state.secrets.set_secret(
                wl_core::models::SecretKind::SshKey,
                &ref_id,
                &resolved_pem,
            )?;
            let pp_key = format!("{ref_id}:passphrase");
            if let Some(pp) = passphrase.as_deref().filter(|s| !s.is_empty()) {
                state
                    .secrets
                    .set_secret(wl_core::models::SecretKind::SshKey, &pp_key, pp)?;
            } else {
                let _ = state
                    .secrets
                    .delete_secret(wl_core::models::SecretKind::SshKey, &pp_key);
            }
            SshAuthMethod::ManagedEd25519 { key_ref_id: ref_id }
        }
        SshAuthMethod::Password { key_ref_id } => {
            let ref_id = if key_ref_id.trim().is_empty() {
                format!("ssh-pw-{server_id}")
            } else {
                key_ref_id
            };
            let pw = secret_material
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::ValidationError {
                    field: "secret_material".to_string(),
                    reason: "请输入 SSH 登录密码".to_string(),
                })?;
            state
                .secrets
                .set_secret(wl_core::models::SecretKind::SshKey, &ref_id, pw)?;
            SshAuthMethod::Password { key_ref_id: ref_id }
        }
        SshAuthMethod::SshAgent => SshAuthMethod::SshAgent,
    };

    let clean_host = host.trim();
    let clean_user = username.trim();
    let prior_known = state
        .db
        .list_known_hosts_for_endpoint(clean_host, port)?;
    let has_exact_prior = prior_known
        .iter()
        .any(|e| e.algorithm == algo && e.sha256_fingerprint == raw_fp);

    // If user explicitly trusted a new key/algorithm for an endpoint that previously had
    // a different entry, temporarily clear mismatched entries (restoring them on failure)
    // so the handshake validates the newly trusted key cleanly.
    if !has_exact_prior {
        for old in &prior_known {
            let _ = state
                .db
                .delete_known_host(clean_host, port, &old.algorithm);
        }
        SshPool::record_trusted_fingerprint(&state.db, clean_host, port, algo, raw_fp)?;
    }

    let overview = ServerOverview {
        id: server_id.clone(),
        name: name.trim().to_string(),
        region: region.trim().to_string(),
        spec: spec.trim().to_string(),
        host: clean_host.to_string(),
        port,
        username: clean_user.to_string(),
        os_name: "Linux".to_string(),
        cpu_pct: 0.0,
        mem_used_mb: 0,
        mem_total_mb: 0,
        disk_used_gb: 0,
        disk_total_gb: 0,
        load_1m: 0.0,
        uptime_days: 0,
        status: "unknown".to_string(),
        services: Vec::new(),
    };

    state.db.insert_server(&overview, &normalized_auth)?;
    let refreshed = match refresh_server_telemetry(
        &state.ssh_pool,
        &state.db,
        &state.secrets,
        &server_id,
    )
    .await
    {
        Ok(srv) => srv,
        Err(err) => {
            state.ssh_pool.disconnect_server(&server_id).await;
            let _ = state.db.delete_server(&server_id);
            if let Some(key_ref) = normalized_auth.key_ref_id() {
                let _ = state
                    .secrets
                    .delete_secret(wl_core::models::SecretKind::SshKey, key_ref);
                let _ = state.secrets.delete_secret(
                    wl_core::models::SecretKind::SshKey,
                    &format!("{key_ref}:passphrase"),
                );
            }
            if !has_exact_prior {
                let _ = state.db.delete_known_host(clean_host, port, algo);
                for old in &prior_known {
                    let _ = state.db.upsert_known_host(old);
                }
            }
            return Err(err);
        }
    };

    state
        .event_bus
        .publish(BusEvent::ServerUpdated(refreshed.clone()));
    Ok(refreshed)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command(rename_all = "snake_case")]
#[specta::specta]
pub async fn ssh_update_server(
    state: State<'_, AppState>,
    server_id: String,
    name: String,
    region: String,
    spec: String,
    host: String,
    port: u16,
    username: String,
) -> AppResult<ServerOverview> {
    let clean_name = name.trim();
    let clean_region = region.trim();
    let clean_spec = spec.trim();
    let clean_host = host.trim();
    let clean_user = username.trim();
    if clean_name.is_empty() || clean_host.is_empty() || clean_user.is_empty() || port == 0 {
        return Err(AppError::ValidationError {
            field: "host".to_string(),
            reason: "name, host, port, and username are required".to_string(),
        });
    }

    let prev = state.db.get_server(&server_id)?;
    let endpoint_changed =
        prev.host != clean_host || prev.port != port || prev.username != clean_user;

    // Preserves original auth_method & key_ref_id in SQLite/Keyring.
    let updated = state.db.update_server_info(
        &server_id,
        clean_name,
        clean_region,
        clean_spec,
        clean_host,
        port,
        clean_user,
    )?;

    let final_overview = if endpoint_changed {
        state.ssh_pool.disconnect_server(&server_id).await;
        match refresh_server_telemetry(&state.ssh_pool, &state.db, &state.secrets, &server_id).await
        {
            Ok(refreshed) => refreshed,
            Err(err) => {
                let _ = state.db.update_server_info(
                    &server_id,
                    &prev.name,
                    &prev.region,
                    &prev.spec,
                    &prev.host,
                    prev.port,
                    &prev.username,
                );
                return Err(err);
            }
        }
    } else {
        updated
    };

    state
        .event_bus
        .publish(BusEvent::ServerUpdated(final_overview.clone()));
    Ok(final_overview)
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_remove_server(
    state: State<'_, AppState>,
    server_id: String,
) -> AppResult<()> {
    let meta = state.db.get_server_credential_meta(&server_id)?;
    state.ssh_pool.disconnect_server(&server_id).await;
    state.db.delete_server(&server_id)?;
    if let Some(key_ref) = meta.auth_method.key_ref_id() {
        let _ = state
            .secrets
            .delete_secret(wl_core::models::SecretKind::SshKey, key_ref);
        let _ = state.secrets.delete_secret(
            wl_core::models::SecretKind::SshKey,
            &format!("{key_ref}:passphrase"),
        );
    }
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_refresh_telemetry(
    state: State<'_, AppState>,
    server_id: String,
) -> AppResult<ServerOverview> {
    let updated =
        refresh_server_telemetry(&state.ssh_pool, &state.db, &state.secrets, &server_id).await?;
    state
        .event_bus
        .publish(BusEvent::ServerUpdated(updated.clone()));
    Ok(updated)
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_reload_service(
    state: State<'_, AppState>,
    server_id: String,
    service_name: String,
) -> AppResult<ServerOverview> {
    let updated = reload_service_and_refresh(
        &state.ssh_pool,
        &state.db,
        &state.secrets,
        &server_id,
        &service_name,
    )
    .await?;
    state
        .event_bus
        .publish(BusEvent::ServerUpdated(updated.clone()));
    Ok(updated)
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_pty_open(
    state: State<'_, AppState>,
    server_id: String,
    cols: u16,
    rows: u16,
    force_reconnect: Option<bool>,
    on_bytes: Channel<Vec<u8>>,
) -> AppResult<String> {
    state
        .pty_manager
        .open_pty(
            &state.ssh_pool,
            &state.db,
            &state.secrets,
            &server_id,
            cols,
            rows,
            force_reconnect.unwrap_or(false),
            move |chunk| {
                let _ = on_bytes.send(chunk);
            },
        )
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_pty_write(
    state: State<'_, AppState>,
    session_id: String,
    data_b64: String,
) -> AppResult<()> {
    state.pty_manager.write_pty(&session_id, &data_b64).await
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_pty_resize(
    state: State<'_, AppState>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> AppResult<()> {
    state
        .pty_manager
        .resize_pty(&session_id, cols, rows)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_pty_close(
    state: State<'_, AppState>,
    session_id: String,
) -> AppResult<()> {
    state.pty_manager.close_pty(&session_id).await
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_pty_capture_context(
    state: State<'_, AppState>,
    session_id: String,
    max_lines: u16,
) -> AppResult<String> {
    state
        .pty_manager
        .capture_context(&session_id, max_lines)
        .await
}
