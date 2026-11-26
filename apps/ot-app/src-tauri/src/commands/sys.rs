use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use chrono::Utc;
use tauri::{Manager, State};
use uuid::Uuid;

use ot_core::models::{
    AppSettingsDto, AuditExportResultDto, AuditLogDto, DaemonStatusDto, SecretKind, SettingsPatch,
    SyncStatusDto,
};
use ot_core::{AppError, AppResult, BusEvent};
use ot_sync::crypto::{derive_key_argon2id, KEY_LEN, SALT_LEN};
use ot_sync::{EncryptedEnvelope, SyncManager};

use crate::state::AppState;

#[tauri::command]
#[specta::specta]
pub async fn sys_get_settings(state: State<'_, AppState>) -> AppResult<AppSettingsDto> {
    state.db.get_settings()
}

#[tauri::command]
#[specta::specta]
pub async fn sys_list_configured_secrets(
    state: State<'_, AppState>,
) -> AppResult<BTreeMap<String, bool>> {
    let mut map = BTreeMap::new();
    for id in [
        "gemini",
        "gemini_base_url",
        "gemini_model",
        "claude",
        "claude_base_url",
        "claude_model",
        "openai",
        "openai_base_url",
        "openai_model",
        "ollama_url",
        "ollama_model",
    ] {
        match state.secrets.get_secret(SecretKind::AiKey, id) {
            Ok(opt) => {
                map.insert(format!("ai_key:{id}"), opt.is_some());
            }
            Err(err) => {
                tracing::warn!(secret_id = id, error = %err, "OS Keyring 查询 AI 密钥状态失败");
                return Err(err);
            }
        }
    }
    match state.secrets.get_secret(SecretKind::SyncMasterKey, "") {
        Ok(opt) => {
            map.insert("sync_master_key".to_string(), opt.is_some());
        }
        Err(err) => {
            tracing::warn!(error = %err, "OS Keyring 查询同步主密钥状态失败");
            return Err(err);
        }
    }
    Ok(map)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_update_settings(
    state: State<'_, AppState>,
    patch: SettingsPatch,
) -> AppResult<AppSettingsDto> {
    let prev = state.db.get_settings()?;
    if patch.tun_mode == Some(true) {
        let daemon_probe = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            state.daemon.core_status(),
        )
        .await;
        match daemon_probe {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                return Err(AppError::KernelError {
                    message: format!(
                        "当前未启动 ot-daemon 特权守护进程，无法开启 TUN 虚拟网卡（现有代理与配置保持不变）：{err}"
                    ),
                });
            }
            Err(_) => {
                return Err(AppError::KernelError {
                    message: "探测 ot-daemon 特权守护进程超时，无法开启 TUN 虚拟网卡（现有代理与配置保持不变）".to_string(),
                });
            }
        }
    }

    let keepalive_patch = patch.keepalive_on_exit;
    let auto_launch_patch = patch.auto_launch;
    let need_mihomo_reload = (patch.tun_mode.is_some() && patch.tun_mode != Some(prev.tun_mode))
        || (patch.auto_failover.is_some() && patch.auto_failover != Some(prev.auto_failover));

    let updated = state.db.update_settings(patch)?;

    if let Some(keepalive) = keepalive_patch {
        state.heartbeat_ctrl.set_keepalive_on_exit(keepalive);
    }
    if let Some(auto_launch) = auto_launch_patch {
        sync_autostart_entry(auto_launch)?;
    }
    if need_mihomo_reload && state.connected.load(Ordering::SeqCst) {
        state.reload_active_mihomo_config().await?;
    }

    state
        .event_bus
        .publish(BusEvent::SettingsChanged(updated.clone()));
    Ok(updated)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_set_secret(
    state: State<'_, AppState>,
    kind: SecretKind,
    id: String,
    plaintext_secret: String,
) -> AppResult<String> {
    // Write-only Keyring boundary: never returns plaintext secret back to WebView.
    state.secrets.set_secret(kind, &id, &plaintext_secret)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_trigger_sync(state: State<'_, AppState>) -> AppResult<SyncStatusDto> {
    let settings = state.db.get_settings()?;
    let devices = state.db.list_sync_devices()?;
    let current_dev = devices
        .iter()
        .find(|d| d.is_current)
        .cloned()
        .unwrap_or(ot_core::models::SyncDeviceDto {
            device_id: "dev-local-primary".to_string(),
            device_name: "OpenTruth Desktop".to_string(),
            platform: std::env::consts::OS.to_string(),
            is_current: true,
            last_sync_at: Utc::now().timestamp(),
            last_revision: 1,
        });

    let next_rev = current_dev.last_revision.saturating_add(1);
    let salt: [u8; SALT_LEN] = *Uuid::new_v4().as_bytes();
    let key = load_or_init_sync_key(&state, &salt)?;

    let envelope = SyncManager::export_encrypted_snapshot(
        &state.db,
        &key,
        &salt,
        &current_dev.device_id,
        next_rev,
    )?;

    // Persist local encrypted .otsync snapshot under <app_data_dir>/sync-snapshots/latest.otsync
    let app_data_dir = state
        .db_path
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let snap_dir = app_data_dir.join("sync-snapshots");
    std::fs::create_dir_all(&snap_dir).map_err(|e| AppError::StorageError {
        message: format!("无法创建同步快照目录 {}: {e}", snap_dir.display()),
    })?;
    let snap_path = snap_dir.join("latest.otsync");
    let snap_bytes = serde_json::to_vec_pretty(&envelope)?;
    std::fs::write(&snap_path, snap_bytes).map_err(|e| AppError::StorageError {
        message: format!("无法写入加密同步快照 {}: {e}", snap_path.display()),
    })?;

    let mut applied_remote_status: Option<SyncStatusDto> = None;
    if let Some(endpoint) = settings.sync_endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !(endpoint.starts_with("http://") || endpoint.starts_with("https://")) {
            return Err(AppError::ValidationError {
                field: "sync_endpoint".to_string(),
                reason: "同步端点必须以 http:// 或 https:// 开头".to_string(),
            });
        }

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(12))
            .use_rustls_tls()
            .build()
            .map_err(|e| AppError::StorageError {
                message: format!("构建同步 HTTP 客户端失败: {e}"),
            })?;

        let resp = http
            .post(endpoint)
            .json(&envelope)
            .send()
            .await
            .map_err(|e| AppError::StorageError {
                message: format!("远端同步端点上传失败 ({endpoint}): {e}"),
            })?;

        if !resp.status().is_success() {
            return Err(AppError::StorageError {
                message: format!(
                    "远端同步端点返回 HTTP 错误 ({endpoint}): {}",
                    resp.status()
                ),
            });
        }

        if let Ok(body_bytes) = resp.bytes().await {
            if let Ok(remote_env) = serde_json::from_slice::<EncryptedEnvelope>(&body_bytes) {
                applied_remote_status =
                    Some(SyncManager::apply_remote_snapshot(&state.db, &key, &remote_env)?);
            }
        }
    }

    let now = Utc::now().timestamp();
    let updated_dev = ot_core::models::SyncDeviceDto {
        last_sync_at: now,
        last_revision: applied_remote_status
            .as_ref()
            .map(|s| s.revision.max(next_rev))
            .unwrap_or(next_rev),
        ..current_dev
    };
    state.db.upsert_sync_device(&updated_dev)?;

    let all_devices = state.db.list_sync_devices()?;
    let synced_entities = u32::try_from(
        state.db.list_routes()?.len()
            + state.db.list_subscriptions()?.len()
            + state.db.list_rules()?.len()
            + state.db.list_servers()?.len(),
    )
    .unwrap_or(0);

    Ok(SyncStatusDto {
        last_sync_at: Some(now),
        revision: updated_dev.last_revision,
        devices: all_devices,
        synced_entities,
    })
}

#[tauri::command]
#[specta::specta]
pub async fn sys_get_audit_logs(
    state: State<'_, AppState>,
    limit: u32,
    offset: u32,
) -> AppResult<Vec<AuditLogDto>> {
    state.db.list_audit_logs(limit.clamp(1, 500), offset)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_export_audit_logs(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> AppResult<AuditExportResultDto> {
    let logs = state.db.list_audit_logs(500, 0)?;
    let count = u32::try_from(logs.len()).unwrap_or(u32::MAX);
    let now = Utc::now();
    let payload = serde_json::json!({
        "exported_at": now.to_rfc3339(),
        "count": count,
        "logs": logs,
    });
    let serialized = serde_json::to_string_pretty(&payload)?;

    let export_dir = app
        .path()
        .download_dir()
        .ok()
        .unwrap_or_else(|| {
            state
                .db_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("exports")
        });
    std::fs::create_dir_all(&export_dir).map_err(|e| AppError::StorageError {
        message: format!("无法创建审计日志导出目录 {}: {e}", export_dir.display()),
    })?;

    let filename = format!("opentruth-audit-logs-{}.json", now.format("%Y%m%d-%H%M%S"));
    let target_path = export_dir.join(filename);
    std::fs::write(&target_path, serialized).map_err(|e| AppError::StorageError {
        message: format!("无法写入审计日志导出文件 {}: {e}", target_path.display()),
    })?;

    Ok(AuditExportResultDto {
        path: target_path.to_string_lossy().into_owned(),
        count,
    })
}

#[tauri::command]
#[specta::specta]
pub async fn sys_get_daemon_status(state: State<'_, AppState>) -> AppResult<DaemonStatusDto> {
    Ok(probe_daemon_status(&state).await)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_install_daemon(state: State<'_, AppState>) -> AppResult<DaemonStatusDto> {
    #[cfg(target_os = "linux")]
    {
        let daemon_src = find_ot_daemon_binary()?;
        let mihomo_src = crate::state::find_mihomo_binary()?;
        let mihomo_resolved = std::fs::canonicalize(&mihomo_src).unwrap_or(mihomo_src);
        let uid = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata("/proc/self")
                .map(|m| m.uid())
                .unwrap_or(1000)
        };

        let script_body = build_linux_daemon_install_script(&daemon_src, &mihomo_resolved, uid);
        let script_path =
            std::env::temp_dir().join(format!("opentruth-install-daemon-{}.sh", Uuid::new_v4()));
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&script_path, script_body.as_bytes()).map_err(|e| {
                AppError::KernelError {
                    message: format!("生成特权安装脚本失败: {e}"),
                }
            })?;
            let _ = std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700));
        }

        let pkexec_bin = find_pkexec_binary().ok_or_else(|| AppError::KernelError {
            message: "未检测到 pkexec 图形授权工具，请在终端执行 sudo scripts/install-ot-daemon.sh"
                .to_string(),
        })?;

        let run_script = script_path.clone();
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(pkexec_bin)
                .arg("/bin/sh")
                .arg(&run_script)
                .output()
        })
        .await
        .map_err(|e| AppError::KernelError {
            message: format!("执行特权安装任务失败: {e}"),
        })?;
        let _ = std::fs::remove_file(&script_path);

        let output = output.map_err(|e| AppError::KernelError {
            message: format!("拉起 pkexec 授权对话框失败: {e}"),
        })?;

        if !output.status.success() {
            let code = output.status.code();
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if matches!(code, Some(126 | 127))
                || stderr.to_ascii_lowercase().contains("dismissed")
                || stderr.to_ascii_lowercase().contains("not authorized")
            {
                return Err(AppError::KernelError {
                    message: "已取消或未通过管理员授权，未能启动 ot-daemon 特权守护进程"
                        .to_string(),
                });
            }
            return Err(AppError::KernelError {
                message: format!(
                    "安装/启动 ot-daemon 特权守护进程失败 ({}): {}",
                    code.map_or_else(|| "signal".to_string(), |c| c.to_string()),
                    if stderr.is_empty() {
                        String::from_utf8_lossy(&output.stdout).trim().to_string()
                    } else {
                        stderr
                    }
                ),
            });
        }

        for _ in 0..20 {
            if tokio::time::timeout(
                std::time::Duration::from_millis(250),
                state.daemon.core_status(),
            )
            .await
            .is_ok_and(|r| r.is_ok())
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }

        let status = probe_daemon_status(&state).await;
        if !status.running {
            return Err(AppError::KernelError {
                message: format!(
                    "ot-daemon 服务已安装，但仍未连通控制通道 {}",
                    status.endpoint
                ),
            });
        }
        Ok(status)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state;
        Err(AppError::ValidationError {
            field: "sys_install_daemon".to_string(),
            reason: "当前系统暂不支持通过 pkexec 一键安装 ot-daemon 特权服务".to_string(),
        })
    }
}

async fn probe_daemon_status(state: &AppState) -> DaemonStatusDto {
    let endpoint = ot_net::default_daemon_endpoint();
    #[cfg(target_os = "linux")]
    let installed = std::path::Path::new("/etc/systemd/system/ot-daemon.service").exists()
        || std::path::Path::new("/usr/local/bin/ot-daemon").exists();
    #[cfg(not(target_os = "linux"))]
    let installed = false;

    #[cfg(target_os = "linux")]
    let can_auto_install = find_pkexec_binary().is_some();
    #[cfg(not(target_os = "linux"))]
    let can_auto_install = false;

    let probe = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        state.daemon.core_status(),
    )
    .await;

    match probe {
        Ok(Ok(core)) => DaemonStatusDto {
            installed: true,
            running: true,
            tun_iface: core.tun_iface,
            endpoint,
            can_auto_install,
        },
        _ => DaemonStatusDto {
            installed,
            running: false,
            tun_iface: None,
            endpoint,
            can_auto_install,
        },
    }
}

#[cfg(target_os = "linux")]
fn find_pkexec_binary() -> Option<PathBuf> {
    for candidate in ["/usr/bin/pkexec", "/bin/pkexec"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("pkexec");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_ot_daemon_binary() -> AppResult<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let adjacent = dir.join("ot-daemon");
            if adjacent.is_file() {
                return Ok(adjacent);
            }
        }
    }
    let sys_bin = PathBuf::from("/usr/local/bin/ot-daemon");
    if sys_bin.is_file() {
        return Ok(sys_bin);
    }
    if let Ok(cwd) = std::env::current_dir() {
        let dev_bin = cwd.join("target").join("release").join("ot-daemon");
        if dev_bin.is_file() {
            return Ok(dev_bin);
        }
    }
    Err(AppError::KernelError {
        message: "未找到 ot-daemon 二进制文件，请先编译 ot-daemon 或将 ot-daemon 放置在程序同级目录"
            .to_string(),
    })
}

#[cfg(any(target_os = "linux", test))]
fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

#[cfg(any(target_os = "linux", test))]
fn build_linux_daemon_install_script(daemon_src: &Path, mihomo_bin: &Path, uid: u32) -> String {
    let daemon_q = shell_single_quote(&daemon_src.to_string_lossy());
    let mihomo_val = mihomo_bin.to_string_lossy();
    format!(
        "#!/bin/sh\n\
set -eu\n\
if [ -f /usr/local/bin/ot-daemon ] && [ {daemon_q} != '/usr/local/bin/ot-daemon' ]; then\n\
  systemctl stop ot-daemon.service 2>/dev/null || true\n\
fi\n\
install -Dm755 {daemon_q} /usr/local/bin/ot-daemon\n\
mkdir -p /etc/systemd/system /var/lib/opentruth\n\
cat > /etc/systemd/system/ot-daemon.service <<'EOF'\n\
[Unit]\n\
Description=OpenTruth Privileged Network Watchdog Daemon\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart=/usr/local/bin/ot-daemon\n\
Restart=on-failure\n\
RestartSec=2s\n\
RuntimeDirectory=opentruth\n\
RuntimeDirectoryMode=0755\n\
StateDirectory=opentruth\n\
Environment=OPENTRUTH_DAEMON_IPC=/run/opentruth/daemon.sock\n\
Environment=OPENTRUTH_ALLOWED_UID={uid}\n\
Environment=OPENTRUTH_MIHOMO_BIN={mihomo_val}\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n\
EOF\n\
systemctl daemon-reload\n\
systemctl enable --now ot-daemon.service\n"
    )
}

#[tauri::command]
#[specta::specta]
pub async fn sys_reset_demo(state: State<'_, AppState>) -> AppResult<()> {
    state.stop_local_mihomo().await;
    let _ = state.daemon.core_stop(true).await;
    Err(AppError::ValidationError {
        field: "sys_reset_demo".to_string(),
        reason: "桌面生产环境连接真实 SQLite 数据库，已安全停止代理内核但不会清空持久化数据"
            .to_string(),
    })
}

fn load_or_init_sync_key(state: &AppState, salt: &[u8; SALT_LEN]) -> AppResult<[u8; KEY_LEN]> {
    match state.secrets.get_secret(SecretKind::SyncMasterKey, "")? {
        Some(secret) => {
            let trimmed = secret.as_str().trim();
            if let Some(decoded) = decode_hex_32(trimmed) {
                Ok(decoded)
            } else {
                let derived = derive_key_argon2id(trimmed.as_bytes(), salt)?;
                Ok(*derived)
            }
        }
        None => {
            let mut key = [0u8; KEY_LEN];
            key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
            key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
            let hex_key = encode_hex(&key);
            state
                .secrets
                .set_secret(SecretKind::SyncMasterKey, "", &hex_key)?;
            Ok(key)
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_hex_32(s: &str) -> Option<[u8; KEY_LEN]> {
    if s.len() != KEY_LEN * 2 {
        return None;
    }
    let mut out = [0u8; KEY_LEN];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn sync_autostart_entry(enabled: bool) -> AppResult<()> {
    let config_dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .ok_or_else(|| AppError::StorageError {
            message: "无法定位 ~/.config 目录以写入开机自启配置".to_string(),
        })?;
    let autostart_dir = config_dir.join("autostart");
    let desktop_path = autostart_dir.join("opentruth.desktop");

    if enabled {
        std::fs::create_dir_all(&autostart_dir).map_err(|e| AppError::StorageError {
            message: format!("创建 autostart 目录失败: {e}"),
        })?;
        let exe = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "opentruth".to_string());
        let icon = crate::desktop_integration::installed_icon_path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| crate::desktop_integration::APP_ID.to_string());
        let app_id = crate::desktop_integration::APP_ID;
        let content = format!(
            "[Desktop Entry]\nType=Application\nVersion=1.0\nName=OpenTruth\nComment=OpenTruth Secure Network & AI Ops Client\nExec=\"{exe}\"\nIcon={icon}\nTerminal=false\nCategories=Network;System;Utility;\nStartupNotify=true\nStartupWMClass={app_id}\nX-GNOME-Autostart-enabled=true\n"
        );
        std::fs::write(&desktop_path, content).map_err(|e| AppError::StorageError {
            message: format!("写入 {} 失败: {e}", desktop_path.display()),
        })?;
    } else if desktop_path.exists() {
        std::fs::remove_file(&desktop_path).map_err(|e| AppError::StorageError {
            message: format!("删除 {} 失败: {e}", desktop_path.display()),
        })?;
    }
    Ok(())
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
fn sync_autostart_entry(_enabled: bool) -> AppResult<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_daemon_install_script_sets_systemd_unit_and_uid() {
        let script = build_linux_daemon_install_script(
            Path::new("/tmp/ot-daemon"),
            Path::new("/usr/bin/verge-mihomo"),
            1000,
        );
        assert!(script.contains("RuntimeDirectory=opentruth"));
        assert!(script.contains("RuntimeDirectoryMode=0755"));
        assert!(script.contains("OPENTRUTH_ALLOWED_UID=1000"));
        assert!(script.contains("OPENTRUTH_MIHOMO_BIN=/usr/bin/verge-mihomo"));
        assert!(script.contains("systemctl enable --now ot-daemon.service"));
    }
}
