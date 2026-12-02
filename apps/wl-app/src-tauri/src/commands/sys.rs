use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use chrono::Utc;
use tauri::{Manager, State};
use uuid::Uuid;

use wl_core::models::{
    AppSettingsDto, AuditExportResultDto, AuditLogDto, DaemonStatusDto, SecretKind, SettingsPatch,
    SyncStatusDto, TunElevationResultDto, TunPrivilegeStatusDto,
};
use wl_core::{AppError, AppResult, BusEvent};
use wl_sync::crypto::{derive_key_argon2id, KEY_LEN, SALT_LEN};
use wl_sync::{EncryptedEnvelope, SyncManager};

use crate::state::AppState;

pub fn hydrate_ai_providers(state: &AppState, settings: &mut AppSettingsDto) {
    if let Ok(mut list) = state.db.list_ai_providers() {
        for p in &mut list {
            let key_id = format!("profile:{}", p.id);
            p.has_api_key = state
                .secrets
                .get_secret(SecretKind::AiKey, &key_id)
                .ok()
                .flatten()
                .is_some();
        }
        settings.ai_providers = list;
    }
}

#[tauri::command]
#[specta::specta]
pub async fn sys_get_settings(state: State<'_, AppState>) -> AppResult<AppSettingsDto> {
    let mut settings = state.db.get_settings()?;
    hydrate_ai_providers(&state, &mut settings);
    Ok(settings)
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
    mut patch: SettingsPatch,
) -> AppResult<AppSettingsDto> {
    let prev = state.db.get_settings()?;
    if patch.tun_mode == Some(true) {
        let status = state.probe_tun_privilege_status().await;
        if !status.ready {
            patch.tun_mode = Some(false);
        } else {
            state.ensure_no_external_tun_conflict()?;
        }
    }

    let keepalive_patch = patch.keepalive_on_exit;
    let auto_launch_patch = patch.auto_launch;
    let need_mihomo_reload = (patch.tun_mode.is_some() && patch.tun_mode != Some(prev.tun_mode))
        || (patch.auto_failover.is_some() && patch.auto_failover != Some(prev.auto_failover));

    let mut updated = state.db.update_settings(patch)?;
    hydrate_ai_providers(&state, &mut updated);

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
pub async fn sys_get_tun_status(state: State<'_, AppState>) -> AppResult<TunPrivilegeStatusDto> {
    Ok(state.probe_tun_privilege_status().await)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_enable_tun_with_elevation(
    #[cfg_attr(not(windows), allow(unused_variables))]
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> AppResult<TunElevationResultDto> {
    let current = state.probe_tun_privilege_status().await;
    if current.ready {
        let updated = state.db.update_settings(SettingsPatch {
            tun_mode: Some(true),
            ..Default::default()
        })?;
        state
            .event_bus
            .publish(BusEvent::SettingsChanged(updated));
        if state.connected.load(Ordering::SeqCst) {
            if let Err(err) = state.reload_active_mihomo_config().await {
                tracing::warn!("已启用 TUN 配置，重新加载内核时返回提示: {err}");
            }
        }
        return Ok(TunElevationResultDto {
            status: "enabled".to_string(),
            tun_status: state.probe_tun_privilege_status().await,
            message: "已开启 TUN 虚拟网卡接管模式".to_string(),
        });
    }

    #[cfg(windows)]
    {
        let exe_path = std::env::current_exe().map_err(|e| AppError::StorageError {
            message: format!("无法定位当前客户端可执行文件: {e}"),
        })?;
        let exe_dir = exe_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();

        let launched = tokio::task::spawn_blocking(move || {
            #[link(name = "shell32")]
            extern "system" {
                fn ShellExecuteW(
                    hwnd: *mut std::ffi::c_void,
                    lp_operation: *const u16,
                    lp_file: *const u16,
                    lp_parameters: *const u16,
                    lp_directory: *const u16,
                    n_show_cmd: i32,
                ) -> isize;
            }
            let op: Vec<u16> = "runas\0".encode_utf16().collect();
            let file: Vec<u16> = exe_path
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let params: Vec<u16> = "--enable-tun\0".encode_utf16().collect();
            let dir: Vec<u16> = exe_dir
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let rc = unsafe {
                ShellExecuteW(
                    std::ptr::null_mut(),
                    op.as_ptr(),
                    file.as_ptr(),
                    params.as_ptr(),
                    dir.as_ptr(),
                    1,
                )
            };
            rc > 32
        })
        .await
        .unwrap_or(false);

        if launched {
            let st = state.inner().clone();
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                st.stop_local_mihomo().await;
                app_handle.exit(0);
            });
            return Ok(TunElevationResultDto {
                status: "relaunching".to_string(),
                tun_status: current,
                message: "已获得管理员授权，正在以管理员身份重启并启用 TUN 虚拟网卡…".to_string(),
            });
        }

        return Ok(TunElevationResultDto {
            status: "cancelled".to_string(),
            tun_status: current,
            message: "未完成管理员授权，继续使用系统代理模式".to_string(),
        });
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let Ok(mihomo_path) = crate::state::resolve_mihomo_binary_path() else {
            return Ok(TunElevationResultDto {
                status: "needs_manual".to_string(),
                tun_status: current,
                message: "未找到 mihomo 内核可执行文件，暂保持系统代理模式".to_string(),
            });
        };
        let path_str = mihomo_path.to_string_lossy().into_owned();
        let manual_cmd = format!(
            "sudo setcap cap_net_admin,cap_net_bind_service,cap_net_raw=+ep '{path_str}'"
        );
        let setcap_bin = ["setcap", "/usr/sbin/setcap", "/sbin/setcap"]
            .into_iter()
            .find(|b| {
                std::process::Command::new(b)
                    .arg("-h")
                    .output()
                    .is_ok()
            });
        let has_pkexec = std::process::Command::new("pkexec")
            .arg("--version")
            .output()
            .is_ok();

        if let (true, Some(setcap_path)) = (has_pkexec, setcap_bin) {
            let p_clone = path_str.clone();
            let s_clone = setcap_path.to_string();
            let out = tokio::task::spawn_blocking(move || {
                std::process::Command::new("pkexec")
                    .args([
                        &s_clone,
                        "cap_net_admin,cap_net_bind_service,cap_net_raw=+ep",
                        &p_clone,
                    ])
                    .output()
            })
            .await;

            match out {
                Ok(Ok(o)) if o.status.success() => {
                    let refreshed = state.probe_tun_privilege_status().await;
                    if refreshed.ready {
                        let updated = state.db.update_settings(SettingsPatch {
                            tun_mode: Some(true),
                            ..Default::default()
                        })?;
                        state
                            .event_bus
                            .publish(BusEvent::SettingsChanged(updated));
                        if state.connected.load(Ordering::SeqCst) {
                            let _ = state.reload_active_mihomo_config().await;
                        }
                        return Ok(TunElevationResultDto {
                            status: "enabled".to_string(),
                            tun_status: refreshed,
                            message: "已授予 mihomo cap_net_admin 权限并启用 TUN 模式".to_string(),
                        });
                    }
                }
                Ok(Ok(o)) if matches!(o.status.code(), Some(126) | Some(127)) => {
                    return Ok(TunElevationResultDto {
                        status: "cancelled".to_string(),
                        tun_status: current,
                        message: "已取消提权授权，继续使用系统代理模式".to_string(),
                    });
                }
                _ => {}
            }
        }

        let mut next_status = state.probe_tun_privilege_status().await;
        next_status.manual_command = Some(manual_cmd);
        return Ok(TunElevationResultDto {
            status: "needs_manual".to_string(),
            tun_status: next_status,
            message: "图形提权未完成，可在终端执行下方 setcap 授权命令后再次开启 TUN（当前保持系统代理模式）"
                .to_string(),
        });
    }

    #[cfg(target_os = "macos")]
    {
        return Ok(TunElevationResultDto {
            status: "needs_manual".to_string(),
            tun_status: current,
            message: "macOS 启用 TUN 需管理员权限运行或配置特权守护进程，当前继续使用系统代理模式"
                .to_string(),
        });
    }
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
        .unwrap_or(wl_core::models::SyncDeviceDto {
            device_id: "dev-local-primary".to_string(),
            device_name: "Wayline Desktop".to_string(),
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
    let updated_dev = wl_core::models::SyncDeviceDto {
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

    let filename = format!("wayline-audit-logs-{}.json", now.format("%Y%m%d-%H%M%S"));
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
        let daemon_src = find_wl_daemon_binary()?;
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
            std::env::temp_dir().join(format!("wayline-install-daemon-{}.sh", Uuid::new_v4()));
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
            message: "未检测到 pkexec 图形授权工具，请在终端执行 sudo scripts/install-wl-daemon.sh"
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
                    message: "已取消或未通过管理员授权，未能启动 wl-daemon 特权守护进程"
                        .to_string(),
                });
            }
            return Err(AppError::KernelError {
                message: format!(
                    "安装/启动 wl-daemon 特权守护进程失败 ({}): {}",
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
                    "wl-daemon 服务已安装，但仍未连通控制通道 {}",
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
            reason: "当前系统暂不支持通过 pkexec 一键安装 wl-daemon 特权服务".to_string(),
        })
    }
}

async fn probe_daemon_status(state: &AppState) -> DaemonStatusDto {
    let endpoint = wl_net::default_daemon_endpoint();
    #[cfg(target_os = "linux")]
    let installed = std::path::Path::new("/etc/systemd/system/wl-daemon.service").exists()
        || std::path::Path::new("/usr/local/bin/wl-daemon").exists();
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
fn find_wl_daemon_binary() -> AppResult<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let adjacent = dir.join("wl-daemon");
            if adjacent.is_file() {
                return Ok(adjacent);
            }
        }
    }
    let sys_bin = PathBuf::from("/usr/local/bin/wl-daemon");
    if sys_bin.is_file() {
        return Ok(sys_bin);
    }
    if let Ok(cwd) = std::env::current_dir() {
        let dev_bin = cwd.join("target").join("release").join("wl-daemon");
        if dev_bin.is_file() {
            return Ok(dev_bin);
        }
    }
    Err(AppError::KernelError {
        message: "未找到 wl-daemon 二进制文件，请先编译 wl-daemon 或将 wl-daemon 放置在程序同级目录"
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
if [ -f /usr/local/bin/wl-daemon ] && [ {daemon_q} != '/usr/local/bin/wl-daemon' ]; then\n\
  systemctl stop wl-daemon.service 2>/dev/null || true\n\
fi\n\
install -Dm755 {daemon_q} /usr/local/bin/wl-daemon\n\
mkdir -p /etc/systemd/system /var/lib/wayline\n\
cat > /etc/systemd/system/wl-daemon.service <<'EOF'\n\
[Unit]\n\
Description=Wayline Privileged Network Watchdog Daemon\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart=/usr/local/bin/wl-daemon\n\
Restart=on-failure\n\
RestartSec=2s\n\
RuntimeDirectory=wayline\n\
RuntimeDirectoryMode=0755\n\
StateDirectory=wayline\n\
Environment=WAYLINE_DAEMON_IPC=/run/wayline/daemon.sock\n\
Environment=WAYLINE_ALLOWED_UID={uid}\n\
Environment=WAYLINE_MIHOMO_BIN={mihomo_val}\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n\
EOF\n\
systemctl daemon-reload\n\
systemctl enable --now wl-daemon.service\n"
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
    let desktop_path = autostart_dir.join("wayline.desktop");

    if enabled {
        std::fs::create_dir_all(&autostart_dir).map_err(|e| AppError::StorageError {
            message: format!("创建 autostart 目录失败: {e}"),
        })?;
        let exe = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "wayline".to_string());
        let icon = crate::desktop_integration::installed_icon_path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| crate::desktop_integration::APP_ID.to_string());
        let app_id = crate::desktop_integration::APP_ID;
        let content = format!(
            "[Desktop Entry]\nType=Application\nVersion=1.0\nName=Wayline\nComment=Wayline Secure Network & AI Ops Client\nExec=\"{exe}\"\nIcon={icon}\nTerminal=false\nCategories=Network;System;Utility;\nStartupNotify=true\nStartupWMClass={app_id}\nX-GNOME-Autostart-enabled=true\n"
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
            Path::new("/tmp/wl-daemon"),
            Path::new("/usr/bin/verge-mihomo"),
            1000,
        );
        assert!(script.contains("RuntimeDirectory=wayline"));
        assert!(script.contains("RuntimeDirectoryMode=0755"));
        assert!(script.contains("WAYLINE_ALLOWED_UID=1000"));
        assert!(script.contains("WAYLINE_MIHOMO_BIN=/usr/bin/verge-mihomo"));
        assert!(script.contains("systemctl enable --now wl-daemon.service"));
    }
}
