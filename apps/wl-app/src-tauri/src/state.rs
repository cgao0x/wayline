use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, RwLock};

use wl_ai::AiOrchestrator;
use wl_core::models::{NetworkSnapshot, RoutingMode, SettingsPatch, TunPrivilegeStatusDto};
use wl_core::{AppError, AppResult, BusEvent, Database, EventBus};
use wl_ipc_proto::CoreStartParams;
use wl_net::compiler::{
    compile_runtime_yaml, detect_default_physical_interface, detect_external_tun_interface,
    probe_available_dns_port, probe_available_mixed_port, resolve_route_proxy_names,
};
use wl_net::{default_daemon_endpoint, DaemonClient, HeartbeatController, MihomoClient};
use wl_ssh::{PtySessionManager, SshPool};
use wl_sync::SecretStore;

#[derive(Debug, Clone)]
enum SystemProxyBackup {
    #[cfg(windows)]
    Windows {
        prev_enable: Option<String>,
        prev_server: Option<String>,
        prev_override: Option<String>,
    },
    #[cfg(target_os = "macos")]
    MacOs {
        services: Vec<String>,
    },
    #[cfg(all(unix, not(target_os = "macos")))]
    Linux {
        prev_gnome_mode: Option<String>,
        prev_gnome_http_enabled: Option<String>,
        prev_gnome_http_host: Option<String>,
        prev_gnome_http_port: Option<String>,
        prev_gnome_https_host: Option<String>,
        prev_gnome_https_port: Option<String>,
        prev_gnome_socks_host: Option<String>,
        prev_gnome_socks_port: Option<String>,
        prev_kde_proxy_type: Option<String>,
        prev_kde_http_proxy: Option<String>,
        prev_kde_https_proxy: Option<String>,
        prev_kde_socks_proxy: Option<String>,
        prev_kde_no_proxy_for: Option<String>,
    },
    #[allow(dead_code)]
    None,
}

pub struct LocalMihomoProcess {
    child: Child,
    runtime_dir: PathBuf,
}

/// RAII guard for a headless benchmark-only `mihomo` child process (no TUN, no system proxy).
pub struct EphemeralMihomoGuard {
    child: Child,
    runtime_dir: PathBuf,
}

impl Drop for EphemeralMihomoGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.runtime_dir);
    }
}

impl Drop for LocalMihomoProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(self.runtime_dir.join("mihomo.sock"));
        }
        #[cfg(not(unix))]
        {
            let _ = &self.runtime_dir;
        }
    }
}

/// Shared unprivileged Tauri backend state coordinating `wl-core`, `wl-net`,
/// `wl-ssh`, `wl-ai`, and `wl-sync`.
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub event_bus: EventBus,
    pub secrets: SecretStore,
    pub daemon: DaemonClient,
    pub heartbeat_ctrl: HeartbeatController,
    pub mihomo: Arc<RwLock<Option<MihomoClient>>>,
    pub local_mihomo: Arc<Mutex<Option<LocalMihomoProcess>>>,
    pub prev_traffic_sample: Arc<Mutex<Option<(Instant, u64, u64)>>>,
    pub ssh_pool: SshPool,
    pub pty_manager: PtySessionManager,
    pub ai_orchestrator: AiOrchestrator,
    pub connected: Arc<AtomicBool>,
    pub tun_active: Arc<AtomicBool>,
    /// User wants the OS-level system proxy pointed at the local mixed port.
    /// Independent from TUN: both may be on, or either alone.
    pub system_proxy_active: Arc<AtomicBool>,
    system_proxy_backup: Arc<Mutex<Option<SystemProxyBackup>>>,
    pub daemon_managed: Arc<AtomicBool>,
    pub active_mixed_port: Arc<AtomicU16>,
    pub last_mixed_port: Arc<AtomicU16>,
    pub active_dns_port: Arc<AtomicU16>,
    pub traffic_visible: Arc<AtomicBool>,
    pub traffic_paused: Arc<AtomicBool>,
    pub traffic_subscribed: Arc<AtomicBool>,
    pub traffic_sub_gen: Arc<AtomicU64>,
    pub blocked_today: Arc<AtomicU64>,
    pub db_path: PathBuf,
}

/// Copies a legacy `io.opentruth.client/opentruth.db` (plus `-wal`/`-shm` sidecars) into
/// `db_path` once when upgrading to `io.wayline.client/wayline.db` so imported routes,
/// subscriptions, and settings carry over seamlessly.
fn migrate_legacy_opentruth_db(db_path: &Path) {
    if db_path.exists() {
        return;
    }
    let Some(data_dir) = db_path.parent() else {
        return;
    };
    let Some(app_data_root) = data_dir.parent() else {
        return;
    };
    let legacy_dir = app_data_root.join("io.opentruth.client");
    let legacy_db = legacy_dir.join("opentruth.db");
    if !legacy_db.is_file() {
        return;
    }
    if std::fs::create_dir_all(data_dir).is_err() {
        return;
    }
    if let Err(err) = std::fs::copy(&legacy_db, db_path) {
        tracing::warn!(error = %err, "从旧版数据目录迁移本地数据库失败");
        return;
    }
    if let Some(target_name) = db_path.file_name().and_then(|n| n.to_str()) {
        for suffix in ["-wal", "-shm"] {
            let legacy_sidecar = legacy_dir.join(format!("opentruth.db{suffix}"));
            if legacy_sidecar.is_file() {
                let target_sidecar = data_dir.join(format!("{target_name}{suffix}"));
                let _ = std::fs::copy(&legacy_sidecar, &target_sidecar);
            }
        }
    }
    tracing::info!(
        from = %legacy_db.display(),
        to = %db_path.display(),
        "已自动将旧版本地数据库迁移至 Wayline 数据目录"
    );
}

impl AppState {
    pub fn initialize(db_path: PathBuf) -> AppResult<Self> {
        migrate_legacy_opentruth_db(&db_path);
        let db = Database::open(&db_path)?;
        let event_bus = EventBus::new(256);
        let secrets = SecretStore::new();
        let daemon = DaemonClient::new(default_daemon_endpoint(), Some(event_bus.clone()));
        let heartbeat_ctrl = HeartbeatController::new(false);
        let ssh_pool = SshPool::new();
        let pty_manager = PtySessionManager::new();
        let ai_orchestrator = AiOrchestrator::new(
            db.clone(),
            ssh_pool.clone(),
            secrets.clone(),
            event_bus.clone(),
        );

        Ok(Self {
            db,
            event_bus,
            secrets,
            daemon,
            heartbeat_ctrl,
            mihomo: Arc::new(RwLock::new(None)),
            local_mihomo: Arc::new(Mutex::new(None)),
            prev_traffic_sample: Arc::new(Mutex::new(None)),
            ssh_pool,
            pty_manager,
            ai_orchestrator,
            connected: Arc::new(AtomicBool::new(false)),
            tun_active: Arc::new(AtomicBool::new(false)),
            system_proxy_active: Arc::new(AtomicBool::new(false)),
            system_proxy_backup: Arc::new(Mutex::new(None)),
            daemon_managed: Arc::new(AtomicBool::new(false)),
            active_mixed_port: Arc::new(AtomicU16::new(0)),
            last_mixed_port: Arc::new(AtomicU16::new(0)),
            active_dns_port: Arc::new(AtomicU16::new(0)),
            traffic_visible: Arc::new(AtomicBool::new(true)),
            traffic_paused: Arc::new(AtomicBool::new(false)),
            traffic_subscribed: Arc::new(AtomicBool::new(false)),
            traffic_sub_gen: Arc::new(AtomicU64::new(0)),
            blocked_today: Arc::new(AtomicU64::new(0)),
            db_path,
        })
    }

    /// Reconstruct an authoritative `NetworkSnapshot` directly from SQLite.
    pub fn build_network_snapshot(&self) -> AppResult<NetworkSnapshot> {
        let settings = self.db.get_settings()?;
        let routes = self.db.list_routes()?;
        let subscriptions = self.db.list_subscriptions()?;
        Ok(NetworkSnapshot {
            connected: self.connected.load(Ordering::SeqCst),
            routing_mode: settings.routing_mode,
            active_route_id: settings.active_route_id,
            tun_enabled: self.tun_active.load(Ordering::SeqCst),
            system_proxy_enabled: self.system_proxy_active.load(Ordering::SeqCst),
            auto_failover: settings.auto_failover,
            routes,
            subscriptions,
        })
    }

    pub fn local_controller_addr(&self) -> String {
        #[cfg(windows)]
        {
            r"\\.\pipe\wayline-mihomo".to_string()
        }
        #[cfg(not(windows))]
        {
            self.db_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("mihomo-runtime")
                .join("mihomo.sock")
                .to_string_lossy()
                .into_owned()
        }
    }

    pub async fn start_local_mihomo(
        &self,
        runtime_yaml: &str,
        controller_addr: &str,
        controller_secret: &str,
        proxy_port: u16,
        dns_port: u16,
    ) -> AppResult<MihomoClient> {
        self.stop_mihomo_process_only().await;

        let exe_path = find_mihomo_binary()?;
        let runtime_dir = self
            .db_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("mihomo-runtime");
        std::fs::create_dir_all(&runtime_dir).map_err(|e| AppError::KernelError {
            message: format!("无法创建 mihomo 运行目录 {}: {e}", runtime_dir.display()),
        })?;

        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(controller_addr);
        }

        let cfg_path = runtime_dir.join("config.yaml");
        std::fs::write(&cfg_path, runtime_yaml).map_err(|e| AppError::KernelError {
            message: format!("无法写入 mihomo 配置文件 {}: {e}", cfg_path.display()),
        })?;

        let log_path = runtime_dir.join("mihomo.log");
        let log_file = std::fs::File::create(&log_path).map_err(|e| AppError::KernelError {
            message: format!("无法创建 mihomo 日志文件: {e}"),
        })?;
        let err_file = log_file.try_clone().map_err(|e| AppError::KernelError {
            message: format!("无法克隆 mihomo 日志句柄: {e}"),
        })?;

        let mut cmd = Command::new(&exe_path);
        cmd.arg("-d")
            .arg(&runtime_dir)
            .arg("-f")
            .arg(&cfg_path)
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(err_file));

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| AppError::KernelError {
            message: format!("启动 {} 失败: {e}", exe_path.display()),
        })?;

        let client = MihomoClient::new(controller_addr.to_string(), controller_secret.to_string());
        let mut ready = false;
        let mut last_probe_err: Option<String> = None;
        for _ in 0..40 {
            if let Ok(Some(status)) = child.try_wait() {
                let tail = read_log_tail(&log_path);
                return Err(AppError::KernelError {
                    message: format!("mihomo 内核启动后立即退出 ({status}): {tail}"),
                });
            }
            match client.get_connections().await {
                Ok(_) => {
                    ready = true;
                    break;
                }
                Err(err) => {
                    last_probe_err = Some(err.to_string());
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            let tail = read_log_tail(&log_path);
            let probe_note = last_probe_err.unwrap_or_else(|| "未知探测错误".to_string());
            return Err(AppError::KernelError {
                message: format!(
                    "mihomo 控制管道未就绪 ({controller_addr}) [probe: {probe_note}]: {tail}"
                ),
            });
        }

        *self.local_mihomo.lock().await = Some(LocalMihomoProcess {
            child,
            runtime_dir,
        });
        *self.mihomo.write().await = Some(client.clone());
        *self.prev_traffic_sample.lock().await = None;
        self.daemon_managed.store(false, Ordering::SeqCst);
        self.active_mixed_port.store(proxy_port, Ordering::SeqCst);
        self.last_mixed_port.store(proxy_port, Ordering::SeqCst);
        self.active_dns_port.store(dns_port, Ordering::SeqCst);
        self.connected.store(true, Ordering::SeqCst);
        Ok(client)
    }

    pub fn current_or_last_mixed_port(&self) -> Option<u16> {
        let active = self.active_mixed_port.load(Ordering::SeqCst);
        if active > 0 {
            Some(active)
        } else {
            let last = self.last_mixed_port.load(Ordering::SeqCst);
            if last > 0 {
                Some(last)
            } else {
                None
            }
        }
    }

    /// Full disconnect: stops the core and restores the OS system proxy.
    pub async fn stop_local_mihomo(&self) {
        self.stop_mihomo_process_only().await;
        self.system_proxy_active.store(false, Ordering::SeqCst);
        self.clear_os_system_proxy().await;
    }

    /// Point the OS system proxy at the running mixed port (keeps the first backup).
    pub async fn apply_os_system_proxy(&self) -> AppResult<()> {
        let port = self.active_mixed_port.load(Ordering::SeqCst);
        if port == 0 {
            return Ok(());
        }
        let backup = enable_system_proxy(port)?;
        let mut slot = self.system_proxy_backup.lock().await;
        if slot.is_none() {
            *slot = Some(backup);
        }
        Ok(())
    }

    pub async fn clear_os_system_proxy(&self) {
        if let Some(backup) = self.system_proxy_backup.lock().await.take() {
            restore_system_proxy(&backup);
        }
    }

    /// Toggle the system proxy independently of TUN.
    pub async fn set_system_proxy_enabled(&self, enabled: bool) -> AppResult<()> {
        if enabled {
            if !self.connected.load(Ordering::SeqCst) {
                // Disconnected: TUN is off too, so start without TUN.
                if self.db.get_settings()?.tun_mode {
                    let updated = self.db.update_settings(SettingsPatch {
                        tun_mode: Some(false),
                        ..Default::default()
                    })?;
                    self.event_bus.publish(BusEvent::SettingsChanged(updated));
                }
                self.system_proxy_active.store(true, Ordering::SeqCst);
                if let Err(err) = self.connect_active_mihomo().await {
                    self.system_proxy_active.store(false, Ordering::SeqCst);
                    return Err(err);
                }
                return Ok(());
            }
            self.system_proxy_active.store(true, Ordering::SeqCst);
            self.apply_os_system_proxy().await
        } else {
            self.system_proxy_active.store(false, Ordering::SeqCst);
            self.clear_os_system_proxy().await;
            if self.connected.load(Ordering::SeqCst) && !self.tun_active.load(Ordering::SeqCst) {
                self.stop_local_mihomo().await;
            }
            Ok(())
        }
    }

    pub fn ensure_no_external_tun_conflict(&self) -> AppResult<()> {
        if let Some(ext_tun) = detect_external_tun_interface() {
            return Err(AppError::KernelError {
                message: format!(
                    "检测到外部虚拟网卡 {ext_tun}（如 Clash Verge）正在运行，请先关闭外部 TUN 后再开启 Wayline TUN"
                ),
            });
        }
        Ok(())
    }

    async fn wait_for_linux_tun_iface(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            let iface_path = Path::new("/sys/class/net/wl-tun0");
            for _ in 0..16 {
                if iface_path.exists() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            false
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    /// Toggle TUN independently of the system proxy. `tun_mode` in the DB is the switch.
    pub async fn set_tun_enabled(&self, enabled: bool) -> AppResult<()> {
        if enabled {
            self.ensure_no_external_tun_conflict()?;
        }
        let prev = self.db.get_settings()?;
        if prev.tun_mode != enabled {
            let updated = self.db.update_settings(SettingsPatch {
                tun_mode: Some(enabled),
                ..Default::default()
            })?;
            self.event_bus.publish(BusEvent::SettingsChanged(updated));
        }
        let connected = self.connected.load(Ordering::SeqCst);
        if enabled {
            if connected {
                self.reload_active_mihomo_config().await
            } else {
                self.connect_active_mihomo().await
            }
        } else if connected {
            if self.system_proxy_active.load(Ordering::SeqCst) {
                self.reload_active_mihomo_config().await
            } else {
                self.stop_local_mihomo().await;
                Ok(())
            }
        } else {
            Ok(())
        }
    }

    async fn stop_mihomo_process_only(&self) {
        self.connected.store(false, Ordering::SeqCst);
        self.tun_active.store(false, Ordering::SeqCst);
        self.active_mixed_port.store(0, Ordering::SeqCst);
        self.active_dns_port.store(0, Ordering::SeqCst);
        *self.mihomo.write().await = None;
        *self.prev_traffic_sample.lock().await = None;
        let proc = self.local_mihomo.lock().await.take();
        drop(proc);
        if self.daemon_managed.swap(false, Ordering::SeqCst) {
            let _ = self.daemon.core_stop(true).await;
        }
    }

    /// Connect using current DB settings, dynamically probed ports, direct elevated/cap TUN,
    /// wl-daemon TUN, or honest fallback to system proxy.
    pub async fn connect_active_mihomo(&self) -> AppResult<()> {
        self.connect_active_mihomo_inner().await?;
        // The mixed port changes on every restart; re-point the OS proxy if requested.
        if self.system_proxy_active.load(Ordering::SeqCst) {
            self.apply_os_system_proxy().await?;
        }
        Ok(())
    }

    async fn connect_active_mihomo_inner(&self) -> AppResult<()> {
        let mut settings = self.db.get_settings()?;
        let routes = self.db.list_routes_with_ir()?;
        if routes.is_empty() {
            return Err(AppError::ValidationError {
                field: "routes".to_string(),
                reason: "当前没有可用代理节点，请先在「路线」页面导入订阅或粘贴节点链接"
                    .to_string(),
            });
        }

        let active_valid = settings
            .active_route_id
            .as_ref()
            .is_some_and(|id| routes.iter().any(|r| &r.route.id == id));
        if !active_valid {
            if let Some(first) = routes.first() {
                settings = self.db.update_settings(SettingsPatch {
                    active_route_id: Some(Some(first.route.id.clone())),
                    ..Default::default()
                })?;
            }
        }

        let rules = self.db.list_rules()?;
        let controller_addr = self.local_controller_addr();
        let mixed_port = probe_available_mixed_port();
        let dns_port = probe_available_dns_port(mixed_port);

        if settings.tun_mode {
            if let Some(ext_tun) = detect_external_tun_interface() {
                tracing::warn!(
                    external_tun = %ext_tun,
                    "检测到外部 TUN 网卡正在运行，跳过 Wayline TUN 启动并回退到系统代理模式"
                );
                self.system_proxy_active.store(true, Ordering::SeqCst);
                let updated = self.db.update_settings(SettingsPatch {
                    tun_mode: Some(false),
                    ..Default::default()
                })?;
                self.event_bus.publish(BusEvent::SettingsChanged(updated.clone()));
                settings = updated;
            }
        }

        if settings.tun_mode {
            let daemon_controller_addr = wl_net::default_mihomo_controller_addr();
            let compiled_tun = compile_runtime_yaml(
                &routes,
                &rules,
                settings.routing_mode,
                settings.active_route_id.as_deref(),
                true,
                settings.auto_failover,
                mixed_port,
                dns_port,
                &daemon_controller_addr,
                None,
            )?;

            if has_direct_tun_privilege() {
                match self
                    .start_local_mihomo(
                        &compiled_tun.yaml,
                        &compiled_tun.controller_addr,
                        &compiled_tun.controller_secret,
                        mixed_port,
                        dns_port,
                    )
                    .await
                {
                    Ok(client) => {
                        if self.wait_for_linux_tun_iface().await {
                            self.tun_active.store(true, Ordering::SeqCst);
                            self.sync_selector_target(&client, &settings, &routes, &rules)
                                .await;
                            return Ok(());
                        }
                        tracing::warn!("直启 TUN 未检测到 wl-tun0 网卡，停止并回退尝试守护进程/系统代理");
                        self.stop_mihomo_process_only().await;
                    }
                    Err(err) => {
                        tracing::warn!("特权直启 TUN 失败，尝试守护进程或系统代理模式: {err}");
                    }
                }
            }

            match self.try_start_daemon_tun(&compiled_tun).await {
                Ok(client) => {
                    self.sync_selector_target(&client, &settings, &routes, &rules).await;
                    *self.mihomo.write().await = Some(client);
                    *self.prev_traffic_sample.lock().await = None;
                    self.tun_active.store(true, Ordering::SeqCst);
                    self.daemon_managed.store(true, Ordering::SeqCst);
                    self.active_mixed_port.store(mixed_port, Ordering::SeqCst);
                    self.active_dns_port.store(dns_port, Ordering::SeqCst);
                    self.connected.store(true, Ordering::SeqCst);
                    return Ok(());
                }
                Err(reason) => {
                    tracing::warn!(
                        "TUN 权限或守护进程暂未就绪，已自动回退为系统代理模式 (tun=false): {reason}"
                    );
                    // Nothing else would protect traffic after the fallback, so turn the system proxy on.
                    self.system_proxy_active.store(true, Ordering::SeqCst);
                    let updated = self.db.update_settings(SettingsPatch {
                        tun_mode: Some(false),
                        ..Default::default()
                    })?;
                    self.event_bus.publish(BusEvent::SettingsChanged(updated.clone()));
                    settings = updated;
                }
            }
        }

        let compiled = compile_runtime_yaml(
            &routes,
            &rules,
            settings.routing_mode,
            settings.active_route_id.as_deref(),
            false,
            settings.auto_failover,
            mixed_port,
            dns_port,
            &controller_addr,
            None,
        )?;

        let client = self
            .start_local_mihomo(
                &compiled.yaml,
                &compiled.controller_addr,
                &compiled.controller_secret,
                mixed_port,
                dns_port,
            )
            .await?;
        self.tun_active.store(false, Ordering::SeqCst);
        self.sync_selector_target(&client, &settings, &routes, &rules)
            .await;
        Ok(())
    }

    async fn sync_selector_target(
        &self,
        client: &MihomoClient,
        settings: &wl_core::models::AppSettingsDto,
        routes: &[wl_core::models::RouteRecord],
        rules: &[wl_core::models::TrafficRuleDto],
    ) {
        let ru5_enabled = rules
            .iter()
            .find(|r| r.id == "ru5")
            .map(|r| r.enabled)
            .unwrap_or(true);
        let failover_active = settings.auto_failover && ru5_enabled && routes.len() >= 2;
        let target = if failover_active {
            "AUTO-FAILOVER".to_string()
        } else {
            let name_map = resolve_route_proxy_names(routes);
            settings
                .active_route_id
                .as_deref()
                .and_then(|id| name_map.get(id).cloned())
                .or_else(|| routes.first().and_then(|r| name_map.get(&r.route.id).cloned()))
                .unwrap_or_else(|| "DIRECT".to_string())
        };
        let _ = client.select_proxy("PROXY", &target).await;
        let _ = client.select_proxy("AI-SERVICES", &target).await;
    }

    async fn try_start_daemon_tun(
        &self,
        compiled: &wl_net::compiler::CompiledRuntimeConfig,
    ) -> Result<MihomoClient, String> {
        self.stop_mihomo_process_only().await;
        let res = self
            .daemon
            .core_start(CoreStartParams {
                runtime_yaml: compiled.yaml.clone(),
                controller_addr: compiled.controller_addr.clone(),
                controller_secret: compiled.controller_secret.clone(),
                enable_tun: true,
                set_system_proxy: false,
                system_proxy_port: compiled.mixed_port,
            })
            .await
            .map_err(|e| e.to_string())?;

        if res.tun_iface.is_none() {
            let _ = self.daemon.core_stop(true).await;
            return Err("wl-daemon 未返回有效的 TUN 网卡名称".to_string());
        }

        let client = MihomoClient::new(
            compiled.controller_addr.clone(),
            compiled.controller_secret.clone(),
        );
        let mut last_probe_err: Option<String> = None;
        for _ in 0..16 {
            match client.get_connections().await {
                Ok(_) => {
                    if !self.wait_for_linux_tun_iface().await {
                        let _ = self.daemon.core_stop(true).await;
                        return Err(
                            "wl-daemon 已启动但 Linux TUN 网卡 wl-tun0 未建立，请检查 /var/lib/wayline/mihomo.log"
                                .to_string(),
                        );
                    }
                    return Ok(client);
                }
                Err(err) => {
                    last_probe_err = Some(err.to_string());
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let _ = self.daemon.core_stop(true).await;
        let probe_note = last_probe_err.unwrap_or_else(|| "未知探测错误".to_string());
        Err(format!(
            "wl-daemon 已启动但控制管道未就绪 ({}) [probe: {probe_note}]",
            compiled.controller_addr
        ))
    }

    /// Recompile runtime YAML from current DB state and hot-reload the active mihomo instance.
    pub async fn reload_active_mihomo_config(&self) -> AppResult<()> {
        if !self.connected.load(Ordering::SeqCst) {
            return Ok(());
        }

        let settings = self.db.get_settings()?;
        let routes = self.db.list_routes_with_ir()?;
        if routes.is_empty() {
            self.stop_local_mihomo().await;
            let snap = self.build_network_snapshot()?;
            self.event_bus
                .publish(BusEvent::NetworkSnapshotChanged(snap));
            return Ok(());
        }

        let is_daemon = self.daemon_managed.load(Ordering::SeqCst);
        let current_tun = self.tun_active.load(Ordering::SeqCst);
        if settings.tun_mode != current_tun {
            if !settings.tun_mode && !self.system_proxy_active.load(Ordering::SeqCst) {
                // TUN turned off and no system proxy requested: nothing left to run.
                self.stop_local_mihomo().await;
            } else {
                self.connect_active_mihomo().await?;
            }
            let snap = self.build_network_snapshot()?;
            self.event_bus
                .publish(BusEvent::NetworkSnapshotChanged(snap));
            return Ok(());
        }

        let rules = self.db.list_rules()?;
        let mut mixed_port = self.active_mixed_port.load(Ordering::SeqCst);
        if mixed_port == 0 {
            mixed_port = probe_available_mixed_port();
            self.active_mixed_port.store(mixed_port, Ordering::SeqCst);
        }
        let mut dns_port = self.active_dns_port.load(Ordering::SeqCst);
        if dns_port == 0 {
            dns_port = probe_available_dns_port(mixed_port);
            self.active_dns_port.store(dns_port, Ordering::SeqCst);
        }

        let existing_client = self.mihomo.read().await.clone();
        let existing_secret = existing_client
            .as_ref()
            .map(|c| c.controller_secret().to_string());
        let controller_addr = existing_client
            .as_ref()
            .map(|c| c.controller_addr().to_string())
            .unwrap_or_else(|| {
                if is_daemon {
                    wl_net::default_mihomo_controller_addr()
                } else {
                    self.local_controller_addr()
                }
            });

        let compiled = compile_runtime_yaml(
            &routes,
            &rules,
            settings.routing_mode,
            settings.active_route_id.as_deref(),
            current_tun,
            settings.auto_failover,
            mixed_port,
            dns_port,
            &controller_addr,
            existing_secret.as_deref(),
        )?;

        if is_daemon {
            self.daemon.core_reload(compiled.yaml).await?;
            if let Some(client) = existing_client {
                self.sync_selector_target(&client, &settings, &routes, &rules)
                    .await;
            }
        } else {
            let _ = self.update_runtime_config_file(&compiled.yaml)?;
            if let Some(client) = existing_client {
                client.reload_config(&compiled.yaml).await?;
                self.sync_selector_target(&client, &settings, &routes, &rules)
                    .await;
            }
        }

        Ok(())
    }

    pub fn update_runtime_config_file(&self, runtime_yaml: &str) -> AppResult<PathBuf> {
        let runtime_dir = self
            .db_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("mihomo-runtime");
        std::fs::create_dir_all(&runtime_dir).map_err(|e| AppError::KernelError {
            message: format!("无法创建 mihomo 运行目录: {e}"),
        })?;
        let cfg_path = runtime_dir.join("config.yaml");
        std::fs::write(&cfg_path, runtime_yaml).map_err(|e| AppError::KernelError {
            message: format!("无法写入 mihomo 配置文件: {e}"),
        })?;
        Ok(cfg_path)
    }

    /// Spawn a temporary headless `mihomo` instance strictly for proxy URL-Test RTT benchmarking
    /// without altering TUN state or system proxy settings.
    pub async fn start_ephemeral_benchmark_mihomo(
        &self,
    ) -> AppResult<(MihomoClient, EphemeralMihomoGuard)> {
        let exe_path = find_mihomo_binary()?;
        let routes = self.db.list_routes_with_ir()?;
        if routes.is_empty() {
            return Err(AppError::ValidationError {
                field: "routes".to_string(),
                reason: "没有可供测速的节点".to_string(),
            });
        }
        let rules = self.db.list_rules()?;

        let bench_id = uuid::Uuid::new_v4().to_string();
        let short_id = &bench_id[..8];
        let runtime_dir = self
            .db_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("mihomo-bench-{short_id}"));
        std::fs::create_dir_all(&runtime_dir).map_err(|e| AppError::KernelError {
            message: format!("无法创建测速运行目录 {}: {e}", runtime_dir.display()),
        })?;

        #[cfg(windows)]
        let controller_addr = format!(r"\\.\pipe\wayline-bench-{short_id}");
        #[cfg(not(windows))]
        let controller_addr = runtime_dir.join("bench.sock").to_string_lossy().into_owned();

        let mixed_port = probe_available_mixed_port();
        let dns_port = probe_available_dns_port(mixed_port);
        if let Some(ext_tun) = detect_external_tun_interface() {
            if let Some(phys_iface) = detect_default_physical_interface() {
                tracing::info!(
                    external_tun = %ext_tun,
                    physical_interface = %phys_iface,
                    "检测到外部 TUN 网卡，测速内核将直出物理网卡绕过二次转发"
                );
            } else {
                tracing::warn!(
                    external_tun = %ext_tun,
                    "检测到外部 TUN 网卡但未找到默认物理出口网卡，测速可能经外部 TUN 二次转发"
                );
            }
        }
        let compiled = compile_runtime_yaml(
            &routes,
            &rules,
            RoutingMode::SmartSplit,
            None,
            false,
            false,
            mixed_port,
            dns_port,
            &controller_addr,
            None,
        )?;

        let cfg_path = runtime_dir.join("config.yaml");
        std::fs::write(&cfg_path, &compiled.yaml).map_err(|e| AppError::KernelError {
            message: format!("无法写入测速配置文件: {e}"),
        })?;

        let log_path = runtime_dir.join("mihomo-bench.log");
        let log_file = std::fs::File::create(&log_path).map_err(|e| AppError::KernelError {
            message: format!("无法创建测速日志文件: {e}"),
        })?;
        let err_file = log_file.try_clone().map_err(|e| AppError::KernelError {
            message: format!("无法克隆测速日志句柄: {e}"),
        })?;

        let mut cmd = Command::new(&exe_path);
        cmd.arg("-d")
            .arg(&runtime_dir)
            .arg("-f")
            .arg(&cfg_path)
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(err_file));

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd.spawn().map_err(|e| {
            let _ = std::fs::remove_dir_all(&runtime_dir);
            AppError::KernelError {
                message: format!("启动临时测速内核 {} 失败: {e}", exe_path.display()),
            }
        })?;

        let mut guard = EphemeralMihomoGuard { child, runtime_dir };
        let client = MihomoClient::new(compiled.controller_addr, compiled.controller_secret);

        let mut ready = false;
        let mut last_probe_err: Option<String> = None;
        for _ in 0..40 {
            if let Ok(Some(status)) = guard.child.try_wait() {
                let tail = read_log_tail(&log_path);
                return Err(AppError::KernelError {
                    message: format!("临时测速内核启动后立即退出 ({status}): {tail}"),
                });
            }
            match client.get_connections().await {
                Ok(_) => {
                    ready = true;
                    break;
                }
                Err(err) => {
                    last_probe_err = Some(err.to_string());
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        if !ready {
            let tail = read_log_tail(&log_path);
            let probe_note = last_probe_err.unwrap_or_else(|| "未知探测错误".to_string());
            return Err(AppError::KernelError {
                message: format!("临时测速控制通道未就绪 [probe: {probe_note}]: {tail}"),
            });
        }

        Ok((client, guard))
    }

    pub async fn probe_tun_privilege_status(&self) -> TunPrivilegeStatusDto {
        let mihomo_path = resolve_mihomo_binary_path()
            .ok()
            .map(|p| p.to_string_lossy().into_owned());

        if is_process_elevated() {
            return TunPrivilegeStatusDto {
                supported: true,
                ready: true,
                mode: "elevated_app".to_string(),
                needs_elevation: false,
                mihomo_path,
                manual_command: None,
                detail: if cfg!(windows) {
                    "当前以管理员权限运行，可直接创建 WinTUN 虚拟网卡".to_string()
                } else {
                    "当前以 root 权限运行，可直接创建 TUN 虚拟网卡".to_string()
                },
            };
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        if let Some(ref p) = mihomo_path {
            if linux_mihomo_has_tun_cap(Path::new(p)) {
                return TunPrivilegeStatusDto {
                    supported: true,
                    ready: true,
                    mode: "linux_cap".to_string(),
                    needs_elevation: false,
                    mihomo_path,
                    manual_command: None,
                    detail: "已授予 mihomo cap_net_admin 权限，普通用户可直接启用 TUN".to_string(),
                };
            }
        }

        if tokio::time::timeout(Duration::from_millis(800), self.daemon.core_status())
            .await
            .is_ok_and(|r| r.is_ok())
        {
            return TunPrivilegeStatusDto {
                supported: true,
                ready: true,
                mode: "daemon".to_string(),
                needs_elevation: false,
                mihomo_path,
                manual_command: None,
                detail: "wl-daemon 特权守护进程已连接，可直接启用 TUN 模式".to_string(),
            };
        }

        #[cfg(windows)]
        let (manual_command, detail) = (
            None,
            "Windows 启用 TUN 需要管理员权限；点击开关或授权按钮可通过 UAC 一键提权并重启启用"
                .to_string(),
        );
        #[cfg(all(unix, not(target_os = "macos")))]
        let (manual_command, detail) = {
            let cmd = mihomo_path.as_deref().map(|p| {
                format!("sudo setcap cap_net_admin,cap_net_bind_service,cap_net_raw=+ep '{p}'")
            });
            (
                cmd,
                "Linux 普通用户启用 TUN 需一次性授予 mihomo cap_net_admin 能力（支持图形化一键提权授权）"
                    .to_string(),
            )
        };
        #[cfg(target_os = "macos")]
        let (manual_command, detail) = (
            None,
            "macOS 启用 TUN 需管理员权限，可点击按钮授权或继续使用系统代理模式".to_string(),
        );

        TunPrivilegeStatusDto {
            supported: true,
            ready: false,
            mode: "needs_elevation".to_string(),
            needs_elevation: true,
            mihomo_path,
            manual_command,
            detail,
        }
    }
}

pub fn resolve_mihomo_binary_path() -> AppResult<PathBuf> {
    find_mihomo_binary()
}

pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn CloseHandle(h: *mut c_void) -> i32;
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn OpenProcessToken(
                process_handle: *mut c_void,
                desired_access: u32,
                token_handle: *mut *mut c_void,
            ) -> i32;
            fn GetTokenInformation(
                token_handle: *mut c_void,
                token_info_class: u32,
                token_info: *mut c_void,
                token_info_length: u32,
                return_length: *mut u32,
            ) -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION: u32 = 20;
        let mut token: *mut c_void = std::ptr::null_mut();
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
                return false;
            }
            let mut elevated: u32 = 0;
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION,
                (&mut elevated as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevated != 0
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self")
            .map(|m| m.uid() == 0)
            .unwrap_or(false)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .is_some_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "0")
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn linux_mihomo_has_tun_cap(path: &Path) -> bool {
    for bin in ["getcap", "/usr/sbin/getcap", "/sbin/getcap"] {
        if let Ok(out) = Command::new(bin).arg(path).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if text.contains("cap_net_admin") {
                    return true;
                }
            }
        }
    }
    false
}

pub fn has_direct_tun_privilege() -> bool {
    if is_process_elevated() {
        return true;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        return resolve_mihomo_binary_path()
            .ok()
            .is_some_and(|p| linux_mihomo_has_tun_cap(&p));
    }
    #[allow(unreachable_code)]
    false
}

pub(crate) fn find_mihomo_binary() -> AppResult<PathBuf> {
    if let Some(env_bin) = std::env::var_os("WAYLINE_MIHOMO_BIN") {
        if !env_bin.is_empty() {
            let p = PathBuf::from(&env_bin);
            if p.is_file() {
                return Ok(p);
            }
        }
    }

    let binary_names: &[&str] = if cfg!(windows) {
        &["mihomo.exe"]
    } else {
        &["mihomo", "verge-mihomo"]
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in binary_names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
            let resources_dir = dir.join("resources");
            for name in binary_names {
                let candidate = resources_dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for base in [
            cwd.clone(),
            cwd.join("target").join("release"),
            cwd.join("binaries"),
        ] {
            for name in binary_names {
                let candidate = base.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    #[cfg(unix)]
    {
        for sys_dir in ["/usr/local/bin", "/usr/bin", "/opt/homebrew/bin"] {
            let base = Path::new(sys_dir);
            for name in binary_names {
                let candidate = base.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in binary_names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    Err(AppError::KernelError {
        message: "未找到 mihomo / verge-mihomo 内核。请安装 mihomo 或 verge-mihomo，将其放在客户端同级目录或 PATH 中，或设置环境变量 WAYLINE_MIHOMO_BIN 指定内核路径".to_string(),
    })
}

fn should_clear_proxy_endpoint(
    host: Option<&str>,
    port: Option<u16>,
    owned_port: Option<u16>,
) -> bool {
    let clean_host = host.map(str::trim).unwrap_or("");
    if clean_host.is_empty() {
        return true;
    }
    if clean_host != "127.0.0.1" {
        return false;
    }
    match port {
        None | Some(0) => true,
        Some(p) => owned_port == Some(p) || (owned_port.is_none() && (17897..=17920).contains(&p)),
    }
}

fn parse_proxy_host_port(raw: &str) -> (Option<String>, Option<u16>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme).trim();
    if authority.is_empty() {
        return (None, None);
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        let host = h.trim();
        let port = p.trim().parse::<u16>().ok();
        (
            if host.is_empty() {
                None
            } else {
                Some(host.to_string())
            },
            port,
        )
    } else {
        (Some(authority.to_string()), None)
    }
}

fn read_log_tail(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().rev().take(8).collect();
            let ordered: Vec<&str> = lines.into_iter().rev().collect();
            ordered.join(" | ")
        }
        Err(_) => "无日志输出".to_string(),
    }
}

#[cfg(windows)]
mod win_proxy {
    use super::SystemProxyBackup;
    use wl_core::{AppError, AppResult};
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const BYPASS_LIST: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;<local>";

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    fn notify_wininet_refresh() {
        const INTERNET_OPTION_REFRESH: u32 = 37;
        const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
        unsafe {
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
        }
    }

    fn reg_query_value(name: &str) -> Option<String> {
        let out = Command::new("reg")
            .args(["query", REG_KEY, "/v", name])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with(name) {
                let parts: Vec<&str> = trimmed.splitn(3, char::is_whitespace).collect();
                if let Some(last) = parts.last() {
                    let val = last.trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
        None
    }

    fn reg_set_value(name: &str, reg_type: &str, value: &str) -> AppResult<()> {
        let out = Command::new("reg")
            .args(["add", REG_KEY, "/v", name, "/t", reg_type, "/d", value, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| AppError::KernelError {
                message: format!("执行 reg 设置系统代理失败: {e}"),
            })?;
        if !out.status.success() {
            return Err(AppError::KernelError {
                message: format!(
                    "写入 Windows 系统代理失败: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            });
        }
        Ok(())
    }

    fn reg_delete_value(name: &str) {
        let _ = Command::new("reg")
            .args(["delete", REG_KEY, "/v", name, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    pub fn enable(port: u16) -> AppResult<SystemProxyBackup> {
        let backup = SystemProxyBackup::Windows {
            prev_enable: reg_query_value("ProxyEnable"),
            prev_server: reg_query_value("ProxyServer"),
            prev_override: reg_query_value("ProxyOverride"),
        };
        let server_addr = format!("127.0.0.1:{port}");
        reg_set_value("ProxyServer", "REG_SZ", &server_addr)?;
        reg_set_value("ProxyOverride", "REG_SZ", BYPASS_LIST)?;
        reg_set_value("ProxyEnable", "REG_DWORD", "1")?;
        notify_wininet_refresh();
        Ok(backup)
    }

    pub fn restore(backup: &SystemProxyBackup) {
        if let SystemProxyBackup::Windows {
            prev_enable,
            prev_server,
            prev_override,
        } = backup
        {
            if let Some(enable_val) = prev_enable {
                let _ = reg_set_value("ProxyEnable", "REG_DWORD", enable_val);
            } else {
                let _ = reg_set_value("ProxyEnable", "REG_DWORD", "0");
            }
            if let Some(server_val) = prev_server {
                let _ = reg_set_value("ProxyServer", "REG_SZ", server_val);
            } else {
                reg_delete_value("ProxyServer");
            }
            if let Some(override_val) = prev_override {
                let _ = reg_set_value("ProxyOverride", "REG_SZ", override_val);
            } else {
                reg_delete_value("ProxyOverride");
            }
            notify_wininet_refresh();
        }
    }

    pub fn force_disable(owned_port: Option<u16>) {
        let enabled = reg_query_value("ProxyEnable")
            .is_some_and(|v| v == "0x1" || v == "1");
        if !enabled {
            return;
        }
        let server = reg_query_value("ProxyServer").unwrap_or_default();
        let segments_owned = if server.trim().is_empty() {
            true
        } else {
            server.split(';').all(|seg| {
                let entry = seg
                    .split_once('=')
                    .map(|(_, rhs)| rhs)
                    .unwrap_or(seg);
                let (h, p) = super::parse_proxy_host_port(entry);
                super::should_clear_proxy_endpoint(h.as_deref(), p, owned_port)
            })
        };
        if segments_owned {
            let _ = reg_set_value("ProxyEnable", "REG_DWORD", "0");
            notify_wininet_refresh();
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_proxy {
    use super::SystemProxyBackup;
    use wl_core::AppResult;
    use std::process::Command;

    fn list_services() -> Vec<String> {
        let Ok(out) = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
        else {
            return Vec::new();
        };
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('*'))
            .map(ToString::to_string)
            .collect()
    }

    pub fn enable(port: u16) -> AppResult<SystemProxyBackup> {
        let services = list_services();
        let port_str = port.to_string();
        for svc in &services {
            let _ = Command::new("networksetup")
                .args(["-setwebproxy", svc, "127.0.0.1", &port_str])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxy", svc, "127.0.0.1", &port_str])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxy", svc, "127.0.0.1", &port_str])
                .status();
        }
        Ok(SystemProxyBackup::MacOs { services })
    }

    pub fn restore(backup: &SystemProxyBackup) {
        if let SystemProxyBackup::MacOs { services } = backup {
            for svc in services {
                let _ = Command::new("networksetup")
                    .args(["-setwebproxystate", svc, "off"])
                    .status();
                let _ = Command::new("networksetup")
                    .args(["-setsecurewebproxystate", svc, "off"])
                    .status();
                let _ = Command::new("networksetup")
                    .args(["-setsocksfirewallproxystate", svc, "off"])
                    .status();
            }
        }
    }

    fn query_macos_proxy(subcmd: &str, svc: &str) -> (bool, Option<String>, Option<u16>) {
        let Ok(out) = Command::new("networksetup")
            .args([subcmd, svc])
            .output()
        else {
            return (false, None, None);
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut enabled = false;
        let mut server = None;
        let mut port = None;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                match key {
                    "Enabled" => enabled = val.eq_ignore_ascii_case("yes"),
                    "Server" if !val.is_empty() => server = Some(val.to_string()),
                    "Port" => port = val.parse::<u16>().ok(),
                    _ => {}
                }
            }
        }
        (enabled, server, port)
    }

    pub fn force_disable(owned_port: Option<u16>) {
        for svc in list_services() {
            for (get_cmd, set_cmd) in [
                ("-getwebproxy", "-setwebproxystate"),
                ("-getsecurewebproxy", "-setsecurewebproxystate"),
                ("-getsocksfirewallproxy", "-setsocksfirewallproxystate"),
            ] {
                let (enabled, server, port) = query_macos_proxy(get_cmd, &svc);
                if enabled
                    && super::should_clear_proxy_endpoint(server.as_deref(), port, owned_port)
                {
                    let _ = Command::new("networksetup")
                        .args([set_cmd, &svc, "off"])
                        .status();
                }
            }
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod linux_proxy {
    use super::SystemProxyBackup;
    use wl_core::AppResult;
    use std::process::Command;

    fn kde_kread_bin() -> Option<&'static str> {
        for bin in ["kreadconfig6", "kreadconfig5"] {
            if Command::new(bin).arg("--version").output().is_ok() {
                return Some(bin);
            }
        }
        None
    }

    fn kde_kwrite_bin() -> Option<&'static str> {
        for bin in ["kwriteconfig6", "kwriteconfig5"] {
            if Command::new(bin).arg("--version").output().is_ok() {
                return Some(bin);
            }
        }
        None
    }

    fn query_gsettings(schema: &str, key: &str) -> Option<String> {
        let out = Command::new("gsettings")
            .args(["get", schema, key])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let val = String::from_utf8_lossy(&out.stdout)
            .trim()
            .trim_matches('\'')
            .to_string();
        if val.is_empty() {
            None
        } else {
            Some(val)
        }
    }

    fn query_kde_key(bin: &str, key: &str) -> Option<String> {
        let out = Command::new(bin)
            .args([
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                key,
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if val.is_empty() {
            None
        } else {
            Some(val)
        }
    }

    fn restore_kde_key(kw: &str, key: &str, prev: Option<&str>) {
        if let Some(val) = prev {
            let _ = Command::new(kw)
                .args([
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    key,
                    val,
                ])
                .status();
        } else {
            let _ = Command::new(kw)
                .args([
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    key,
                    "--delete",
                ])
                .status();
        }
    }

    fn notify_kde_proxy_reparse() {
        let dbus_ok = Command::new("dbus-send")
            .args([
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseConfiguration",
                "string:",
            ])
            .status()
            .is_ok_and(|s| s.success());
        if !dbus_ok {
            for qdbus_bin in ["qdbus6", "qdbus"] {
                if Command::new(qdbus_bin)
                    .args([
                        "org.kde.KIO.Scheduler",
                        "/KIO/Scheduler",
                        "org.kde.KIO.Scheduler.reparseConfiguration",
                        "",
                    ])
                    .status()
                    .is_ok_and(|s| s.success())
                {
                    break;
                }
            }
        }
    }

    pub fn enable(port: u16) -> AppResult<SystemProxyBackup> {
        let prev_gnome_mode = query_gsettings("org.gnome.system.proxy", "mode");
        let prev_gnome_http_enabled = query_gsettings("org.gnome.system.proxy.http", "enabled");
        let prev_gnome_http_host = query_gsettings("org.gnome.system.proxy.http", "host");
        let prev_gnome_http_port = query_gsettings("org.gnome.system.proxy.http", "port");
        let prev_gnome_https_host = query_gsettings("org.gnome.system.proxy.https", "host");
        let prev_gnome_https_port = query_gsettings("org.gnome.system.proxy.https", "port");
        let prev_gnome_socks_host = query_gsettings("org.gnome.system.proxy.socks", "host");
        let prev_gnome_socks_port = query_gsettings("org.gnome.system.proxy.socks", "port");

        let kr = kde_kread_bin();
        let prev_kde_proxy_type = kr.and_then(|bin| query_kde_key(bin, "ProxyType"));
        let prev_kde_http_proxy = kr.and_then(|bin| query_kde_key(bin, "httpProxy"));
        let prev_kde_https_proxy = kr.and_then(|bin| query_kde_key(bin, "httpsProxy"));
        let prev_kde_socks_proxy = kr.and_then(|bin| query_kde_key(bin, "socksProxy"));
        let prev_kde_no_proxy_for = kr.and_then(|bin| query_kde_key(bin, "NoProxyFor"));

        let port_str = port.to_string();

        for args in [
            vec!["set", "org.gnome.system.proxy", "mode", "manual"],
            vec!["set", "org.gnome.system.proxy", "use-same-proxy", "false"],
            vec!["set", "org.gnome.system.proxy.http", "enabled", "true"],
            vec!["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"],
            vec!["set", "org.gnome.system.proxy.http", "port", &port_str],
            vec!["set", "org.gnome.system.proxy.https", "host", "127.0.0.1"],
            vec!["set", "org.gnome.system.proxy.https", "port", &port_str],
            vec!["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"],
            vec!["set", "org.gnome.system.proxy.socks", "port", &port_str],
            vec![
                "set",
                "org.gnome.system.proxy",
                "ignore-hosts",
                "['localhost', '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1']",
            ],
        ] {
            let _ = Command::new("gsettings").args(args).status();
        }

        if let Some(kw) = kde_kwrite_bin() {
            let http_uri = format!("http://127.0.0.1:{port}");
            let socks_uri = format!("socks://127.0.0.1:{port}");
            for args in [
                vec!["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"],
                vec!["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", &http_uri],
                vec!["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", &http_uri],
                vec!["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", &socks_uri],
                vec![
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "NoProxyFor",
                    "localhost,127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
                ],
            ] {
                let _ = Command::new(kw).args(args).status();
            }
            notify_kde_proxy_reparse();
        }

        Ok(SystemProxyBackup::Linux {
            prev_gnome_mode,
            prev_gnome_http_enabled,
            prev_gnome_http_host,
            prev_gnome_http_port,
            prev_gnome_https_host,
            prev_gnome_https_port,
            prev_gnome_socks_host,
            prev_gnome_socks_port,
            prev_kde_proxy_type,
            prev_kde_http_proxy,
            prev_kde_https_proxy,
            prev_kde_socks_proxy,
            prev_kde_no_proxy_for,
        })
    }

    pub fn restore(backup: &SystemProxyBackup) {
        if let SystemProxyBackup::Linux {
            prev_gnome_mode,
            prev_gnome_http_enabled,
            prev_gnome_http_host,
            prev_gnome_http_port,
            prev_gnome_https_host,
            prev_gnome_https_port,
            prev_gnome_socks_host,
            prev_gnome_socks_port,
            prev_kde_proxy_type,
            prev_kde_http_proxy,
            prev_kde_https_proxy,
            prev_kde_socks_proxy,
            prev_kde_no_proxy_for,
        } = backup
        {
            let target_mode = prev_gnome_mode.as_deref().unwrap_or("none");
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", target_mode])
                .status();
            let target_http_enabled = prev_gnome_http_enabled.as_deref().unwrap_or("false");
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "enabled", target_http_enabled])
                .status();
            if let Some(v) = prev_gnome_http_host {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.http", "host", v])
                    .status();
            }
            if let Some(v) = prev_gnome_http_port {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.http", "port", v])
                    .status();
            }
            if let Some(v) = prev_gnome_https_host {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.https", "host", v])
                    .status();
            }
            if let Some(v) = prev_gnome_https_port {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.https", "port", v])
                    .status();
            }
            if let Some(v) = prev_gnome_socks_host {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.socks", "host", v])
                    .status();
            }
            if let Some(v) = prev_gnome_socks_port {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.socks", "port", v])
                    .status();
            }

            if let Some(kw) = kde_kwrite_bin() {
                let proxy_type = prev_kde_proxy_type.as_deref().unwrap_or("0");
                let _ = Command::new(kw)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "ProxyType",
                        proxy_type,
                    ])
                    .status();
                restore_kde_key(kw, "httpProxy", prev_kde_http_proxy.as_deref());
                restore_kde_key(kw, "httpsProxy", prev_kde_https_proxy.as_deref());
                restore_kde_key(kw, "socksProxy", prev_kde_socks_proxy.as_deref());
                restore_kde_key(kw, "NoProxyFor", prev_kde_no_proxy_for.as_deref());
                notify_kde_proxy_reparse();
            }
        } else {
            force_disable(None);
        }
    }

    pub fn force_disable(owned_port: Option<u16>) {
        if query_gsettings("org.gnome.system.proxy", "mode").as_deref() == Some("manual") {
            let gnome_owned = ["http", "https", "socks"].into_iter().all(|proto| {
                let host = query_gsettings(&format!("org.gnome.system.proxy.{proto}"), "host");
                let port = query_gsettings(&format!("org.gnome.system.proxy.{proto}"), "port")
                    .and_then(|s| s.parse::<u16>().ok());
                super::should_clear_proxy_endpoint(host.as_deref(), port, owned_port)
            });
            if gnome_owned {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy", "mode", "none"])
                    .status();
            }
        }
        if let (Some(kr), Some(kw)) = (kde_kread_bin(), kde_kwrite_bin()) {
            if query_kde_key(kr, "ProxyType").as_deref() == Some("1") {
                let kde_owned = ["httpProxy", "httpsProxy", "socksProxy"]
                    .into_iter()
                    .all(|key| match query_kde_key(kr, key) {
                        None => true,
                        Some(uri) => {
                            let (h, p) = super::parse_proxy_host_port(&uri);
                            super::should_clear_proxy_endpoint(h.as_deref(), p, owned_port)
                        }
                    });
                if kde_owned {
                    let _ = Command::new(kw)
                        .args([
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            "ProxyType",
                            "0",
                        ])
                        .status();
                    restore_kde_key(kw, "httpProxy", None);
                    restore_kde_key(kw, "httpsProxy", None);
                    restore_kde_key(kw, "socksProxy", None);
                    restore_kde_key(kw, "NoProxyFor", None);
                    notify_kde_proxy_reparse();
                }
            }
        }
    }
}

fn enable_system_proxy(port: u16) -> AppResult<SystemProxyBackup> {
    #[cfg(windows)]
    {
        win_proxy::enable(port)
    }
    #[cfg(target_os = "macos")]
    {
        macos_proxy::enable(port)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_proxy::enable(port)
    }
}

fn restore_system_proxy(backup: &SystemProxyBackup) {
    #[cfg(windows)]
    {
        win_proxy::restore(backup);
    }
    #[cfg(target_os = "macos")]
    {
        macos_proxy::restore(backup);
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_proxy::restore(backup);
    }
}

pub fn force_disable_system_proxy(owned_port: Option<u16>) {
    #[cfg(windows)]
    {
        win_proxy::force_disable(owned_port);
    }
    #[cfg(target_os = "macos")]
    {
        macos_proxy::force_disable(owned_port);
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_proxy::force_disable(owned_port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_ownership_protects_clash_verge_and_external_proxies() {
        // Clash Verge on 7897 must NOT be cleared when Wayline used 17897 or none.
        assert!(!should_clear_proxy_endpoint(Some("127.0.0.1"), Some(7897), Some(17897)));
        assert!(!should_clear_proxy_endpoint(Some("127.0.0.1"), Some(7897), None));
        // Corporate/external host must NOT be cleared.
        assert!(!should_clear_proxy_endpoint(Some("10.10.0.5"), Some(8080), Some(17897)));
        // Wayline owned port or invalid/empty local port SHOULD be cleared.
        assert!(should_clear_proxy_endpoint(Some("127.0.0.1"), Some(17897), Some(17897)));
        assert!(should_clear_proxy_endpoint(Some("127.0.0.1"), Some(0), Some(17897)));
        assert!(should_clear_proxy_endpoint(Some("127.0.0.1"), None, None));
        assert!(should_clear_proxy_endpoint(None, None, None));

        assert_eq!(
            parse_proxy_host_port("http://127.0.0.1:7897"),
            (Some("127.0.0.1".to_string()), Some(7897))
        );
        assert_eq!(
            parse_proxy_host_port("127.0.0.1:17897"),
            (Some("127.0.0.1".to_string()), Some(17897))
        );
    }
}
