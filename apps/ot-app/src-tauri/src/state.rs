use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, RwLock};

use ot_ai::AiOrchestrator;
use ot_core::models::NetworkSnapshot;
use ot_core::{AppError, AppResult, Database, EventBus};
use ot_net::{default_daemon_endpoint, DaemonClient, HeartbeatController, MihomoClient};
use ot_ssh::{PtySessionManager, SshPool};
use ot_sync::SecretStore;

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
    },
    #[allow(dead_code)]
    None,
}

pub struct LocalMihomoProcess {
    child: Child,
    runtime_dir: PathBuf,
    proxy_backup: Option<SystemProxyBackup>,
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
        if let Some(backup) = self.proxy_backup.take() {
            restore_system_proxy(&backup);
        }
    }
}

/// Shared unprivileged Tauri backend state coordinating `ot-core`, `ot-net`,
/// `ot-ssh`, `ot-ai`, and `ot-sync`.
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
    pub traffic_visible: Arc<AtomicBool>,
    pub traffic_paused: Arc<AtomicBool>,
    pub traffic_subscribed: Arc<AtomicBool>,
    pub blocked_today: Arc<AtomicU64>,
    pub db_path: PathBuf,
}

impl AppState {
    pub fn initialize(db_path: PathBuf) -> AppResult<Self> {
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
            traffic_visible: Arc::new(AtomicBool::new(true)),
            traffic_paused: Arc::new(AtomicBool::new(false)),
            traffic_subscribed: Arc::new(AtomicBool::new(false)),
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
            tun_enabled: settings.tun_mode,
            auto_failover: settings.auto_failover,
            routes,
            subscriptions,
        })
    }

    pub fn local_controller_addr(&self) -> String {
        #[cfg(windows)]
        {
            r"\\.\pipe\opentruth-mihomo".to_string()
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
        set_system_proxy: bool,
        proxy_port: u16,
    ) -> AppResult<MihomoClient> {
        self.stop_local_mihomo().await;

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
        for _ in 0..20 {
            if let Ok(Some(status)) = child.try_wait() {
                let tail = read_log_tail(&log_path);
                return Err(AppError::KernelError {
                    message: format!("mihomo 内核启动后立即退出 ({status}): {tail}"),
                });
            }
            if client.get_connections().await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            let tail = read_log_tail(&log_path);
            return Err(AppError::KernelError {
                message: format!("mihomo 控制管道未就绪 ({controller_addr}): {tail}"),
            });
        }

        let proxy_backup = if set_system_proxy {
            Some(enable_system_proxy(proxy_port)?)
        } else {
            None
        };

        *self.local_mihomo.lock().await = Some(LocalMihomoProcess {
            child,
            runtime_dir,
            proxy_backup,
        });
        *self.mihomo.write().await = Some(client.clone());
        *self.prev_traffic_sample.lock().await = None;
        self.connected.store(true, Ordering::SeqCst);
        Ok(client)
    }

    pub async fn stop_local_mihomo(&self) {
        self.connected.store(false, Ordering::SeqCst);
        *self.mihomo.write().await = None;
        *self.prev_traffic_sample.lock().await = None;
        let proc = self.local_mihomo.lock().await.take();
        drop(proc);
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
}

fn find_mihomo_binary() -> AppResult<PathBuf> {
    let binary_name = if cfg!(windows) { "mihomo.exe" } else { "mihomo" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(binary_name);
            if candidate.exists() {
                return Ok(candidate);
            }
            let resources_candidate = dir.join("resources").join(binary_name);
            if resources_candidate.exists() {
                return Ok(resources_candidate);
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for candidate in [
            cwd.join(binary_name),
            cwd.join("target").join("release").join(binary_name),
            cwd.join("binaries").join(binary_name),
        ] {
            if candidate.exists() {
                return Ok(candidate);
            }
        }
    }
    #[cfg(unix)]
    {
        for sys_path in [
            "/usr/local/bin/mihomo",
            "/usr/bin/mihomo",
            "/opt/homebrew/bin/mihomo",
        ] {
            let p = Path::new(sys_path);
            if p.exists() {
                return Ok(p.to_path_buf());
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(binary_name);
            if candidate.exists() {
                return Ok(candidate);
            }
        }
    }
    Err(AppError::KernelError {
        message: format!(
            "未找到 {binary_name}。请将其放在客户端同级目录或 PATH 中"
        ),
    })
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
    use ot_core::{AppError, AppResult};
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

    pub fn force_disable() {
        let _ = reg_set_value("ProxyEnable", "REG_DWORD", "0");
        notify_wininet_refresh();
    }
}

#[cfg(target_os = "macos")]
mod macos_proxy {
    use super::SystemProxyBackup;
    use ot_core::AppResult;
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

    pub fn force_disable() {
        restore(&SystemProxyBackup::MacOs {
            services: list_services(),
        });
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod linux_proxy {
    use super::SystemProxyBackup;
    use ot_core::AppResult;
    use std::process::Command;

    fn kde_kwrite_bin() -> Option<&'static str> {
        for bin in ["kwriteconfig6", "kwriteconfig5"] {
            if Command::new(bin).arg("--version").output().is_ok() {
                return Some(bin);
            }
        }
        None
    }

    fn query_gnome_mode() -> Option<String> {
        let out = Command::new("gsettings")
            .args(["get", "org.gnome.system.proxy", "mode"])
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

    pub fn enable(port: u16) -> AppResult<SystemProxyBackup> {
        let prev_gnome_mode = query_gnome_mode();
        let port_str = port.to_string();

        for args in [
            vec!["set", "org.gnome.system.proxy", "mode", "manual"],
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
            ] {
                let _ = Command::new(kw).args(args).status();
            }
        }

        Ok(SystemProxyBackup::Linux { prev_gnome_mode })
    }

    pub fn restore(backup: &SystemProxyBackup) {
        let target_mode = match backup {
            SystemProxyBackup::Linux {
                prev_gnome_mode: Some(mode),
            } if mode != "manual" => mode.as_str(),
            _ => "none",
        };
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", target_mode])
            .status();
        if let Some(kw) = kde_kwrite_bin() {
            let _ = Command::new(kw)
                .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"])
                .status();
        }
    }

    pub fn force_disable() {
        restore(&SystemProxyBackup::Linux {
            prev_gnome_mode: None,
        });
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

pub fn force_disable_system_proxy() {
    #[cfg(windows)]
    {
        win_proxy::force_disable();
    }
    #[cfg(target_os = "macos")]
    {
        macos_proxy::force_disable();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_proxy::force_disable();
    }
}
