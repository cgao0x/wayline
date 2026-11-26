use std::collections::VecDeque;
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "linux"))]
use std::process::Command;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::{broadcast, Mutex};

use ot_ipc_proto::{
    CoreExitedEvent, CoreReloadParams, CoreReloadResult, CoreStartParams, CoreStartResult,
    CoreStatusResult, CoreStopParams, CoreStopResult, DaemonCommand, HeartbeatParams,
    HeartbeatResult, RestoreNetworkResult, RpcErrorObject, RpcNotification, RpcRequest,
    RpcResponse, EVENT_CORE_EXITED, RPC_ERR_INTERNAL,
};

use crate::snapshot::{apply_system_proxy, capture_snapshot, restore_from_snapshot};

const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(8);
const CRASH_WINDOW: Duration = Duration::from_secs(60);
const MAX_CRASHES_IN_WINDOW: usize = 3;

/// Explicit Watchdog state machine matching Section 3.4 of the design spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonState {
    Idle,
    SnapshotAndStart,
    Running,
    CoreCrashRecovery,
    HeartbeatLost,
    GracefulStopping,
    EmergencyRollback,
}

struct WatchdogInner {
    state: DaemonState,
    started_at: Instant,
    core_child: Option<Child>,
    core_pid: Option<u32>,
    core_started_at: Option<i64>,
    last_start_params: Option<CoreStartParams>,
    last_heartbeat_at: Option<Instant>,
    ui_pid: Option<u32>,
    keepalive_on_exit: bool,
    crash_timestamps: VecDeque<Instant>,
    runtime_config_path: PathBuf,
    snapshot_path: PathBuf,
    mihomo_bin: PathBuf,
}

/// Thread-safe Watchdog controller managing the `mihomo` sidecar lifecycle,
/// crash recovery, heartbeat Mode A/B monitoring, and atomic network rollback.
#[derive(Clone)]
pub struct WatchdogController {
    inner: Arc<Mutex<WatchdogInner>>,
    notify_tx: broadcast::Sender<RpcNotification>,
}

impl WatchdogController {
    pub fn new(mihomo_bin: PathBuf, runtime_config_path: PathBuf, snapshot_path: PathBuf) -> Self {
        let (notify_tx, _) = broadcast::channel(64);
        Self {
            inner: Arc::new(Mutex::new(WatchdogInner {
                state: DaemonState::Idle,
                started_at: Instant::now(),
                core_child: None,
                core_pid: None,
                core_started_at: None,
                last_start_params: None,
                last_heartbeat_at: None,
                ui_pid: None,
                keepalive_on_exit: false,
                crash_timestamps: VecDeque::new(),
                runtime_config_path,
                snapshot_path,
                mihomo_bin,
            })),
            notify_tx,
        }
    }

    #[allow(dead_code)]
    pub fn subscribe_notifications(&self) -> broadcast::Receiver<RpcNotification> {
        self.notify_tx.subscribe()
    }

    /// Boot-Time Stale Check: if `net_snapshot.json` survived a power loss or
    /// SIGKILL, restore system network settings unconditionally before entering `Idle`.
    pub async fn boot_time_stale_check(&self) {
        let snap_path = {
            let guard = self.inner.lock().await;
            guard.snapshot_path.clone()
        };
        if snap_path.exists() {
            tracing::warn!(
                "found stale network snapshot at {}, executing boot-time restore",
                snap_path.display()
            );
            if let Err(err) = restore_from_snapshot(&snap_path) {
                tracing::error!("boot-time snapshot restore failed: {err}");
            }
        }
    }

    #[allow(dead_code)]
    pub async fn current_state(&self) -> DaemonState {
        self.inner.lock().await.state
    }

    /// Dispatch one narrowed `DaemonCommand` and produce a JSON-RPC 2.0 response.
    pub async fn handle_request(&self, req: RpcRequest<serde_json::Value>) -> RpcResponse {
        let cmd = match ot_ipc_proto::parse_daemon_command(&req) {
            Ok(c) => c,
            Err(err) => {
                return RpcResponse {
                    jsonrpc: ot_ipc_proto::JSONRPC_VERSION.to_string(),
                    id: req.id,
                    result: None,
                    error: Some(err),
                };
            }
        };

        let res: Result<serde_json::Value, RpcErrorObject> = match cmd {
            DaemonCommand::Heartbeat(p) => self
                .on_heartbeat(p)
                .await
                .map(|r| serde_json::to_value(r).unwrap_or_default()),
            DaemonCommand::CoreStart(p) => self
                .on_core_start(p)
                .await
                .map(|r| serde_json::to_value(r).unwrap_or_default()),
            DaemonCommand::CoreReload(p) => self
                .on_core_reload(p)
                .await
                .map(|r| serde_json::to_value(r).unwrap_or_default()),
            DaemonCommand::CoreStop(p) => self
                .on_core_stop(p)
                .await
                .map(|r| serde_json::to_value(r).unwrap_or_default()),
            DaemonCommand::CoreStatus(_) => self
                .on_core_status()
                .await
                .map(|r| serde_json::to_value(r).unwrap_or_default()),
            DaemonCommand::RestoreNetwork(_) => self
                .on_restore_network()
                .await
                .map(|r| serde_json::to_value(r).unwrap_or_default()),
        };

        match res {
            Ok(val) => RpcResponse::ok(req.id, val),
            Err(err) => RpcResponse {
                jsonrpc: ot_ipc_proto::JSONRPC_VERSION.to_string(),
                id: req.id,
                result: None,
                error: Some(err),
            },
        }
    }

    async fn on_heartbeat(&self, p: HeartbeatParams) -> Result<HeartbeatResult, RpcErrorObject> {
        let mut guard = self.inner.lock().await;
        guard.ui_pid = Some(p.ui_pid);
        guard.keepalive_on_exit = p.keepalive_on_exit;
        guard.last_heartbeat_at = Some(Instant::now());

        Ok(HeartbeatResult {
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: guard.started_at.elapsed().as_secs(),
        })
    }

    async fn on_core_start(&self, p: CoreStartParams) -> Result<CoreStartResult, RpcErrorObject> {
        let mut guard = self.inner.lock().await;
        if guard.core_child.is_some() {
            Self::stop_child_locked(&mut guard).await;
        }

        guard.state = DaemonState::SnapshotAndStart;
        if let Err(err) = capture_snapshot(&guard.snapshot_path) {
            tracing::warn!("snapshot capture warning: {err}");
        }

        if let Some(parent) = guard.runtime_config_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        #[cfg(unix)]
        if !p.controller_addr.starts_with(r"\\.\pipe\") {
            use std::os::unix::fs::PermissionsExt;
            let ctl_path = Path::new(&p.controller_addr);
            if let Some(parent) = ctl_path.parent() {
                let _ = std::fs::create_dir_all(parent);
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
            }
            if ctl_path.exists() {
                let _ = std::fs::remove_file(ctl_path);
            }
        }
        if let Err(err) = tokio::fs::write(&guard.runtime_config_path, p.runtime_yaml.as_bytes()).await
        {
            guard.state = DaemonState::EmergencyRollback;
            let _ = restore_from_snapshot(&guard.snapshot_path);
            guard.state = DaemonState::Idle;
            return Err(internal_err(format!(
                "failed to write mihomo runtime config: {err}"
            )));
        }

        let log_path = mihomo_log_path(&guard.runtime_config_path);
        match spawn_mihomo_process(&guard.mihomo_bin, &guard.runtime_config_path) {
            Ok(mut child) => {
                // Verify mihomo survives initial startup and wait for its controller UDS.
                for _ in 0..50 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            let tail = read_mihomo_log_tail(&log_path);
                            guard.state = DaemonState::EmergencyRollback;
                            let _ = restore_from_snapshot(&guard.snapshot_path);
                            guard.state = DaemonState::Idle;
                            return Err(internal_err(format!(
                                "mihomo core exited immediately after start ({status}): {tail}"
                            )));
                        }
                        Err(err) => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            guard.state = DaemonState::EmergencyRollback;
                            let _ = restore_from_snapshot(&guard.snapshot_path);
                            guard.state = DaemonState::Idle;
                            return Err(internal_err(format!(
                                "failed to probe mihomo child liveness: {err}"
                            )));
                        }
                        Ok(None) => {
                            #[cfg(unix)]
                            if !p.controller_addr.starts_with(r"\\.\pipe\") {
                                if Path::new(&p.controller_addr).exists() {
                                    break;
                                }
                            } else {
                                break;
                            }
                            #[cfg(not(unix))]
                            break;
                        }
                    }
                }

                #[cfg(unix)]
                if !p.controller_addr.starts_with(r"\\.\pipe\") {
                    use std::os::unix::fs::PermissionsExt;
                    let ctl_path = Path::new(&p.controller_addr);
                    if ctl_path.exists() {
                        let _ = std::fs::set_permissions(
                            ctl_path,
                            std::fs::Permissions::from_mode(0o666),
                        );
                    }
                }

                let pid = child.id().unwrap_or(0);
                let now = unix_now_secs();
                if p.set_system_proxy {
                    apply_system_proxy(p.system_proxy_port);
                }
                guard.core_child = Some(child);
                guard.core_pid = Some(pid);
                guard.core_started_at = Some(now);
                guard.last_start_params = Some(p.clone());
                guard.last_heartbeat_at = Some(Instant::now());
                guard.state = DaemonState::Running;
                Ok(CoreStartResult {
                    core_pid: pid,
                    tun_iface: if p.enable_tun {
                        Some(default_tun_name())
                    } else {
                        None
                    },
                    started_at: now,
                })
            }
            Err(err) => {
                guard.state = DaemonState::EmergencyRollback;
                let _ = restore_from_snapshot(&guard.snapshot_path);
                guard.state = DaemonState::Idle;
                Err(internal_err(format!("failed to start mihomo core: {err}")))
            }
        }
    }

    async fn on_core_reload(&self, p: CoreReloadParams) -> Result<CoreReloadResult, RpcErrorObject> {
        let (cfg_path, controller_addr, controller_secret, core_pid) = {
            let guard = self.inner.lock().await;
            if guard.state != DaemonState::Running || guard.core_child.is_none() {
                return Err(internal_err("mihomo core is not running".to_string()));
            }
            let Some(prev) = guard.last_start_params.as_ref() else {
                return Err(internal_err(
                    "missing start parameters for active mihomo core".to_string(),
                ));
            };
            (
                guard.runtime_config_path.clone(),
                prev.controller_addr.clone(),
                prev.controller_secret.clone(),
                guard.core_pid.unwrap_or(0),
            )
        };

        tokio::fs::write(&cfg_path, p.runtime_yaml.as_bytes())
            .await
            .map_err(|e| internal_err(format!("failed to write reloaded yaml: {e}")))?;
        let persisted_yaml = tokio::fs::read_to_string(&cfg_path)
            .await
            .map_err(|e| internal_err(format!("failed to read back reloaded yaml: {e}")))?;

        reload_mihomo_over_controller(&controller_addr, &controller_secret, &persisted_yaml)
            .await
            .map_err(internal_err)?;

        let mut guard = self.inner.lock().await;
        if let Some(prev) = &mut guard.last_start_params {
            prev.runtime_yaml = persisted_yaml;
        }
        Ok(CoreReloadResult {
            reloaded: true,
            core_pid: guard.core_pid.unwrap_or(core_pid),
        })
    }

    async fn on_core_stop(&self, p: CoreStopParams) -> Result<CoreStopResult, RpcErrorObject> {
        let mut guard = self.inner.lock().await;
        guard.state = DaemonState::GracefulStopping;
        Self::stop_child_locked(&mut guard).await;

        let network_restored = if p.restore_network {
            restore_from_snapshot(&guard.snapshot_path).unwrap_or(false)
        } else {
            false
        };
        guard.state = DaemonState::Idle;
        Ok(CoreStopResult {
            stopped: true,
            network_restored,
        })
    }

    async fn on_core_status(&self) -> Result<CoreStatusResult, RpcErrorObject> {
        let guard = self.inner.lock().await;
        let running = guard.state == DaemonState::Running && guard.core_child.is_some();
        Ok(CoreStatusResult {
            running,
            core_pid: guard.core_pid,
            tun_iface: guard
                .last_start_params
                .as_ref()
                .filter(|p| p.enable_tun)
                .map(|_| default_tun_name()),
            started_at: guard.core_started_at,
            uptime_secs: guard.started_at.elapsed().as_secs(),
            keepalive_on_exit: guard.keepalive_on_exit,
        })
    }

    async fn on_restore_network(&self) -> Result<RestoreNetworkResult, RpcErrorObject> {
        let mut guard = self.inner.lock().await;
        guard.state = DaemonState::EmergencyRollback;
        Self::stop_child_locked(&mut guard).await;
        let found = restore_from_snapshot(&guard.snapshot_path)
            .map_err(|e| internal_err(format!("network restore failed: {e}")))?;
        guard.state = DaemonState::Idle;
        Ok(RestoreNetworkResult {
            restored: true,
            snapshot_found: found,
        })
    }

    /// Perform full emergency rollback (e.g. on SIGTERM or Mode A heartbeat loss).
    pub async fn emergency_rollback(&self, reason: &str) {
        let mut guard = self.inner.lock().await;
        if guard.state == DaemonState::Idle && !guard.snapshot_path.exists() {
            return;
        }
        tracing::warn!("Watchdog entering EmergencyRollback: {reason}");
        guard.state = DaemonState::EmergencyRollback;
        Self::stop_child_locked(&mut guard).await;
        if let Err(err) = restore_from_snapshot(&guard.snapshot_path) {
            tracing::error!("emergency snapshot restore failed: {err}");
        }
        guard.state = DaemonState::Idle;
    }

    /// Background 1s supervisor tick handling:
    /// 1. Unexpected `mihomo` exit (`CoreCrashRecovery` max 3 crashes in 60s -> `EmergencyRollback`)
    /// 2. UI heartbeat loss > 8s (`Mode A` -> `HeartbeatLost` -> `EmergencyRollback`; `Mode B` -> keepalive)
    pub async fn run_supervisor_tick(&self) {
        let mut should_rollback_reason: Option<String> = None;

        {
            let mut guard = self.inner.lock().await;
            if guard.state != DaemonState::Running {
                return;
            }

            // 1. Check child liveness
            let exited_code: Option<Option<i32>> = match &mut guard.core_child {
                Some(child) => match child.try_wait() {
                    Ok(Some(status)) => Some(status.code()),
                    Ok(None) => None,
                    Err(e) => {
                        tracing::error!("child try_wait failed: {e}");
                        Some(None)
                    }
                },
                None => None,
            };

            if let Some(exit_code) = exited_code {
                guard.core_child = None;
                guard.core_pid = None;
                guard.state = DaemonState::CoreCrashRecovery;

                let now = Instant::now();
                guard.crash_timestamps.push_back(now);
                while let Some(&front) = guard.crash_timestamps.front() {
                    if now.duration_since(front) > CRASH_WINDOW {
                        guard.crash_timestamps.pop_front();
                    } else {
                        break;
                    }
                }

                let attempt = guard.crash_timestamps.len() as u32;
                if guard.crash_timestamps.len() >= MAX_CRASHES_IN_WINDOW {
                    let _ = self.notify_tx.send(RpcNotification::new(
                        EVENT_CORE_EXITED,
                        serde_json::to_value(CoreExitedEvent {
                            exit_code,
                            restarting: false,
                            attempt,
                        })
                        .unwrap_or_default(),
                    ));
                    should_rollback_reason = Some(format!(
                        "mihomo crashed {attempt} times within {}s",
                        CRASH_WINDOW.as_secs()
                    ));
                } else {
                    let _ = self.notify_tx.send(RpcNotification::new(
                        EVENT_CORE_EXITED,
                        serde_json::to_value(CoreExitedEvent {
                            exit_code,
                            restarting: true,
                            attempt,
                        })
                        .unwrap_or_default(),
                    ));
                    match spawn_mihomo_process(&guard.mihomo_bin, &guard.runtime_config_path) {
                        Ok(child) => {
                            guard.core_pid = child.id();
                            guard.core_child = Some(child);
                            guard.state = DaemonState::Running;
                            tracing::warn!("restarted mihomo core (attempt {attempt})");
                        }
                        Err(err) => {
                            should_rollback_reason =
                                Some(format!("core restart failed on attempt {attempt}: {err}"));
                        }
                    }
                }
            }

            // 2. Check UI heartbeat (Mode A vs Mode B)
            if should_rollback_reason.is_none() && !guard.keepalive_on_exit {
                if let Some(last_hb) = guard.last_heartbeat_at {
                    if last_hb.elapsed() > HEARTBEAT_TIMEOUT {
                        let pid_alive = guard.ui_pid.is_some_and(is_pid_alive);
                        if !pid_alive {
                            guard.state = DaemonState::HeartbeatLost;
                            should_rollback_reason =
                                Some("UI heartbeat lost > 8s and UI process is dead (Mode A)".to_string());
                        }
                    }
                }
            }
        }

        if let Some(reason) = should_rollback_reason {
            self.emergency_rollback(&reason).await;
        }
    }

    async fn stop_child_locked(guard: &mut WatchdogInner) {
        if let Some(mut child) = guard.core_child.take() {
            #[cfg(unix)]
            let exited_gracefully = if let Some(pid) = child.id() {
                let _ = std::process::Command::new("kill")
                    .args(["-TERM", &pid.to_string()])
                    .status();
                tokio::time::timeout(Duration::from_secs(2), child.wait())
                    .await
                    .is_ok()
            } else {
                false
            };
            #[cfg(not(unix))]
            let exited_gracefully = false;

            if !exited_gracefully {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
        #[cfg(unix)]
        if let Some(prev) = guard.last_start_params.as_ref() {
            if !prev.controller_addr.starts_with(r"\\.\pipe\") {
                let _ = std::fs::remove_file(&prev.controller_addr);
            }
        }
        guard.core_pid = None;
        guard.core_started_at = None;
    }
}

fn mihomo_log_path(cfg_path: &Path) -> PathBuf {
    cfg_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("mihomo.log")
}

fn read_mihomo_log_tail(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().rev().take(8).collect();
            let ordered: Vec<&str> = lines.into_iter().rev().collect();
            ordered.join(" | ")
        }
        Err(_) => "no log output".to_string(),
    }
}

fn spawn_mihomo_process(bin: &Path, cfg_path: &Path) -> std::io::Result<Child> {
    let runtime_dir = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let _ = std::fs::create_dir_all(runtime_dir);
    let log_path = mihomo_log_path(cfg_path);

    let mut cmd = TokioCommand::new(bin);
    cmd.arg("-d")
        .arg(runtime_dir)
        .arg("-f")
        .arg(cfg_path)
        .stdin(Stdio::null())
        .kill_on_drop(true);

    if let Ok(log_file) = std::fs::File::create(&log_path) {
        if let Ok(err_file) = log_file.try_clone() {
            cmd.stdout(Stdio::from(log_file)).stderr(Stdio::from(err_file));
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
    } else {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn()
}

fn default_tun_name() -> String {
    #[cfg(target_os = "macos")]
    {
        "utun4".to_string()
    }
    #[cfg(windows)]
    {
        "OpenTruth-TUN".to_string()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "ot-tun0".to_string()
    }
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        Command::new("tasklist")
            .args(["/FI", &filter, "/NH"])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
    }
}

fn internal_err(msg: String) -> RpcErrorObject {
    RpcErrorObject {
        code: RPC_ERR_INTERNAL,
        message: msg,
        data: None,
    }
}

trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

async fn connect_controller_stream(addr: &str) -> Result<Box<dyn AsyncIo>, String> {
    #[cfg(unix)]
    {
        let stream = tokio::net::UnixStream::connect(addr)
            .await
            .map_err(|e| format!("failed to connect mihomo UDS {addr}: {e}"))?;
        Ok(Box::new(stream))
    }
    #[cfg(windows)]
    {
        const ERROR_PIPE_BUSY: i32 = 231;
        let mut last_err = None;
        for _ in 0..80 {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(addr) {
                Ok(pipe) => return Ok(Box::new(pipe)),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => {
                    return Err(format!("failed to connect mihomo Named Pipe {addr}: {e}"));
                }
            }
        }
        let e = last_err.unwrap_or_else(|| std::io::Error::from_raw_os_error(ERROR_PIPE_BUSY));
        Err(format!("failed to connect mihomo Named Pipe {addr} (busy timeout): {e}"))
    }
}

async fn reload_mihomo_over_controller(
    controller_addr: &str,
    controller_secret: &str,
    yaml_payload: &str,
) -> Result<(), String> {
    let body = serde_json::to_vec(&serde_json::json!({
        "path": "",
        "payload": yaml_payload,
    }))
    .map_err(|e| format!("failed to serialize reload payload: {e}"))?;

    let fut = async {
        let mut stream = connect_controller_stream(controller_addr).await?;
        let header = format!(
            "PUT /configs?force=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {controller_secret}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream
            .write_all(header.as_bytes())
            .await
            .map_err(|e| format!("mihomo reload header write failed: {e}"))?;
        stream
            .write_all(&body)
            .await
            .map_err(|e| format!("mihomo reload body write failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("mihomo reload flush failed: {e}"))?;

        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("mihomo reload response read failed: {e}"))?;

        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from mihomo controller".to_string())?;
        let head = String::from_utf8_lossy(&raw[..sep]);
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| "missing HTTP status from mihomo controller".to_string())?;
        if !(200..300).contains(&status) {
            let detail = String::from_utf8_lossy(&raw[sep + 4..]);
            return Err(format!("mihomo reload returned HTTP {status}: {detail}"));
        }
        Ok(())
    };

    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| "mihomo controller reload timed out after 10s".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reload_fails_when_core_is_not_running() {
        let tmp = std::env::temp_dir().join("ot-daemon-test-watchdog");
        let wd = WatchdogController::new(
            PathBuf::from("mihomo"),
            tmp.join("runtime.yaml"),
            tmp.join("snapshot.json"),
        );
        assert_eq!(wd.current_state().await, DaemonState::Idle);
        let _rx = wd.subscribe_notifications();
        let res = wd
            .on_core_reload(CoreReloadParams {
                runtime_yaml: "mixed-port: 17897\n".to_string(),
            })
            .await;
        assert!(res.is_err());
    }
}
