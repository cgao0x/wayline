use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;

use ot_core::{AppError, AppResult, BusEvent, EventBus};
use ot_ipc_proto::{
    read_frame, write_frame, CoreExitedEvent, CoreReloadParams, CoreReloadResult, CoreStartParams,
    CoreStartResult, CoreStatusParams, CoreStatusResult, CoreStopParams, CoreStopResult,
    FailoverTriggeredEvent, HeartbeatParams, HeartbeatResult, RestoreNetworkParams,
    RestoreNetworkResult, RpcNotification, RpcRequest, RpcResponse, EVENT_CORE_EXITED,
    EVENT_FAILOVER_TRIGGERED, METHOD_CORE_RELOAD, METHOD_CORE_START, METHOD_CORE_STATUS,
    METHOD_CORE_STOP, METHOD_DAEMON_HEARTBEAT, METHOD_SYSTEM_RESTORE_NETWORK,
};

/// Default privileged daemon IPC socket / pipe path per OS.
pub fn default_daemon_endpoint() -> String {
    #[cfg(windows)]
    {
        r"\\.\pipe\opentruth-daemon-v1".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "/var/run/opentruth/daemon.sock".to_string()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "/run/opentruth/daemon.sock".to_string()
    }
}

/// Controls Mode A (`keepalive_on_exit = false`) vs Mode B (`keepalive_on_exit = true`)
/// for the background 2000ms heartbeat loop.
#[derive(Debug, Clone)]
pub struct HeartbeatController {
    keepalive_on_exit: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
}

impl HeartbeatController {
    pub fn new(keepalive_on_exit: bool) -> Self {
        Self {
            keepalive_on_exit: Arc::new(AtomicBool::new(keepalive_on_exit)),
            stopped: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Dynamically switch between Mode A (rollback on UI exit) and Mode B (tray keepalive).
    pub fn set_keepalive_on_exit(&self, enabled: bool) {
        self.keepalive_on_exit.store(enabled, Ordering::SeqCst);
    }

    pub fn keepalive_on_exit(&self) -> bool {
        self.keepalive_on_exit.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

/// Async JSON-RPC 2.0 client communicating with `ot-daemon` over length-prefixed UDS/NamedPipe.
#[derive(Clone)]
pub struct DaemonClient {
    endpoint: String,
    next_id: Arc<AtomicU64>,
    event_bus: Option<EventBus>,
    request_lock: Arc<Mutex<()>>,
}

impl DaemonClient {
    pub fn new(endpoint: impl Into<String>, event_bus: Option<EventBus>) -> Self {
        Self {
            endpoint: endpoint.into(),
            next_id: Arc::new(AtomicU64::new(1)),
            event_bus,
            request_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    async fn open_stream(&self) -> AppResult<Box<dyn AsyncIoStream>> {
        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(&self.endpoint)
                .await
                .map_err(|e| AppError::DaemonUnavailable {
                    reason: format!("failed to connect daemon UDS {}: {e}", self.endpoint),
                })?;
            Ok(Box::new(stream))
        }
        #[cfg(windows)]
        {
            const ERROR_PIPE_BUSY: i32 = 231;
            let mut last_err = None;
            for _ in 0..80 {
                match tokio::net::windows::named_pipe::ClientOptions::new().open(&self.endpoint) {
                    Ok(pipe) => return Ok(Box::new(pipe)),
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                        last_err = Some(e);
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(e) => {
                        return Err(AppError::DaemonUnavailable {
                            reason: format!(
                                "failed to connect daemon Named Pipe {}: {e}",
                                self.endpoint
                            ),
                        });
                    }
                }
            }
            let e = last_err.unwrap_or_else(|| std::io::Error::from_raw_os_error(ERROR_PIPE_BUSY));
            Err(AppError::DaemonUnavailable {
                reason: format!(
                    "failed to connect daemon Named Pipe {} (busy timeout): {e}",
                    self.endpoint
                ),
            })
        }
    }

    async fn call<P: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: P,
    ) -> AppResult<R> {
        let _guard = self.request_lock.lock().await;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = RpcRequest::new(id, method, params);
        let mut stream = self.open_stream().await?;

        write_frame(&mut stream, &req)
            .await
            .map_err(|e| AppError::DaemonUnavailable {
                reason: format!("IPC write failed for {method}: {e}"),
            })?;

        loop {
            let value: serde_json::Value =
                read_frame(&mut stream)
                    .await
                    .map_err(|e| AppError::DaemonUnavailable {
                        reason: format!("IPC read failed for {method}: {e}"),
                    })?;

            // Handle interleaved server-push notifications before the RPC response.
            if value.get("id").is_none() && value.get("method").is_some() {
                if let Ok(notif) = serde_json::from_value::<RpcNotification>(value) {
                    self.dispatch_notification(notif);
                }
                continue;
            }

            let resp: RpcResponse<R> =
                serde_json::from_value(value).map_err(|e| AppError::DaemonUnavailable {
                    reason: format!("invalid JSON-RPC response for {method}: {e}"),
                })?;

            if let Some(err) = resp.error {
                return Err(AppError::DaemonUnavailable {
                    reason: format!("daemon error ({}): {}", err.code, err.message),
                });
            }

            return resp.result.ok_or_else(|| AppError::DaemonUnavailable {
                reason: format!("daemon response for {method} omitted result"),
            });
        }
    }

    fn dispatch_notification(&self, notif: RpcNotification) {
        let Some(bus) = &self.event_bus else {
            return;
        };
        match notif.method.as_str() {
            EVENT_CORE_EXITED => {
                if let Ok(ev) = serde_json::from_value::<CoreExitedEvent>(notif.params) {
                    bus.publish(BusEvent::DaemonCoreExited {
                        exit_code: ev.exit_code,
                        restarting: ev.restarting,
                        attempt: ev.attempt,
                    });
                }
            }
            EVENT_FAILOVER_TRIGGERED => {
                if let Ok(ev) = serde_json::from_value::<FailoverTriggeredEvent>(notif.params) {
                    bus.publish(BusEvent::DaemonFailover {
                        group: ev.group,
                        from: ev.from,
                        to: ev.to,
                    });
                }
            }
            _ => {}
        }
    }

    pub async fn heartbeat(&self, keepalive_on_exit: bool) -> AppResult<HeartbeatResult> {
        self.call(
            METHOD_DAEMON_HEARTBEAT,
            HeartbeatParams {
                ui_pid: std::process::id(),
                keepalive_on_exit,
            },
        )
        .await
    }

    pub async fn core_start(&self, params: CoreStartParams) -> AppResult<CoreStartResult> {
        self.call(METHOD_CORE_START, params).await
    }

    pub async fn core_reload(&self, runtime_yaml: String) -> AppResult<CoreReloadResult> {
        self.call(METHOD_CORE_RELOAD, CoreReloadParams { runtime_yaml })
            .await
    }

    pub async fn core_stop(&self, restore_network: bool) -> AppResult<CoreStopResult> {
        self.call(METHOD_CORE_STOP, CoreStopParams { restore_network })
            .await
    }

    pub async fn core_status(&self) -> AppResult<CoreStatusResult> {
        self.call(METHOD_CORE_STATUS, CoreStatusParams {}).await
    }

    pub async fn system_restore_network(&self) -> AppResult<RestoreNetworkResult> {
        self.call(METHOD_SYSTEM_RESTORE_NETWORK, RestoreNetworkParams {})
            .await
    }

    /// Spawn the 2000ms heartbeat keepalive task (Mode A or Mode B).
    pub fn spawn_heartbeat_loop(
        &self,
        controller: HeartbeatController,
    ) -> (JoinHandle<()>, mpsc::Receiver<String>) {
        let client = self.clone();
        let (warn_tx, warn_rx) = mpsc::channel(16);
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(2000));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if controller.stopped.load(Ordering::SeqCst) {
                    break;
                }
                let keepalive = controller.keepalive_on_exit();
                if let Err(err) = client.heartbeat(keepalive).await {
                    tracing::debug!("daemon heartbeat missed: {err}");
                    let _ = warn_tx.try_send(err.to_string());
                }
            }
        });
        (handle, warn_rx)
    }
}

trait AsyncIoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIoStream for T {}
