//! Minimal IPC wire framing and narrowed JSON-RPC 2.0 protocol types
//! shared between the unprivileged `ot-net` client and the privileged `ot-daemon`.
//!
//! Security boundary: this crate intentionally avoids database, SSH, AI, or HTTP
//! dependencies so the privileged `ot-daemon` retains a minimal Trusted Computing Base.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// JSON-RPC version string required by all protocol envelopes.
pub const JSONRPC_VERSION: &str = "2.0";

/// Hard upper bound for a single IPC frame payload (4 MiB) to prevent memory exhaustion.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

// Narrowed JSON-RPC method names exposed by `ot-daemon`.
pub const METHOD_DAEMON_HEARTBEAT: &str = "daemon.heartbeat";
pub const METHOD_CORE_START: &str = "core.start";
pub const METHOD_CORE_RELOAD: &str = "core.reload";
pub const METHOD_CORE_STOP: &str = "core.stop";
pub const METHOD_CORE_STATUS: &str = "core.status";
pub const METHOD_SYSTEM_RESTORE_NETWORK: &str = "system.restore_network";

// Server-push notification methods emitted by `ot-daemon`.
pub const EVENT_CORE_EXITED: &str = "event.core_exited";
pub const EVENT_FAILOVER_TRIGGERED: &str = "event.failover_triggered";

// Standard JSON-RPC 2.0 error codes.
pub const RPC_ERR_PARSE: i32 = -32700;
pub const RPC_ERR_INVALID_REQUEST: i32 = -32600;
pub const RPC_ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const RPC_ERR_INVALID_PARAMS: i32 = -32602;
pub const RPC_ERR_INTERNAL: i32 = -32603;

/// Framing and serialization errors for IPC transport.
#[derive(Debug, Error)]
pub enum IpcCodecError {
    #[error("IPC frame size {size} bytes exceeds maximum allowed {max} bytes")]
    FrameTooLarge { size: usize, max: usize },

    #[error("IPC frame truncated: declared {declared} bytes, got {actual} bytes")]
    TruncatedFrame { declared: usize, actual: usize },

    #[error("IPC frame header is missing or shorter than 4 bytes")]
    InvalidHeader,

    #[error("IPC stream closed unexpectedly")]
    UnexpectedEof,

    #[error("IPC payload is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("IPC I/O failure: {0}")]
    Io(#[from] std::io::Error),
}

/// Encode a serializable message into `[4-byte BE u32 length][UTF-8 JSON payload]`.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, IpcCodecError> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcCodecError::FrameTooLarge {
            size: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }

    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcCodecError::FrameTooLarge {
        size: payload.len(),
        max: MAX_FRAME_BYTES,
    })?;

    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decode a complete `[4-byte BE u32 length][UTF-8 JSON payload]` buffer.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, IpcCodecError> {
    if frame.len() < 4 {
        return Err(IpcCodecError::InvalidHeader);
    }

    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&frame[..4]);
    let declared_len = u32::from_be_bytes(len_buf) as usize;

    if declared_len > MAX_FRAME_BYTES {
        return Err(IpcCodecError::FrameTooLarge {
            size: declared_len,
            max: MAX_FRAME_BYTES,
        });
    }

    let body = &frame[4..];
    if body.len() != declared_len {
        return Err(IpcCodecError::TruncatedFrame {
            declared: declared_len,
            actual: body.len(),
        });
    }

    Ok(serde_json::from_slice(body)?)
}

/// Read one length-prefixed JSON frame asynchronously from `reader`.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, IpcCodecError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(IpcCodecError::UnexpectedEof);
        }
        Err(err) => return Err(IpcCodecError::Io(err)),
    }

    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(IpcCodecError::FrameTooLarge {
            size: len,
            max: MAX_FRAME_BYTES,
        });
    }

    let mut payload = vec![0u8; len];
    match reader.read_exact(&mut payload).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(IpcCodecError::UnexpectedEof);
        }
        Err(err) => return Err(IpcCodecError::Io(err)),
    }

    Ok(serde_json::from_slice(&payload)?)
}

/// Write one length-prefixed JSON frame asynchronously to `writer` and flush it.
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), IpcCodecError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let frame = encode_frame(msg)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// JSON-RPC 2.0 request/response correlation identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    Num(u64),
    Str(String),
}

impl From<u64> for RpcId {
    fn from(value: u64) -> Self {
        Self::Num(value)
    }
}

impl From<String> for RpcId {
    fn from(value: String) -> Self {
        Self::Str(value)
    }
}

impl From<&str> for RpcId {
    fn from(value: &str) -> Self {
        Self::Str(value.to_string())
    }
}

/// JSON-RPC 2.0 error payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcErrorObject {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// Generic JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcRequest<P = serde_json::Value> {
    pub jsonrpc: String,
    pub id: RpcId,
    pub method: String,
    pub params: P,
}

impl<P> RpcRequest<P> {
    /// Construct a JSON-RPC 2.0 request with `"jsonrpc": "2.0"`.
    pub fn new(id: impl Into<RpcId>, method: impl Into<String>, params: P) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: id.into(),
            method: method.into(),
            params,
        }
    }
}

/// Generic JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcResponse<R = serde_json::Value> {
    pub jsonrpc: String,
    pub id: RpcId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<R>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorObject>,
}

impl<R> RpcResponse<R> {
    /// Construct a successful JSON-RPC 2.0 response.
    pub fn ok(id: RpcId, result: R) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Construct a failed JSON-RPC 2.0 response.
    pub fn err(id: RpcId, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(RpcErrorObject {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// Generic JSON-RPC 2.0 server-push notification envelope (no `id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcNotification<P = serde_json::Value> {
    pub jsonrpc: String,
    pub method: String,
    pub params: P,
}

impl<P> RpcNotification<P> {
    /// Construct a JSON-RPC 2.0 notification with `"jsonrpc": "2.0"`.
    pub fn new(method: impl Into<String>, params: P) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            method: method.into(),
            params,
        }
    }
}

// ---------------------------------------------------------------------------
// Narrowed Daemon Control Method Payloads
// ---------------------------------------------------------------------------

/// `daemon.heartbeat` request parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatParams {
    pub ui_pid: u32,
    pub keepalive_on_exit: bool,
}

/// `daemon.heartbeat` response result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResult {
    pub daemon_version: String,
    pub uptime_secs: u64,
}

/// `core.start` request parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStartParams {
    pub runtime_yaml: String,
    pub controller_addr: String,
    pub controller_secret: String,
    pub enable_tun: bool,
    pub set_system_proxy: bool,
    pub system_proxy_port: u16,
}

/// `core.start` response result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStartResult {
    pub core_pid: u32,
    pub tun_iface: Option<String>,
    pub started_at: i64,
}

/// `core.reload` request parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreReloadParams {
    pub runtime_yaml: String,
}

/// `core.reload` response result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreReloadResult {
    pub reloaded: bool,
    pub core_pid: u32,
}

/// `core.stop` request parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStopParams {
    pub restore_network: bool,
}

/// `core.stop` response result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStopResult {
    pub stopped: bool,
    pub network_restored: bool,
}

/// `core.status` request parameters (empty object `{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStatusParams {}

/// `core.status` response result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStatusResult {
    pub running: bool,
    pub core_pid: Option<u32>,
    pub tun_iface: Option<String>,
    pub started_at: Option<i64>,
    pub uptime_secs: u64,
    pub keepalive_on_exit: bool,
}

/// `system.restore_network` request parameters (empty object `{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreNetworkParams {}

/// `system.restore_network` response result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreNetworkResult {
    pub restored: bool,
    pub snapshot_found: bool,
}

// ---------------------------------------------------------------------------
// Daemon -> Client Async Notification Payloads
// ---------------------------------------------------------------------------

/// `event.core_exited` notification payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreExitedEvent {
    pub exit_code: Option<i32>,
    pub restarting: bool,
    pub attempt: u32,
}

/// `event.failover_triggered` notification payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailoverTriggeredEvent {
    pub group: String,
    pub from: String,
    pub to: String,
}

/// Strongly-typed dispatch enum for incoming `ot-daemon` JSON-RPC requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonCommand {
    Heartbeat(HeartbeatParams),
    CoreStart(CoreStartParams),
    CoreReload(CoreReloadParams),
    CoreStop(CoreStopParams),
    CoreStatus(CoreStatusParams),
    RestoreNetwork(RestoreNetworkParams),
}

/// Parse an untyped `RpcRequest<serde_json::Value>` into a narrowed `DaemonCommand`.
pub fn parse_daemon_command(
    req: &RpcRequest<serde_json::Value>,
) -> Result<DaemonCommand, RpcErrorObject> {
    if req.jsonrpc != JSONRPC_VERSION {
        return Err(RpcErrorObject {
            code: RPC_ERR_INVALID_REQUEST,
            message: format!("unsupported jsonrpc version: {}", req.jsonrpc),
            data: None,
        });
    }

    let parse_params = |err: serde_json::Error| RpcErrorObject {
        code: RPC_ERR_INVALID_PARAMS,
        message: format!("invalid params for {}: {err}", req.method),
        data: None,
    };

    match req.method.as_str() {
        METHOD_DAEMON_HEARTBEAT => {
            let p: HeartbeatParams =
                serde_json::from_value(req.params.clone()).map_err(parse_params)?;
            Ok(DaemonCommand::Heartbeat(p))
        }
        METHOD_CORE_START => {
            let p: CoreStartParams =
                serde_json::from_value(req.params.clone()).map_err(parse_params)?;
            Ok(DaemonCommand::CoreStart(p))
        }
        METHOD_CORE_RELOAD => {
            let p: CoreReloadParams =
                serde_json::from_value(req.params.clone()).map_err(parse_params)?;
            Ok(DaemonCommand::CoreReload(p))
        }
        METHOD_CORE_STOP => {
            let p: CoreStopParams =
                serde_json::from_value(req.params.clone()).map_err(parse_params)?;
            Ok(DaemonCommand::CoreStop(p))
        }
        METHOD_CORE_STATUS => {
            let p: CoreStatusParams =
                serde_json::from_value(req.params.clone()).map_err(parse_params)?;
            Ok(DaemonCommand::CoreStatus(p))
        }
        METHOD_SYSTEM_RESTORE_NETWORK => {
            let p: RestoreNetworkParams =
                serde_json::from_value(req.params.clone()).map_err(parse_params)?;
            Ok(DaemonCommand::RestoreNetwork(p))
        }
        other => Err(RpcErrorObject {
            code: RPC_ERR_METHOD_NOT_FOUND,
            message: format!("method not found: {other}"),
            data: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip_core_start() {
        let req = RpcRequest::new(
            102u64,
            METHOD_CORE_START,
            CoreStartParams {
                runtime_yaml: "mixed-port: 7897\n".to_string(),
                controller_addr: "/var/run/opentruth/mihomo.sock".to_string(),
                controller_secret: "secret-256".to_string(),
                enable_tun: true,
                set_system_proxy: false,
                system_proxy_port: 7897,
            },
        );

        let frame = encode_frame(&req).expect("encode_frame must succeed");
        let declared = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        assert_eq!(declared, frame.len() - 4);

        let decoded: RpcRequest<CoreStartParams> =
            decode_frame(&frame).expect("decode_frame must succeed");
        assert_eq!(decoded, req);
    }

    #[test]
    fn rejects_oversized_frame_header() {
        let oversized = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
        let err = decode_frame::<RpcRequest>(&oversized).unwrap_err();
        assert!(matches!(err, IpcCodecError::FrameTooLarge { .. }));
    }

    #[test]
    fn rejects_oversized_encode_payload() {
        let huge = RpcRequest::new(
            1u64,
            METHOD_CORE_RELOAD,
            CoreReloadParams {
                runtime_yaml: "x".repeat(MAX_FRAME_BYTES + 16),
            },
        );
        let err = encode_frame(&huge).unwrap_err();
        assert!(matches!(err, IpcCodecError::FrameTooLarge { .. }));
    }

    #[tokio::test]
    async fn async_read_write_frame_duplex() {
        let (mut writer, mut reader) = tokio::io::duplex(8192);

        let req = RpcRequest::new(
            101u64,
            METHOD_DAEMON_HEARTBEAT,
            HeartbeatParams {
                ui_pid: 48210,
                keepalive_on_exit: false,
            },
        );
        write_frame(&mut writer, &req)
            .await
            .expect("write_frame must succeed");

        let raw: RpcRequest<serde_json::Value> = read_frame(&mut reader)
            .await
            .expect("read_frame must succeed");
        let cmd = parse_daemon_command(&raw).expect("parse_daemon_command must succeed");
        assert_eq!(
            cmd,
            DaemonCommand::Heartbeat(HeartbeatParams {
                ui_pid: 48210,
                keepalive_on_exit: false,
            })
        );

        let notif = RpcNotification::new(
            EVENT_FAILOVER_TRIGGERED,
            FailoverTriggeredEvent {
                group: "Tokyo-Edge-01-Dual".to_string(),
                from: "primary".to_string(),
                to: "fallback".to_string(),
            },
        );
        write_frame(&mut writer, &notif)
            .await
            .expect("write notification must succeed");
        let got_notif: RpcNotification<FailoverTriggeredEvent> = read_frame(&mut reader)
            .await
            .expect("read notification must succeed");
        assert_eq!(got_notif, notif);
    }

    #[test]
    fn rejects_unknown_daemon_method() {
        let raw = RpcRequest::new(999u64, "shell.exec", serde_json::json!({ "cmd": "id" }));
        let err = parse_daemon_command(&raw).unwrap_err();
        assert_eq!(err.code, RPC_ERR_METHOD_NOT_FOUND);
    }
}
