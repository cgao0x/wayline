use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use russh::ChannelMsg;
use tokio::sync::{mpsc, Mutex, RwLock};
use uuid::Uuid;

use wl_core::{AppError, AppResult, Database};
use wl_sync::SecretStore;

use crate::pool::SshPool;

/// Fixed 16 KB ANSI-stripped ring buffer capacity per PTY session.
pub const RING_BUFFER_CAP_BYTES: usize = 16 * 1024;

/// Bounded 16 KB FIFO ring buffer storing clean UTF-8 terminal lines without ANSI CSI/OSC sequences.
#[derive(Debug, Clone)]
pub struct RingBuffer {
    buf: VecDeque<u8>,
    capacity: usize,
}

impl Default for RingBuffer {
    fn default() -> Self {
        Self::new(RING_BUFFER_CAP_BYTES)
    }
}

impl RingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(capacity),
            capacity: capacity.max(256),
        }
    }

    /// Strip ANSI CSI (`\x1b[...`), OSC (`\x1b]...`), and `\r` from raw terminal chunks
    /// and append into the bounded 16 KB ring buffer.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        let clean = strip_ansi_sequences(&text);
        for b in clean.as_bytes() {
            if self.buf.len() == self.capacity {
                self.buf.pop_front();
            }
            self.buf.push_back(*b);
        }
    }

    /// Return up to `max_lines` most recent non-empty lines from the clean buffer.
    pub fn capture_context(&self, max_lines: u16) -> String {
        let bytes: Vec<u8> = self.buf.iter().copied().collect();
        let text = String::from_utf8_lossy(&bytes);
        let limit = usize::from(max_lines.max(1));
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(limit);
        lines[start..].join("\n")
    }

    pub fn len_bytes(&self) -> usize {
        self.buf.len()
    }
}

/// Remove ANSI CSI (`ESC [ ... <final>`), OSC (`ESC ] ... BEL/ST`), and carriage returns.
pub fn strip_ansi_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x07' {
                            break;
                        }
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

/// Sentinel token emitted to `on_bytes` when the remote PTY shell reaches EOF or closes.
pub const PTY_CLOSED_SENTINEL: &str = "[wayline:ssh-closed]";

/// Format the user-visible notice containing `PTY_CLOSED_SENTINEL` when a remote PTY exits.
pub fn format_pty_closed_notice(exit_status: Option<u32>) -> Vec<u8> {
    match exit_status {
        Some(code) => format!(
            "\r\n\x1b[90m{PTY_CLOSED_SENTINEL} 远端 SSH 会话已关闭 (exit {code})\x1b[0m\r\n"
        )
        .into_bytes(),
        None => {
            format!("\r\n\x1b[90m{PTY_CLOSED_SENTINEL} 远端 SSH 会话已关闭\x1b[0m\r\n").into_bytes()
        }
    }
}

enum PtyControlMsg {
    Write(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

struct PtySessionHandle {
    ctrl_tx: mpsc::Sender<PtyControlMsg>,
    ring_buf: Arc<Mutex<RingBuffer>>,
}

/// Manages active interactive PTY sessions multiplexed over `SshPool`.
#[derive(Clone, Default)]
pub struct PtySessionManager {
    sessions: Arc<RwLock<HashMap<String, PtySessionHandle>>>,
}

impl PtySessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a real interactive PTY session and stream raw terminal bytes to `on_bytes`.
    pub async fn open_pty<F>(
        &self,
        pool: &SshPool,
        db: &Database,
        secrets: &SecretStore,
        server_id: &str,
        cols: u16,
        rows: u16,
        force_reconnect: bool,
        mut on_bytes: F,
    ) -> AppResult<String>
    where
        F: FnMut(Vec<u8>) + Send + 'static,
    {
        if force_reconnect {
            pool.evict_handle(server_id).await;
        }

        let mut channel = match tokio::time::timeout(
            Duration::from_secs(8),
            Self::open_pty_channel(pool, db, secrets, server_id, cols, rows),
        )
        .await
        {
            Ok(Ok(ch)) => ch,
            Ok(Err(_)) | Err(_) => {
                // Cached handle may have gone stale or half-open; evict and reconnect once.
                pool.evict_handle(server_id).await;
                tokio::time::timeout(
                    Duration::from_secs(12),
                    Self::open_pty_channel(pool, db, secrets, server_id, cols, rows),
                )
                .await
                .map_err(|_| AppError::SshError {
                    message: "打开 SSH 终端会话超时，请检查网络或主机连通性".to_string(),
                })??
            }
        };

        let session_id = format!("pty-{}", Uuid::new_v4());
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<PtyControlMsg>(128);
        let ring_buf = Arc::new(Mutex::new(RingBuffer::default()));
        let ring_clone = Arc::clone(&ring_buf);
        let sessions_map = Arc::clone(&self.sessions);
        let sid_clone = session_id.clone();
        let pool_clone = pool.clone();
        let server_id_clone = server_id.to_string();

        self.sessions.write().await.insert(
            session_id.clone(),
            PtySessionHandle { ctrl_tx, ring_buf },
        );

        tokio::spawn(async move {
            let mut closed_by_client = false;
            let mut transport_closed = false;
            let mut last_exit_status: Option<u32> = None;
            loop {
                tokio::select! {
                    msg = channel.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                                let bytes = data.to_vec();
                                {
                                    let mut rb = ring_clone.lock().await;
                                    rb.push_bytes(&bytes);
                                }
                                on_bytes(bytes);
                            }
                            Some(ChannelMsg::ExitStatus { exit_status }) => {
                                last_exit_status = Some(exit_status);
                            }
                            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) => break,
                            None => {
                                transport_closed = true;
                                break;
                            }
                            _ => {}
                        }
                    }
                    ctrl = ctrl_rx.recv() => {
                        match ctrl {
                            Some(PtyControlMsg::Write(bytes)) => {
                                if channel.data(bytes.as_slice()).await.is_err() {
                                    break;
                                }
                            }
                            Some(PtyControlMsg::Resize { cols, rows }) => {
                                let _ = channel
                                    .window_change(u32::from(cols.max(20)), u32::from(rows.max(5)), 0, 0)
                                    .await;
                            }
                            Some(PtyControlMsg::Close) | None => {
                                closed_by_client = true;
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                break;
                            }
                        }
                    }
                }
            }
            sessions_map.write().await.remove(&sid_clone);
            if transport_closed && !closed_by_client {
                pool_clone.evict_handle(&server_id_clone).await;
            }
            if !closed_by_client {
                on_bytes(format_pty_closed_notice(last_exit_status));
            }
        });

        Ok(session_id)
    }

    pub async fn write_pty(&self, session_id: &str, data_b64: &str) -> AppResult<()> {
        let bytes = B64
            .decode(data_b64.as_bytes())
            .map_err(|e| AppError::ValidationError {
                field: "data_b64".to_string(),
                reason: format!("invalid base64 PTY input: {e}"),
            })?;
        let tx = self
            .sessions
            .read()
            .await
            .get(session_id)
            .map(|s| s.ctrl_tx.clone())
            .ok_or_else(|| AppError::NotFound {
                resource: format!("pty:{session_id}"),
            })?;
        tx.send(PtyControlMsg::Write(bytes))
            .await
            .map_err(|_| AppError::SshError {
                message: format!("PTY session {session_id} closed"),
            })
    }

    pub async fn resize_pty(&self, session_id: &str, cols: u16, rows: u16) -> AppResult<()> {
        let tx = self
            .sessions
            .read()
            .await
            .get(session_id)
            .map(|s| s.ctrl_tx.clone())
            .ok_or_else(|| AppError::NotFound {
                resource: format!("pty:{session_id}"),
            })?;
        tx.send(PtyControlMsg::Resize { cols, rows })
            .await
            .map_err(|_| AppError::SshError {
                message: format!("PTY session {session_id} closed"),
            })
    }

    pub async fn close_pty(&self, session_id: &str) -> AppResult<()> {
        if let Some(handle) = self.sessions.write().await.remove(session_id) {
            let _ = handle.ctrl_tx.send(PtyControlMsg::Close).await;
        }
        Ok(())
    }

    /// Extract up to `max_lines` of clean, ANSI-stripped terminal history from the
    /// 16 KB ring buffer for AI troubleshooting context.
    pub async fn capture_context(&self, session_id: &str, max_lines: u16) -> AppResult<String> {
        let ring = self
            .sessions
            .read()
            .await
            .get(session_id)
            .map(|s| Arc::clone(&s.ring_buf))
            .ok_or_else(|| AppError::NotFound {
                resource: format!("pty:{session_id}"),
            })?;
        let guard = ring.lock().await;
        Ok(guard.capture_context(max_lines))
    }

    async fn open_pty_channel(
        pool: &SshPool,
        db: &Database,
        secrets: &SecretStore,
        server_id: &str,
        cols: u16,
        rows: u16,
    ) -> AppResult<russh::Channel<russh::client::Msg>> {
        let handle = pool.get_or_connect(db, secrets, server_id).await?;
        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| AppError::SshError {
                message: format!("failed to open PTY session channel: {e}"),
            })?;

        channel
            .request_pty(
                false,
                "xterm-256color",
                u32::from(cols.max(20)),
                u32::from(rows.max(5)),
                0,
                0,
                &[],
            )
            .await
            .map_err(|e| AppError::SshError {
                message: format!("PTY allocation failed: {e}"),
            })?;

        channel
            .request_shell(false)
            .await
            .map_err(|e| AppError::SshError {
                message: format!("failed to start remote login shell: {e}"),
            })?;

        Ok(channel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_pty_closed_notice_with_sentinel() {
        let with_code = String::from_utf8(format_pty_closed_notice(Some(0))).unwrap();
        assert!(with_code.contains(PTY_CLOSED_SENTINEL));
        assert!(with_code.contains("exit 0"));

        let without_code = String::from_utf8(format_pty_closed_notice(None)).unwrap();
        assert!(without_code.contains(PTY_CLOSED_SENTINEL));
    }

    #[test]
    fn strips_ansi_csi_and_osc_and_caps_at_16kb() {
        let mut rb = RingBuffer::default();
        rb.push_bytes(b"\x1b[32mroot@tokyo\x1b[0m:~# uptime\r\n");
        rb.push_bytes(b"\x1b]0;xterm-title\x07 12:00:01 up 19 days, load average: 0.14\r\n");
        let ctx = rb.capture_context(10);
        assert!(ctx.contains("root@tokyo:~# uptime"));
        assert!(ctx.contains("up 19 days"));
        assert!(!ctx.contains("\x1b"));

        // Overflow 16 KB buffer to verify FIFO eviction.
        let big = "A".repeat(20_000);
        rb.push_bytes(big.as_bytes());
        assert_eq!(rb.len_bytes(), RING_BUFFER_CAP_BYTES);
    }
}
