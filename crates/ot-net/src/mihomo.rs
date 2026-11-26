use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use ot_core::models::{ActiveConnectionItem, TrafficPolicy};
use ot_core::{AppError, AppResult};

const MIHOMO_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Default mihomo control socket / pipe address per OS.
pub fn default_mihomo_controller_addr() -> String {
    #[cfg(windows)]
    {
        r"\\.\pipe\opentruth-mihomo".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "/var/run/opentruth/mihomo.sock".to_string()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "/run/opentruth/mihomo.sock".to_string()
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoTrafficTick {
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoConnectionsSnapshot {
    #[serde(rename = "downloadTotal", default, deserialize_with = "deserialize_null_default")]
    pub download_total: u64,
    #[serde(rename = "uploadTotal", default, deserialize_with = "deserialize_null_default")]
    pub upload_total: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub connections: Vec<MihomoConnection>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoConnection {
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: MihomoMetadata,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub upload: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub download: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub chains: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub rule: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MihomoMetadata {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub host: String,
    #[serde(rename = "destinationIP", default, deserialize_with = "deserialize_null_default")]
    pub destination_ip: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub network: String,
    #[serde(rename = "type", default, deserialize_with = "deserialize_null_default")]
    pub conn_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub process: String,
}

impl MihomoConnection {
    pub fn into_active_item(self) -> ActiveConnectionItem {
        let target_host = if !self.metadata.host.is_empty() {
            self.metadata.host
        } else {
            self.metadata.destination_ip
        };
        let exit_node = self
            .chains
            .first()
            .cloned()
            .unwrap_or_else(|| "DIRECT".to_string());
        let policy = match exit_node.as_str() {
            "DIRECT" => TrafficPolicy::Direct,
            "REJECT" | "REJECT-DROP" => TrafficPolicy::Reject,
            _ => TrafficPolicy::Proxy,
        };
        ActiveConnectionItem {
            id: self.id,
            target_host,
            process_name: if self.metadata.process.is_empty() {
                "system".to_string()
            } else {
                self.metadata.process
            },
            exit_node,
            protocol: format!(
                "{}/{}",
                self.metadata.conn_type.to_uppercase(),
                self.metadata.network.to_uppercase()
            ),
            down_bps: self.download,
            up_bps: self.upload,
            policy,
        }
    }
}

#[derive(Debug, Deserialize)]
struct DelayResponse {
    delay: Option<u32>,
}

#[derive(Debug, Serialize)]
struct SelectProxyBody<'a> {
    name: &'a str,
}

#[derive(Debug, Serialize)]
struct ReloadConfigBody<'a> {
    path: &'a str,
    payload: &'a str,
}

/// Async control client speaking HTTP/1.1 to `mihomo` strictly over UDS (Unix)
/// or Named Pipe (Windows) — never over plaintext TCP.
#[derive(Debug, Clone)]
pub struct MihomoClient {
    controller_addr: String,
    secret: String,
}

impl MihomoClient {
    pub fn new(controller_addr: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            controller_addr: controller_addr.into(),
            secret: secret.into(),
        }
    }

    pub fn controller_addr(&self) -> &str {
        &self.controller_addr
    }

    pub fn controller_secret(&self) -> &str {
        &self.secret
    }

    async fn connect_stream(&self) -> AppResult<Box<dyn AsyncReadWriteUnpin>> {
        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(&self.controller_addr)
                .await
                .map_err(|e| AppError::KernelError {
                    message: format!(
                        "failed to connect mihomo UDS {}: {e}",
                        self.controller_addr
                    ),
                })?;
            Ok(Box::new(stream))
        }
        #[cfg(windows)]
        {
            const ERROR_PIPE_BUSY: i32 = 231;
            let mut last_err = None;
            for _ in 0..80 {
                match tokio::net::windows::named_pipe::ClientOptions::new().open(&self.controller_addr) {
                    Ok(client) => return Ok(Box::new(client)),
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                        last_err = Some(e);
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(e) => {
                        return Err(AppError::KernelError {
                            message: format!(
                                "failed to connect mihomo Named Pipe {}: {e}",
                                self.controller_addr
                            ),
                        });
                    }
                }
            }
            let e = last_err.unwrap_or_else(|| std::io::Error::from_raw_os_error(ERROR_PIPE_BUSY));
            Err(AppError::KernelError {
                message: format!(
                    "failed to connect mihomo Named Pipe {} (busy timeout): {e}",
                    self.controller_addr
                ),
            })
        }
    }

    async fn http_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&[u8]>,
    ) -> AppResult<(u16, Vec<u8>)> {
        let fut = async {
            let mut stream = self.connect_stream().await?;
            let body_bytes = body.unwrap_or(&[]);
            let mut req = format!(
                "{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\n",
                self.secret
            );
            if !body_bytes.is_empty() {
                req.push_str(&format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    body_bytes.len()
                ));
            }
            req.push_str("\r\n");

            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| AppError::KernelError {
                    message: format!("mihomo request write failed: {e}"),
                })?;
            if !body_bytes.is_empty() {
                stream
                    .write_all(body_bytes)
                    .await
                    .map_err(|e| AppError::KernelError {
                        message: format!("mihomo body write failed: {e}"),
                    })?;
            }
            stream.flush().await.map_err(|e| AppError::KernelError {
                message: format!("mihomo flush failed: {e}"),
            })?;

            let mut raw = Vec::new();
            stream
                .read_to_end(&mut raw)
                .await
                .map_err(|e| AppError::KernelError {
                    message: format!("mihomo response read failed: {e}"),
                })?;

            parse_http_response(&raw)
        };

        tokio::time::timeout(MIHOMO_HTTP_TIMEOUT, fut)
            .await
            .map_err(|_| AppError::KernelError {
                message: format!(
                    "mihomo controller request timed out after {}s: {method} {path_and_query}",
                    MIHOMO_HTTP_TIMEOUT.as_secs()
                ),
            })?
    }

    /// Stream real-time `{ up, down }` throughput ticks from `GET /traffic`.
    pub async fn get_traffic_stream(&self) -> AppResult<mpsc::Receiver<MihomoTrafficTick>> {
        let stream = tokio::time::timeout(MIHOMO_HTTP_TIMEOUT, async {
            let mut stream = self.connect_stream().await?;
            let req = format!(
                "GET /traffic HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: keep-alive\r\n\r\n",
                self.secret
            );
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| AppError::KernelError {
                    message: format!("failed to open /traffic stream: {e}"),
                })?;
            stream.flush().await.map_err(|e| AppError::KernelError {
                message: format!("failed to flush /traffic request: {e}"),
            })?;
            Ok::<_, AppError>(stream)
        })
        .await
        .map_err(|_| AppError::KernelError {
            message: "timed out connecting to mihomo /traffic stream".to_string(),
        })??;

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            // Skip HTTP response headers until blank line.
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.starts_with('{') {
                            if let Ok(tick) = serde_json::from_str::<MihomoTrafficTick>(trimmed) {
                                if tx.send(tick).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(rx)
    }

    /// Lightweight controller liveness check via `GET /version`.
    pub async fn ping(&self) -> AppResult<()> {
        let (status, body) = self.http_request("GET", "/version", None).await?;
        ensure_2xx(status, &body)
    }

    /// Query active connections via `GET /connections`.
    pub async fn get_connections(&self) -> AppResult<MihomoConnectionsSnapshot> {
        let (status, body) = self.http_request("GET", "/connections", None).await?;
        ensure_2xx(status, &body)?;
        serde_json::from_slice(&body).map_err(|e| AppError::KernelError {
            message: format!("invalid /connections JSON: {e}"),
        })
    }

    /// Close an active connection immediately via `DELETE /connections/{id}`.
    pub async fn close_connection(&self, conn_id: &str) -> AppResult<()> {
        let encoded_id = url_encode_component(conn_id);
        let (status, body) = self
            .http_request("DELETE", &format!("/connections/{encoded_id}"), None)
            .await?;
        ensure_2xx(status, &body)
    }

    /// Switch the active node inside a selector group (`PUT /proxies/{group}`).
    pub async fn select_proxy(&self, group: &str, proxy_name: &str) -> AppResult<()> {
        let encoded_group = url_encode_component(group);
        let payload = serde_json::to_vec(&SelectProxyBody { name: proxy_name })?;
        let (status, body) = self
            .http_request(
                "PUT",
                &format!("/proxies/{encoded_group}"),
                Some(&payload),
            )
            .await?;
        ensure_2xx(status, &body)
    }

    /// Measure single-node HTTP URL-Test RTT via `GET /proxies/{name}/delay`.
    pub async fn delay_test(
        &self,
        proxy_name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> AppResult<u32> {
        let encoded_name = url_encode_component(proxy_name);
        let encoded_url = url_encode_component(test_url);
        let path = format!("/proxies/{encoded_name}/delay?timeout={timeout_ms}&url={encoded_url}");
        let (status, body) = self.http_request("GET", &path, None).await?;
        ensure_2xx(status, &body)?;
        let resp: DelayResponse =
            serde_json::from_slice(&body).map_err(|e| AppError::KernelError {
                message: format!("invalid delay response: {e}"),
            })?;
        resp.delay.ok_or_else(|| AppError::KernelError {
            message: format!("proxy {proxy_name} timed out during delay test"),
        })
    }

    /// Hot-reload runtime configuration via `PUT /configs?force=true`.
    pub async fn reload_config(&self, yaml_payload: &str) -> AppResult<()> {
        let payload = serde_json::to_vec(&ReloadConfigBody {
            path: "",
            payload: yaml_payload,
        })?;
        let (status, body) = self
            .http_request("PUT", "/configs?force=true", Some(&payload))
            .await?;
        ensure_2xx(status, &body)
    }
}

trait AsyncReadWriteUnpin: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWriteUnpin for T {}

fn parse_http_response(raw: &[u8]) -> AppResult<(u16, Vec<u8>)> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| AppError::KernelError {
            message: "malformed HTTP response from mihomo controller".to_string(),
        })?;
    let header_str = String::from_utf8_lossy(&raw[..sep]);
    let status = header_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| AppError::KernelError {
            message: "missing HTTP status line from mihomo".to_string(),
        })?;
    let body = raw[sep + 4..].to_vec();
    if header_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        Ok((status, decode_chunked_body(&body)))
    } else {
        Ok((status, body))
    }
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_hex = String::from_utf8_lossy(&raw[pos..pos + crlf_rel]);
        let size_token = size_hex.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_token, 16) else {
            break;
        };
        pos += crlf_rel + 2;
        if size == 0 || pos + size > raw.len() {
            break;
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
    out
}

fn ensure_2xx(status: u16, body: &[u8]) -> AppResult<()> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(body);
        Err(AppError::KernelError {
            message: format!("mihomo API returned HTTP {status}: {detail}"),
        })
    }
}

fn url_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_null_connections_and_null_nested_fields() {
        let idle_json = r#"{"downloadTotal":0,"uploadTotal":0,"connections":null,"memory":0}"#;
        let snap: MihomoConnectionsSnapshot = serde_json::from_str(idle_json).unwrap();
        assert!(snap.connections.is_empty());
        assert_eq!(snap.download_total, 0);

        let conn_json = r#"{
            "downloadTotal": 100,
            "uploadTotal": 200,
            "connections": [
                {
                    "id": "conn-1",
                    "metadata": {
                        "host": null,
                        "destinationIP": "1.1.1.1",
                        "network": null,
                        "type": "HTTP",
                        "process": null
                    },
                    "upload": 10,
                    "download": 20,
                    "chains": null,
                    "rule": null
                }
            ]
        }"#;
        let snap2: MihomoConnectionsSnapshot = serde_json::from_str(conn_json).unwrap();
        assert_eq!(snap2.connections.len(), 1);
        let item = snap2.connections[0].clone().into_active_item();
        assert_eq!(item.target_host, "1.1.1.1");
        assert_eq!(item.exit_node, "DIRECT");
        assert_eq!(item.process_name, "system");
    }

    #[tokio::test]
    async fn live_mihomo_uds_ping_and_get_connections_work_when_idle() {
        let mihomo_bin = ["/usr/bin/mihomo", "/usr/bin/verge-mihomo"]
            .into_iter()
            .find(|p| std::path::Path::new(p).is_file());
        let Some(bin) = mihomo_bin else {
            return;
        };

        let tmpd = std::env::temp_dir().join(format!("ot-mihomo-uds-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmpd).unwrap();
        let sock = tmpd.join("ctl.sock");
        let cfg_path = tmpd.join("cfg.yaml");
        let secret = "test-secret-token";
        let yaml = format!(
            "mixed-port: 0\nallow-lan: false\nmode: rule\nlog-level: warning\nexternal-controller-unix: {}\nsecret: {secret}\nproxies:\n  - name: stub\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-256-gcm\n    password: pass\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - stub\n      - DIRECT\n",
            sock.display()
        );
        std::fs::write(&cfg_path, yaml).unwrap();

        let mut child = std::process::Command::new(bin)
            .arg("-d")
            .arg(&tmpd)
            .arg("-f")
            .arg(&cfg_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let client = MihomoClient::new(sock.to_string_lossy().into_owned(), secret);
        let mut ok = false;
        for _ in 0..40 {
            if client.ping().await.is_ok() {
                let snap = client.get_connections().await.expect("idle /connections with null must parse");
                assert!(snap.connections.is_empty());
                client.select_proxy("PROXY", "stub").await.expect("select_proxy must work");
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&tmpd);
        assert!(ok, "live mihomo UDS readiness check failed");
    }

    #[tokio::test]
    async fn live_mihomo_windows_pipe_handles_concurrent_requests() {
        #[cfg(windows)]
        {
            let exe = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/release/mihomo.exe");
            if !exe.is_file() {
                return;
            }
            let tmpd = std::env::temp_dir().join(format!("ot-mihomo-pipe-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&tmpd).unwrap();
            let pipe = format!(r"\\.\pipe\ot-test-pipe-{}", &uuid::Uuid::new_v4().to_string()[..8]);
            let cfg_path = tmpd.join("cfg.yaml");
            let secret = "test-secret-token";
            let yaml = format!(
                "mixed-port: 0\nallow-lan: false\nmode: rule\nlog-level: warning\nexternal-controller-pipe: {pipe}\nsecret: {secret}\nproxies:\n  - name: stub\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-256-gcm\n    password: pass\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - stub\n      - DIRECT\n"
            );
            std::fs::write(&cfg_path, yaml).unwrap();

            use std::os::windows::process::CommandExt;
            let mut child = std::process::Command::new(&exe)
                .arg("-d")
                .arg(&tmpd)
                .arg("-f")
                .arg(&cfg_path)
                .creation_flags(0x0800_0000)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();

            let client = MihomoClient::new(pipe.clone(), secret);
            let mut ready = false;
            for _ in 0..40 {
                if client.ping().await.is_ok() {
                    ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if ready {
                let mut tasks = Vec::new();
                for _ in 0..8 {
                    let c = client.clone();
                    tasks.push(tokio::spawn(async move { c.get_connections().await }));
                }
                for t in tasks {
                    let res = t.await.unwrap();
                    assert!(res.is_ok(), "concurrent pipe request failed: {:?}", res.err());
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&tmpd);
            assert!(ready, "live mihomo Named Pipe readiness check failed");
        }
    }
}
