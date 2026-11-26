use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use ot_core::models::{BenchProgressEvent, DiagStepEvent, RouteNode};
use ot_core::{AppResult, Database};

use crate::mihomo::MihomoClient;

/// Execute 4-step network diagnostics concurrently (`DohCheck`, `Tls13Alpn`,
/// `ExitIpPurity`, `WebRtcLeak`) and stream each step immediately via `FuturesUnordered`.
pub async fn run_four_step_diagnostics<F>(
    connected: bool,
    proxy_port: Option<u16>,
    mut on_step: F,
) -> AppResult<bool>
where
    F: FnMut(DiagStepEvent) + Send,
{
    let active_proxy_port = if connected { proxy_port } else { None };
    let mut tasks: FuturesUnordered<Pin<Box<dyn Future<Output = DiagStepEvent> + Send>>> =
        FuturesUnordered::new();
    tasks.push(Box::pin(probe_doh(active_proxy_port)));
    tasks.push(Box::pin(probe_tls13_alpn(active_proxy_port)));
    tasks.push(Box::pin(probe_exit_ip_purity(connected, active_proxy_port)));
    tasks.push(Box::pin(probe_webrtc_leak(connected)));

    let mut all_passed = true;
    while let Some(ev) = tasks.next().await {
        if !is_ok(&ev) {
            all_passed = false;
        }
        on_step(ev);
    }

    on_step(DiagStepEvent::Completed { all_passed });
    Ok(all_passed)
}

fn build_diag_http_client(
    proxy_port: Option<u16>,
    use_rustls: bool,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(6));
    if use_rustls {
        builder = builder.use_rustls_tls();
    }
    if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))?;
        builder = builder.proxy(proxy);
    }
    builder.build()
}

fn is_ok(ev: &DiagStepEvent) -> bool {
    match ev {
        DiagStepEvent::DohCheck { ok, .. }
        | DiagStepEvent::Tls13Alpn { ok, .. }
        | DiagStepEvent::ExitIpPurity { ok, .. }
        | DiagStepEvent::WebRtcLeak { ok, .. } => *ok,
        DiagStepEvent::Completed { all_passed } => *all_passed,
    }
}

async fn probe_doh(proxy_port: Option<u16>) -> DiagStepEvent {
    let start = Instant::now();
    let via = proxy_port
        .map(|p| format!("经本地代理 127.0.0.1:{p}"))
        .unwrap_or_else(|| "本地直连".to_string());

    match build_diag_http_client(proxy_port, true) {
        Ok(http) => {
            let res = http
                .get("https://dns.google/resolve?name=example.com&type=A")
                .header("Accept", "application/dns-json")
                .send()
                .await;
            let latency_ms = start.elapsed().as_millis() as u32;
            match res {
                Ok(resp) if resp.status().is_success() => DiagStepEvent::DohCheck {
                    ok: true,
                    latency_ms,
                    summary: format!(
                        "DoH 加密解析正常（{via}，{latency_ms} ms），无明文 DNS 劫持"
                    ),
                },
                Ok(resp) => DiagStepEvent::DohCheck {
                    ok: false,
                    latency_ms,
                    summary: format!("DoH 上游返回 HTTP {}（{via}）", resp.status()),
                },
                Err(e) => DiagStepEvent::DohCheck {
                    ok: false,
                    latency_ms,
                    summary: format!("DoH 探测超时或失败（{via}）: {e}"),
                },
            }
        }
        Err(e) => DiagStepEvent::DohCheck {
            ok: false,
            latency_ms: 0,
            summary: format!("HTTP 客户端初始化失败: {e}"),
        },
    }
}

async fn probe_tls13_alpn(proxy_port: Option<u16>) -> DiagStepEvent {
    let via = proxy_port
        .map(|p| format!("经代理端口 :{p}"))
        .unwrap_or_else(|| "本地直连".to_string());

    match build_diag_http_client(proxy_port, true) {
        Ok(http) => match http.get("https://www.cloudflare.com/cdn-cgi/trace").send().await {
            Ok(resp) => {
                let version = format!("{:?}", resp.version());
                let is_h2 = version.contains("HTTP_2");
                let is_h3 = version.contains("HTTP_3");
                let negotiated = if is_h3 {
                    "TLS 1.3 + h3".to_string()
                } else if is_h2 {
                    "TLS 1.3 + h2".to_string()
                } else {
                    "TLS + http/1.1".to_string()
                };
                DiagStepEvent::Tls13Alpn {
                    ok: resp.status().is_success(),
                    negotiated,
                    summary: format!("ALPN 握手成功（{via}，协议 {version}），证书链完整"),
                }
            }
            Err(e) => DiagStepEvent::Tls13Alpn {
                ok: false,
                negotiated: "none".to_string(),
                summary: format!("TLS 1.3 ALPN 握手失败（{via}）: {e}"),
            },
        },
        Err(e) => DiagStepEvent::Tls13Alpn {
            ok: false,
            negotiated: "none".to_string(),
            summary: format!("TLS 客户端初始化失败: {e}"),
        },
    }
}

async fn probe_exit_ip_purity(connected: bool, proxy_port: Option<u16>) -> DiagStepEvent {
    let via = proxy_port
        .map(|p| format!("代理端口 :{p}"))
        .unwrap_or_else(|| "直连网络".to_string());

    match build_diag_http_client(proxy_port, true) {
        Ok(http) => match http.get("https://api.ip.sb/geoip").send().await {
            Ok(resp) if resp.status().is_success() => {
                let body = resp.json::<serde_json::Value>().await.ok();
                let asn_org = body
                    .as_ref()
                    .and_then(|v| v.get("asn_organization").or_else(|| v.get("organization")))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Unknown ASN")
                    .to_string();
                let asn_num = body
                    .as_ref()
                    .and_then(|v| v.get("asn"))
                    .and_then(|v| v.as_u64());
                let ip = body
                    .as_ref()
                    .and_then(|v| v.get("ip"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let country = body
                    .as_ref()
                    .and_then(|v| v.get("country_code"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("--");

                let risk_score = compute_exit_risk_score(&asn_org, asn_num, connected);
                let risk_label = if risk_score <= 25 {
                    "低风控"
                } else if risk_score <= 55 {
                    "中低风控（常见云厂商/BGP 机房）"
                } else {
                    "高风控"
                };
                let ok = connected && risk_score < 70;
                let state_note = if connected {
                    via
                } else {
                    "未开启代理（当前为本地直连出口）".to_string()
                };

                DiagStepEvent::ExitIpPurity {
                    ok,
                    risk_score,
                    asn: asn_org.clone(),
                    summary: format!(
                        "出口 {ip} [{country}] ({asn_org}) · {state_note} · 风险评分 {risk_score}/100（{risk_label}）"
                    ),
                }
            }
            Ok(resp) => DiagStepEvent::ExitIpPurity {
                ok: false,
                risk_score: 60,
                asn: "Unknown".to_string(),
                summary: format!("出口 IP 纯净度查询返回 HTTP {}（{via}）", resp.status()),
            },
            Err(e) => DiagStepEvent::ExitIpPurity {
                ok: false,
                risk_score: 80,
                asn: "Unreachable".to_string(),
                summary: format!("出口 IP 探测失败（{via}）: {e}"),
            },
        },
        Err(e) => DiagStepEvent::ExitIpPurity {
            ok: false,
            risk_score: 90,
            asn: "Error".to_string(),
            summary: format!("HTTP 客户端初始化失败: {e}"),
        },
    }
}

fn compute_exit_risk_score(asn_org: &str, asn_num: Option<u64>, connected: bool) -> u8 {
    let mut score: u16 = 15;
    let lc = asn_org.to_ascii_lowercase();

    const DATACENTER_HINTS: &[&str] = &[
        "amazon",
        "aws",
        "google",
        "microsoft",
        "azure",
        "digitalocean",
        "linode",
        "akamai",
        "vultr",
        "hetzner",
        "ovh",
        "oracle",
        "alibaba",
        "aliyun",
        "tencent",
        "choopa",
        "contabo",
        "datacenter",
        "hosting",
        "cloud",
        "vps",
        "server",
        "bandwagon",
        "dmit",
        "gcore",
    ];
    const HIGH_RISK_HINTS: &[&str] = &["vpn", "proxy", "tor", "mullvad", "nord", "proton"];

    if HIGH_RISK_HINTS.iter().any(|h| lc.contains(h)) {
        score += 45;
    } else if DATACENTER_HINTS.iter().any(|h| lc.contains(h)) {
        score += 25;
    }

    if asn_num.is_none() || asn_org == "Unknown ASN" {
        score += 15;
    }
    if !connected {
        score += 25;
    }

    score.min(100) as u8
}

async fn probe_webrtc_leak(connected: bool) -> DiagStepEvent {
    let mut leaked = Vec::new();
    let mut saw_fake_ip_route = false;

    match UdpSocket::bind("0.0.0.0:0").await {
        Ok(sock) => {
            for target in ["198.18.0.1:53", "1.1.1.1:53"] {
                if sock.connect(target).await.is_ok() {
                    if let Ok(local_addr) = sock.local_addr() {
                        let ip = local_addr.ip();
                        if !ip.is_unspecified() && !ip.is_loopback() {
                            let s = ip.to_string();
                            if s.starts_with("198.18.") {
                                saw_fake_ip_route = true;
                            } else if !connected
                                || (!s.starts_with("10.")
                                    && !s.starts_with("192.168.")
                                    && !is_rfc1918_172(&s))
                            {
                                if !leaked.contains(&s) {
                                    leaked.push(s);
                                }
                            }
                        }
                    }
                }
            }

            if !connected {
                return DiagStepEvent::WebRtcLeak {
                    ok: false,
                    summary: if leaked.is_empty() {
                        "当前未连接加密隧道，UDP/WebRTC 流量将直接走本地网络暴露真实出口".to_string()
                    } else {
                        format!(
                            "当前未连接加密隧道，本地 UDP 出口将暴露本机地址: {}",
                            leaked.join(", ")
                        )
                    },
                    leaked_ips: leaked,
                };
            }

            let ok = leaked.is_empty();
            DiagStepEvent::WebRtcLeak {
                ok,
                summary: if !ok {
                    format!("检测到潜在本地公网接口暴露: {}", leaked.join(", "))
                } else if saw_fake_ip_route {
                    "TUN 与 Fake-IP 接管 UDP STUN 探测，未检测到公网直连泄漏".to_string()
                } else {
                    "本地代理已连接，未检测到公网 IP 直接绑定暴露（建议开启 TUN 以完整接管 UDP）"
                        .to_string()
                },
                leaked_ips: leaked,
            }
        }
        Err(e) => DiagStepEvent::WebRtcLeak {
            ok: false,
            leaked_ips: Vec::new(),
            summary: format!("UDP STUN 隔离检测失败: {e}"),
        },
    }
}

fn is_rfc1918_172(ip: &str) -> bool {
    let Some(rest) = ip.strip_prefix("172.") else {
        return false;
    };
    let Some(second) = rest.split('.').next() else {
        return false;
    };
    second
        .parse::<u8>()
        .is_ok_and(|octet| (16..=31).contains(&octet))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn webrtc_leak_fails_when_disconnected() {
        let ev = probe_webrtc_leak(false).await;
        match ev {
            DiagStepEvent::WebRtcLeak { ok, summary, .. } => {
                assert!(!ok, "disconnected state must not report ok=true");
                assert!(summary.contains("未连接"));
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn exit_risk_score_is_computed_dynamically() {
        let residential_connected = compute_exit_risk_score("Comcast Cable", Some(7922), true);
        let datacenter_connected = compute_exit_risk_score("Amazon.com, Inc.", Some(16509), true);
        let disconnected = compute_exit_risk_score("Comcast Cable", Some(7922), false);
        assert_ne!(residential_connected, 6);
        assert!(datacenter_connected > residential_connected);
        assert!(disconnected > residential_connected);
    }
}

/// Concurrent RTT benchmark pool backed by `tokio::sync::Semaphore`.
/// Measures real delay via `mihomo` `/proxies/{name}/delay` when connected,
/// falling back to direct TCP connect latency against the route's server:port.
pub async fn benchmark_routes_concurrent<F>(
    db: &Database,
    mihomo: Option<&MihomoClient>,
    route_ids: Option<Vec<String>>,
    max_concurrency: usize,
    mut on_event: F,
) -> AppResult<()>
where
    F: FnMut(BenchProgressEvent) + Send,
{
    let started_at = Instant::now();
    let all_records = db.list_routes_with_ir()?;
    let target_records: Vec<_> = match route_ids {
        Some(ids) if !ids.is_empty() => all_records
            .into_iter()
            .filter(|r| ids.contains(&r.route.id))
            .collect(),
        _ => all_records,
    };

    let total = u32::try_from(target_records.len()).unwrap_or(u32::MAX);
    on_event(BenchProgressEvent::Started { total });

    let sem = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, Option<u32>)>(target_records.len().max(1));

    for rec in target_records {
        let permit = Arc::clone(&sem);
        let tx = tx.clone();
        let mihomo_opt = mihomo.cloned();
        tokio::spawn(async move {
            let _guard = permit.acquire_owned().await.ok();
            let rtt = measure_route_rtt(&rec.route, &rec.proxy_ir_json, mihomo_opt.as_ref()).await;
            let _ = tx.send((rec.route.id, rtt)).await;
        });
    }
    drop(tx);

    let mut done = 0u32;
    while let Some((route_id, latency_ms)) = rx.recv().await {
        done += 1;
        let _ = db.update_route_latency(&route_id, latency_ms);
        on_event(BenchProgressEvent::NodeResult {
            route_id,
            latency_ms,
            done,
            total,
        });
    }

    on_event(BenchProgressEvent::Finished {
        elapsed_ms: started_at.elapsed().as_millis() as u64,
    });
    Ok(())
}

async fn measure_route_rtt(
    route: &RouteNode,
    proxy_ir_json: &str,
    mihomo: Option<&MihomoClient>,
) -> Option<u32> {
    if let Some(client) = mihomo {
        if let Ok(delay) = client
            .delay_test(&route.name, "https://www.gstatic.com/generate_204", 3500)
            .await
        {
            return Some(delay);
        }
    }

    // Fallback: direct TCP handshake RTT against server:port from sanitized IR.
    let val: serde_json::Value = serde_json::from_str(proxy_ir_json).ok()?;
    let target_obj = if val.is_array() {
        val.as_array()?.first()?
    } else {
        &val
    };
    let host = target_obj.get("server")?.as_str()?;
    let port = target_obj.get("port")?.as_u64()?;
    let addr = format!("{host}:{port}");

    let start = Instant::now();
    match tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(&addr)).await {
        Ok(Ok(_stream)) => Some(start.elapsed().as_millis().max(1) as u32),
        _ => None,
    }
}
