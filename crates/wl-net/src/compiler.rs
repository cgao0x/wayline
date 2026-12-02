use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{TcpListener, UdpSocket};

use base64::{
    engine::general_purpose::{
        STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NO_PAD, URL_SAFE as B64_URL_PAD,
        URL_SAFE_NO_PAD as B64_URL,
    },
    Engine as _,
};
use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use wl_core::models::{
    RouteNode, RouteRecord, RouteSource, RoutingMode, TrafficPolicy, TrafficRuleDto,
};
use wl_core::{AppError, AppResult};

const ALLOWED_PROXY_TYPES: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "hysteria2",
    "hy2",
    "ss",
    "shadowsocks",
    "anytls",
];

/// Strictly whitelisted proxy intermediate representation.
/// Top-level dangerous keys (`external-controller`, `tun`, `dns`, `script`, etc.)
/// can NEVER enter `ProxyNodeIR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyNodeIR {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub server: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub servername: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(rename = "client-fingerprint", skip_serializing_if = "Option::is_none")]
    pub client_fingerprint: Option<String>,
    #[serde(rename = "reality-opts", skip_serializing_if = "Option::is_none")]
    pub reality_opts: Option<RealityOptsIR>,
    #[serde(rename = "ws-opts", skip_serializing_if = "Option::is_none")]
    pub ws_opts: Option<WsOptsIR>,
    #[serde(rename = "skip-cert-verify", skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityOptsIR {
    #[serde(rename = "public-key")]
    pub public_key: String,
    #[serde(rename = "short-id", skip_serializing_if = "Option::is_none")]
    pub short_id: Option<String>,
    /// mihomo >= 1.19 needs this for servers that expect the X25519MLKEM768 key share.
    #[serde(
        rename = "support-x25519mlkem768",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub support_x25519mlkem768: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsOptsIR {
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

/// Parameters for synthesizing a self-hosted VLESS Reality + Cloudflare Tunnel dual-path pair.
#[derive(Debug, Clone)]
pub struct DualPathSpec {
    pub display_name: String,
    pub server_host: String,
    pub uuid: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub reality_sni: String,
    pub tunnel_domain: String,
    pub ws_path: String,
}

/// Output of the safe mihomo YAML compiler.
#[derive(Debug, Clone)]
pub struct CompiledRuntimeConfig {
    pub yaml: String,
    pub controller_addr: String,
    pub controller_secret: String,
    pub mixed_port: u16,
    pub dns_port: u16,
}

fn is_tcp_and_udp_port_free(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    TcpListener::bind(("127.0.0.1", port)).is_ok() && UdpSocket::bind(("127.0.0.1", port)).is_ok()
}

/// Probe an available local TCP/UDP port for mihomo `mixed-port`.
/// Checks `WAYLINE_MIXED_PORT`, then `17897..=17920`, falling back to OS ephemeral port.
pub fn probe_available_mixed_port() -> u16 {
    if let Ok(raw) = std::env::var("WAYLINE_MIXED_PORT") {
        if let Ok(port) = raw.trim().parse::<u16>() {
            if is_tcp_and_udp_port_free(port) {
                return port;
            }
        }
    }
    for port in 17897u16..=17920 {
        if is_tcp_and_udp_port_free(port) {
            return port;
        }
    }
    for _ in 0..8 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", 0)) {
            if let Ok(addr) = listener.local_addr() {
                let port = addr.port();
                drop(listener);
                if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
                    return port;
                }
            }
        }
    }
    17897
}

/// Probe an available local UDP/TCP port for mihomo `dns.listen`.
/// Checks `WAYLINE_DNS_PORT`, then `11053..=11073`, falling back to OS ephemeral port.
pub fn probe_available_dns_port(exclude_port: u16) -> u16 {
    if let Ok(raw) = std::env::var("WAYLINE_DNS_PORT") {
        if let Ok(port) = raw.trim().parse::<u16>() {
            if port != exclude_port && is_tcp_and_udp_port_free(port) {
                return port;
            }
        }
    }
    for port in 11053u16..=11073 {
        if port != exclude_port && is_tcp_and_udp_port_free(port) {
            return port;
        }
    }
    for _ in 0..8 {
        if let Ok(sock) = UdpSocket::bind(("127.0.0.1", 0)) {
            if let Ok(addr) = sock.local_addr() {
                let port = addr.port();
                drop(sock);
                if port != exclude_port && TcpListener::bind(("127.0.0.1", port)).is_ok() {
                    return port;
                }
            }
        }
    }
    11053
}

/// Generate a random 256-bit hex secret for authenticating mihomo controller requests.
pub fn generate_controller_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Mask query tokens / passwords in a subscription URL before persisting to SQLite.
pub fn mask_subscription_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if let Some((base, query)) = trimmed.split_once('?') {
        let masked_params: Vec<String> = query
            .split('&')
            .filter(|kv| !kv.is_empty())
            .map(|kv| {
                if let Some((k, _)) = kv.split_once('=') {
                    format!("{k}=***")
                } else {
                    "***".to_string()
                }
            })
            .collect();
        if masked_params.is_empty() {
            base.to_string()
        } else {
            format!("{base}?{}", masked_params.join("&"))
        }
    } else {
        trimmed.to_string()
    }
}

/// Synthesize a dual-path node pair (`__primary` + `__cf_tunnel`) for a self-hosted server.
pub fn build_dual_path_nodes(spec: &DualPathSpec) -> (ProxyNodeIR, ProxyNodeIR) {
    let primary = ProxyNodeIR {
        name: format!("{}__primary", spec.display_name),
        proxy_type: "vless".to_string(),
        server: spec.server_host.clone(),
        port: 443,
        uuid: Some(spec.uuid.clone()),
        password: None,
        cipher: None,
        network: Some("tcp".to_string()),
        tls: Some(true),
        udp: Some(true),
        flow: Some("xtls-rprx-vision".to_string()),
        servername: Some(spec.reality_sni.clone()),
        sni: None,
        client_fingerprint: Some("chrome".to_string()),
        reality_opts: Some(RealityOptsIR {
            public_key: spec.reality_public_key.clone(),
            short_id: Some(spec.reality_short_id.clone()),
            support_x25519mlkem768: None,
        }),
        ws_opts: None,
        skip_cert_verify: None,
        alpn: None,
    };

    let mut headers = BTreeMap::new();
    headers.insert("Host".to_string(), spec.tunnel_domain.clone());

    let fallback = ProxyNodeIR {
        name: format!("{}__cf_tunnel", spec.display_name),
        proxy_type: "vless".to_string(),
        server: spec.tunnel_domain.clone(),
        port: 443,
        uuid: Some(spec.uuid.clone()),
        password: None,
        cipher: None,
        network: Some("ws".to_string()),
        tls: Some(true),
        udp: Some(false),
        flow: None,
        servername: Some(spec.tunnel_domain.clone()),
        sni: None,
        client_fingerprint: Some("chrome".to_string()),
        reality_opts: None,
        ws_opts: Some(WsOptsIR {
            path: spec.ws_path.clone(),
            headers,
        }),
        skip_cert_verify: None,
        alpn: None,
    };

    (primary, fallback)
}

/// Parse an external Clash YAML or Base64/plain URI subscription payload into
/// sanitized `RouteRecord`s using a strict field whitelist.
pub fn parse_subscription_payload(
    sub_id: &str,
    preferred_proto: &str,
    payload: &str,
) -> AppResult<Vec<RouteRecord>> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err(AppError::SubscriptionInvalid {
            reason: "subscription payload is empty".to_string(),
        });
    }

    let nodes = if trimmed.contains("proxies:") {
        extract_clash_yaml_proxies(trimmed)?
    } else {
        let decoded = try_decode_base64_text(trimmed).unwrap_or_else(|| trimmed.to_string());
        if decoded.contains("proxies:") {
            extract_clash_yaml_proxies(&decoded)?
        } else {
            extract_uri_list_proxies(&decoded)?
        }
    };

    if nodes.is_empty() {
        return Err(AppError::SubscriptionInvalid {
            reason: "no valid whitelisted proxy nodes found in subscription".to_string(),
        });
    }

    let now = Utc::now().timestamp();
    let mut used_names = HashSet::new();
    let mut records = Vec::with_capacity(nodes.len());

    for (idx, mut node) in nodes.into_iter().enumerate() {
        if node.name.trim().is_empty() {
            node.name = format!("Node-{:02}", idx + 1);
        }
        // Ensure unique proxy names so mihomo never rejects duplicate keys.
        let base_name = node.name.clone();
        let mut suffix = 2usize;
        while !used_names.insert(node.name.clone()) {
            node.name = format!("{base_name}-{suffix}");
            suffix += 1;
        }

        let ir_json = serde_json::to_string(&node)?;
        let id = deterministic_route_id(sub_id, &node.name, idx);
        let proto_label = format_protocol_label(&node, preferred_proto);
        let short_name = node
            .name
            .split(['-', ' ', '|', '('])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&node.name)
            .to_string();

        records.push(RouteRecord {
            route: RouteNode {
                id,
                name: node.name.clone(),
                short_name,
                source: RouteSource::Subscription,
                subscription_id: Some(sub_id.to_string()),
                server_id: None,
                protocol: proto_label,
                scene: "订阅节点".to_string(),
                city: infer_city_from_name(&node.name),
                latency_ms: None,
                has_cf_fallback: false,
                active_path: None,
            },
            proxy_ir_json: ir_json,
            created_at: now,
            updated_at: now,
        });
    }

    Ok(records)
}

fn deterministic_route_id(sub_id: &str, name: &str, idx: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sub_id.as_bytes());
    hasher.update(b":");
    hasher.update(name.as_bytes());
    hasher.update(format!(":{idx}").as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("r-sub-{}", &digest[..12])
}

fn extract_clash_yaml_proxies(yaml_text: &str) -> AppResult<Vec<ProxyNodeIR>> {
    let doc: serde_yaml::Value =
        serde_yaml::from_str(yaml_text).map_err(|e| AppError::SubscriptionInvalid {
            reason: format!("invalid Clash YAML syntax: {e}"),
        })?;

    let proxies_seq = doc
        .get("proxies")
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| AppError::SubscriptionInvalid {
            reason: "Clash YAML missing top-level `proxies` sequence".to_string(),
        })?;

    let mut out = Vec::new();
    for item in proxies_seq {
        if let Some(ir) = sanitize_yaml_proxy_mapping(item) {
            out.push(ir);
        }
    }
    Ok(out)
}

fn sanitize_yaml_proxy_mapping(val: &serde_yaml::Value) -> Option<ProxyNodeIR> {
    let map = val.as_mapping()?;
    let get_str = |k: &str| -> Option<String> {
        map.get(serde_yaml::Value::String(k.to_string()))
            .and_then(|v| match v {
                serde_yaml::Value::String(s) => Some(s.trim().to_string()),
                serde_yaml::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .filter(|s| !s.is_empty())
    };
    let get_bool = |k: &str| -> Option<bool> {
        map.get(serde_yaml::Value::String(k.to_string()))
            .and_then(|v| v.as_bool())
    };
    let get_port = || -> Option<u16> {
        let v = map.get(serde_yaml::Value::String("port".to_string()))?;
        let p = v
            .as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))?;
        u16::try_from(p).ok().filter(|&port| port > 0)
    };

    let raw_type = get_str("type")?.to_ascii_lowercase();
    if !ALLOWED_PROXY_TYPES.contains(&raw_type.as_str()) {
        return None;
    }
    let normalized_type = match raw_type.as_str() {
        "hy2" => "hysteria2".to_string(),
        "shadowsocks" => "ss".to_string(),
        _ => raw_type,
    };

    let name = get_str("name")?;
    let server = get_str("server")?;
    if !is_safe_host(&server) {
        return None;
    }
    let port = get_port()?;

    let reality_opts = map
        .get(serde_yaml::Value::String("reality-opts".to_string()))
        .and_then(|v| v.as_mapping())
        .and_then(|rm| {
            let pub_key = rm
                .get(serde_yaml::Value::String("public-key".to_string()))
                .and_then(|x| x.as_str())
                .map(|s| s.trim().to_string())?;
            if pub_key.is_empty() {
                return None;
            }
            let short_id = rm
                .get(serde_yaml::Value::String("short-id".to_string()))
                .and_then(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            Some(RealityOptsIR {
                public_key: pub_key,
                short_id,
                support_x25519mlkem768: rm
                    .get(serde_yaml::Value::String(
                        "support-x25519mlkem768".to_string(),
                    ))
                    .and_then(|x| x.as_bool()),
            })
        });

    let ws_opts = map
        .get(serde_yaml::Value::String("ws-opts".to_string()))
        .and_then(|v| v.as_mapping())
        .map(|wm| {
            let path = wm
                .get(serde_yaml::Value::String("path".to_string()))
                .and_then(|x| x.as_str())
                .unwrap_or("/")
                .to_string();
            let mut headers = BTreeMap::new();
            if let Some(hm) = wm
                .get(serde_yaml::Value::String("headers".to_string()))
                .and_then(|x| x.as_mapping())
            {
                if let Some(host) = hm
                    .get(serde_yaml::Value::String("Host".to_string()))
                    .and_then(|x| x.as_str())
                {
                    headers.insert("Host".to_string(), host.to_string());
                }
            }
            WsOptsIR { path, headers }
        });

    let alpn = map
        .get(serde_yaml::Value::String("alpn".to_string()))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());

    Some(ProxyNodeIR {
        name,
        proxy_type: normalized_type,
        server,
        port,
        uuid: get_str("uuid"),
        password: get_str("password"),
        cipher: get_str("cipher"),
        network: get_str("network"),
        tls: get_bool("tls"),
        udp: get_bool("udp"),
        flow: get_str("flow"),
        servername: get_str("servername"),
        sni: get_str("sni"),
        client_fingerprint: get_str("client-fingerprint"),
        reality_opts,
        ws_opts,
        skip_cert_verify: get_bool("skip-cert-verify"),
        alpn,
    })
}

fn try_decode_base64_text(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("://") {
        return None;
    }
    let decoded = B64_STD
        .decode(compact.as_bytes())
        .or_else(|_| B64_URL.decode(compact.as_bytes()))
        .ok()?;
    String::from_utf8(decoded).ok()
}

fn extract_uri_list_proxies(text: &str) -> AppResult<Vec<ProxyNodeIR>> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(ir) = parse_proxy_uri(line) {
            out.push(ir);
        }
    }
    Ok(out)
}

fn parse_proxy_uri(uri: &str) -> Option<ProxyNodeIR> {
    let (scheme, rest) = uri.split_once("://")?;
    let scheme_lc = scheme.to_ascii_lowercase();
    if !ALLOWED_PROXY_TYPES.contains(&scheme_lc.as_str()) {
        return None;
    }

    let (without_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(percent_decode(b))),
        None => (rest, None),
    };
    let (authority_and_path, query) = match without_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (without_frag, None),
    };

    if scheme_lc == "vmess" {
        if let Some(ir) = parse_vmess_json_uri(authority_and_path) {
            return Some(ir);
        }
        return parse_vmess_standard_uri(authority_and_path, query, frag);
    }
    if scheme_lc == "ss" || scheme_lc == "shadowsocks" {
        return parse_ss_uri(authority_and_path, frag);
    }

    let (userinfo, host_port_path) = authority_and_path.split_once('@')?;
    let host_port = host_port_path.split('/').next()?;
    let (server, port) = split_host_port(host_port)?;
    if !is_safe_host(&server) {
        return None;
    }

    let params = parse_query_map(query.unwrap_or(""));
    let name = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{scheme_lc}-{server}:{port}"));

    let normalized_type = match scheme_lc.as_str() {
        "hy2" => "hysteria2".to_string(),
        "shadowsocks" => "ss".to_string(),
        other => other.to_string(),
    };

    let security = params.get("security").map(|s| s.to_ascii_lowercase());
    let reality_opts = if security.as_deref() == Some("reality") {
        params.get("pbk").map(|pbk| RealityOptsIR {
            public_key: pbk.clone(),
            short_id: params.get("sid").cloned(),
            support_x25519mlkem768: None,
        })
    } else {
        None
    };

    let network = params
        .get("type")
        .cloned()
        .or_else(|| Some("tcp".to_string()));
    let ws_opts = if network.as_deref() == Some("ws") {
        let mut headers = BTreeMap::new();
        if let Some(host) = params.get("host") {
            headers.insert("Host".to_string(), host.clone());
        }
        Some(WsOptsIR {
            path: params
                .get("path")
                .cloned()
                .unwrap_or_else(|| "/".to_string()),
            headers,
        })
    } else {
        None
    };

    let decoded_userinfo = percent_decode(userinfo);
    let (uuid, password) = if normalized_type == "vless" {
        (Some(decoded_userinfo), None)
    } else {
        (None, Some(decoded_userinfo))
    };

    let tls = if normalized_type == "vless" {
        match security.as_deref() {
            Some("none") => Some(false),
            Some("tls") | Some("reality") | Some("xtls") => Some(true),
            Some(_) => Some(
                params
                    .get("tls")
                    .and_then(|v| parse_query_bool(v))
                    .unwrap_or(false),
            ),
            None => Some(
                params
                    .get("tls")
                    .and_then(|v| parse_query_bool(v))
                    .unwrap_or_else(|| {
                        params.contains_key("pbk") || params.contains_key("sni")
                    }),
            ),
        }
    } else {
        Some(security.as_deref() != Some("none"))
    };

    let skip_cert_verify = params
        .get("insecure")
        .or_else(|| params.get("allowinsecure"))
        .and_then(|v| parse_query_bool(v));
    let alpn = parse_alpn_param(params.get("alpn"));

    Some(ProxyNodeIR {
        name,
        proxy_type: normalized_type,
        server,
        port,
        uuid,
        password,
        cipher: None,
        network,
        tls,
        udp: Some(true),
        flow: params.get("flow").cloned(),
        servername: params.get("sni").cloned(),
        sni: params.get("sni").cloned(),
        client_fingerprint: params.get("fp").cloned(),
        reality_opts,
        ws_opts,
        skip_cert_verify,
        alpn,
    })
}

fn parse_vmess_standard_uri(
    authority_and_path: &str,
    query: Option<&str>,
    frag: Option<String>,
) -> Option<ProxyNodeIR> {
    let params = parse_query_map(query.unwrap_or(""));
    let (userinfo, host_port_path) = if let Some(pair) = authority_and_path.split_once('@') {
        (pair.0.to_string(), pair.1.to_string())
    } else {
        let decoded = decode_b64_flexible(authority_and_path)?;
        let pair = decoded.split_once('@')?;
        (pair.0.to_string(), pair.1.to_string())
    };
    let host_port = host_port_path.split('/').next()?;
    let (server, port) = split_host_port(host_port)?;
    if !is_safe_host(&server) {
        return None;
    }

    let decoded_userinfo = percent_decode(&userinfo);
    let (cipher_from_user, uuid) = if let Some((c, u)) = decoded_userinfo.split_once(':') {
        (Some(c.to_string()), u.to_string())
    } else {
        (None, decoded_userinfo)
    };
    if uuid.trim().is_empty() {
        return None;
    }

    let security = params.get("security").map(|s| s.to_ascii_lowercase());
    let tls = match security.as_deref() {
        Some("none") => false,
        Some("tls") => true,
        _ => params
            .get("tls")
            .and_then(|v| parse_query_bool(v))
            .unwrap_or(false),
    };
    let network = params
        .get("type")
        .or_else(|| params.get("net"))
        .cloned();
    let ws_opts = if network.as_deref() == Some("ws") {
        let mut headers = BTreeMap::new();
        if let Some(host) = params.get("host").filter(|s| !s.is_empty()) {
            headers.insert("Host".to_string(), host.clone());
        }
        Some(WsOptsIR {
            path: params
                .get("path")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "/".to_string()),
            headers,
        })
    } else {
        None
    };

    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .filter(|s| !s.is_empty())
        .cloned();
    let name = frag
        .filter(|s| !s.is_empty())
        .or_else(|| params.get("remarks").filter(|s| !s.is_empty()).cloned())
        .unwrap_or_else(|| format!("vmess-{server}:{port}"));

    Some(ProxyNodeIR {
        name,
        proxy_type: "vmess".to_string(),
        server,
        port,
        uuid: Some(uuid),
        password: None,
        cipher: Some(
            params
                .get("encryption")
                .or_else(|| params.get("cipher"))
                .cloned()
                .or(cipher_from_user)
                .unwrap_or_else(|| "auto".to_string()),
        ),
        network,
        tls: Some(tls),
        udp: Some(true),
        flow: None,
        servername: sni.clone(),
        sni,
        client_fingerprint: params.get("fp").cloned(),
        reality_opts: None,
        ws_opts,
        skip_cert_verify: params
            .get("insecure")
            .or_else(|| params.get("allowinsecure"))
            .and_then(|v| parse_query_bool(v)),
        alpn: parse_alpn_param(params.get("alpn")),
    })
}

fn parse_query_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

fn parse_alpn_param(raw: Option<&String>) -> Option<Vec<String>> {
    let list: Vec<String> = raw?
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if list.is_empty() {
        None
    } else {
        Some(list)
    }
}

fn parse_vmess_json_uri(encoded: &str) -> Option<ProxyNodeIR> {
    let raw = B64_STD
        .decode(encoded.trim().as_bytes())
        .or_else(|_| B64_URL.decode(encoded.trim().as_bytes()))
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let server = v.get("add")?.as_str()?.trim().to_string();
    if !is_safe_host(&server) {
        return None;
    }
    let port = v
        .get("port")?
        .as_u64()
        .or_else(|| v.get("port")?.as_str()?.parse::<u64>().ok())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)?;
    let uuid = v.get("id")?.as_str()?.trim().to_string();
    let name = v
        .get("ps")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&server)
        .to_string();
    let net = v
        .get("net")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let tls = v.get("tls").and_then(|x| x.as_str()) == Some("tls");
    let sni = v
        .get("sni")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| v.get("host").and_then(|x| x.as_str()).filter(|s| !s.is_empty()))
        .map(|s| s.to_string());
    let ws_opts = if net.as_deref() == Some("ws") {
        let mut headers = BTreeMap::new();
        if let Some(host) = v.get("host").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            headers.insert("Host".to_string(), host.to_string());
        }
        Some(WsOptsIR {
            path: v
                .get("path")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("/")
                .to_string(),
            headers,
        })
    } else {
        None
    };

    Some(ProxyNodeIR {
        name,
        proxy_type: "vmess".to_string(),
        server,
        port,
        uuid: Some(uuid),
        password: None,
        cipher: Some(
            v.get("scy")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("auto")
                .to_string(),
        ),
        network: net,
        tls: Some(tls),
        udp: Some(true),
        flow: None,
        servername: sni.clone(),
        sni,
        client_fingerprint: None,
        reality_opts: None,
        ws_opts,
        skip_cert_verify: None,
        alpn: None,
    })
}

fn decode_b64_flexible(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('=');
    let bytes = B64_STD_NO_PAD
        .decode(trimmed.as_bytes())
        .or_else(|_| B64_URL.decode(trimmed.as_bytes()))
        .or_else(|_| B64_STD.decode(raw.trim().as_bytes()))
        .or_else(|_| B64_URL_PAD.decode(raw.trim().as_bytes()))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn parse_ss_uri(authority_and_path: &str, frag: Option<String>) -> Option<ProxyNodeIR> {
    let clean_auth = authority_and_path.split('/').next().unwrap_or(authority_and_path);
    let (cipher, password, server, port) = if let Some((userinfo, host_port)) = clean_auth.split_once('@') {
        let (server, port) = split_host_port(host_port)?;
        let decoded_info = if userinfo.contains(':') {
            percent_decode(userinfo)
        } else {
            decode_b64_flexible(userinfo)?
        };
        let (cipher, password) = decoded_info.split_once(':')?;
        (cipher.to_string(), password.to_string(), server, port)
    } else {
        let decoded = decode_b64_flexible(clean_auth)?;
        let (userinfo, host_port) = decoded.split_once('@')?;
        let (cipher, password) = userinfo.split_once(':')?;
        let (server, port) = split_host_port(host_port)?;
        (cipher.to_string(), password.to_string(), server, port)
    };

    if !is_safe_host(&server) || cipher.is_empty() {
        return None;
    }

    let name = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("ss-{server}:{port}"));

    Some(ProxyNodeIR {
        name,
        proxy_type: "ss".to_string(),
        server,
        port,
        uuid: None,
        password: Some(password),
        cipher: Some(cipher),
        network: None,
        tls: None,
        udp: Some(true),
        flow: None,
        servername: None,
        sni: None,
        client_fingerprint: None,
        reality_opts: None,
        ws_opts: None,
        skip_cert_verify: None,
        alpn: None,
    })
}

fn split_host_port(hp: &str) -> Option<(String, u16)> {
    if let Some(rest) = hp.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.parse::<u16>().ok().filter(|&p| p > 0)?;
        Some((host.to_string(), port))
    } else {
        let (host, port_part) = hp.rsplit_once(':')?;
        let port = port_part.parse::<u16>().ok().filter(|&p| p > 0)?;
        Some((host.to_string(), port))
    }
}

fn parse_query_map(q: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_ascii_lowercase(), percent_decode(v));
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_safe_host(host: &str) -> bool {
    !host.is_empty()
        && !host.chars().any(|c| c.is_whitespace() || c == '\0' || c == ';' || c == '|')
}

fn format_protocol_label(ir: &ProxyNodeIR, fallback: &str) -> String {
    match ir.proxy_type.as_str() {
        "vless" if ir.reality_opts.is_some() => "VLESS Reality".to_string(),
        "vless" if ir.network.as_deref() == Some("ws") => "Cloudflare Tunnel".to_string(),
        "vless" if ir.tls == Some(false) => "VLESS".to_string(),
        "vless" => "VLESS TLS".to_string(),
        "hysteria2" => "Hysteria2".to_string(),
        "trojan" => "Trojan TLS".to_string(),
        "anytls" => "AnyTLS".to_string(),
        "vmess" if ir.tls == Some(false) => "VMess".to_string(),
        "vmess" => "VMess TLS".to_string(),
        "ss" => "Shadowsocks".to_string(),
        _ => fallback.to_string(),
    }
}

fn infer_city_from_name(name: &str) -> String {
    let lc = name.to_ascii_lowercase();
    if lc.contains("tokyo") || name.contains("东京") || lc.contains("jp") {
        "东京".to_string()
    } else if lc.contains("singapore") || name.contains("新加坡") || lc.contains("sg") {
        "新加坡".to_string()
    } else if lc.contains("san jose") || lc.contains("sjc") || lc.contains("us") || name.contains("圣何塞") {
        "圣何塞".to_string()
    } else if lc.contains("frankfurt") || lc.contains("fra") || lc.contains("de") || name.contains("法兰克福") {
        "法兰克福".to_string()
    } else if lc.contains("hong kong") || lc.contains("hk") || name.contains("香港") {
        "香港".to_string()
    } else {
        "全球加速".to_string()
    }
}

/// Resolve deterministic unique `mihomo` proxy/group names for every `RouteRecord`
/// so `compile_runtime_yaml` and `net_select_route` always agree on duplicate names.
pub fn resolve_route_proxy_names(routes: &[RouteRecord]) -> HashMap<String, String> {
    let mut seen_names = HashSet::new();
    let mut resolved = HashMap::with_capacity(routes.len());

    for rec in routes {
        if rec.route.has_cf_fallback {
            if let Ok(pair) = serde_json::from_str::<Vec<ProxyNodeIR>>(&rec.proxy_ir_json) {
                if pair.len() >= 2 {
                    for mut p in pair {
                        if !seen_names.insert(p.name.clone()) {
                            p.name = format!("{}-{}", p.name, rec.route.id);
                            seen_names.insert(p.name);
                        }
                    }
                    let base_group = format!("{} (Tunnel 双路)", rec.route.short_name);
                    let unique_group = if seen_names.insert(base_group.clone()) {
                        base_group
                    } else {
                        let dedup = format!("{base_group} ({})", rec.route.id);
                        seen_names.insert(dedup.clone());
                        dedup
                    };
                    resolved.insert(rec.route.id.clone(), unique_group);
                    continue;
                }
            }
        }

        if let Ok(ir) = serde_json::from_str::<ProxyNodeIR>(&rec.proxy_ir_json) {
            let unique_name = if seen_names.insert(ir.name.clone()) {
                ir.name
            } else {
                let dedup = format!("{} ({})", ir.name, rec.route.id);
                seen_names.insert(dedup.clone());
                dedup
            };
            resolved.insert(rec.route.id.clone(), unique_name);
        }
    }

    resolved
}

fn is_non_physical_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "lo"
        || lower == "meta"
        || lower == "mihomo"
        || lower == "wayline"
        || lower.starts_with("wl-tun")
        || lower.starts_with("tun")
        || lower.starts_with("utun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("tailscale")
        || lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower.starts_with("veth")
        || lower.starts_with("virbr")
        || lower.starts_with("zt")
        || lower.starts_with("clash")
        || lower.starts_with("sing")
        || lower.starts_with("flclash")
        || lower.starts_with("nekobox")
        || lower.starts_with("vethernet")
        || lower.starts_with("local area connection*")
        || name.starts_with("本地连接*")
        || lower.contains("loopback")
        || lower.contains("bluetooth")
        || name.contains("蓝牙")
        || lower.contains("vmware")
        || lower.contains("virtualbox")
        || lower.contains("hyper-v")
        || lower.contains("wintun")
        || lower.contains("zerotier")
        || lower.contains("radmin")
        || lower.contains("teredo")
        || lower.contains("isatap")
}

fn is_external_proxy_tun_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "wayline" || lower.starts_with("wl-tun") {
        return false;
    }
    lower == "meta"
        || lower == "mihomo"
        || lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("clash")
        || lower.starts_with("sing-tun")
        || lower.starts_with("flclash")
        || lower.starts_with("nekobox")
        || lower.starts_with("wintun")
}

fn is_fake_ip_cidr_hex(dest_hex: &str) -> bool {
    // `/proc/net/route` encodes IPv4 addresses as little-endian 8-hex-digit words,
    // so `198.18.0.0` (0xC6, 0x12, 0x00, 0x00) appears as `000012C6`.
    let Ok(raw) = u32::from_str_radix(dest_hex.trim(), 16) else {
        return false;
    };
    let bytes = raw.to_ne_bytes();
    bytes[0] == 198 && matches!(bytes[1], 18 | 19)
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_default_physical_interface_from_proc_route<F>(
    proc_route: &str,
    is_virtual_iface: F,
) -> Option<String>
where
    F: Fn(&str) -> bool,
{
    let mut best: Option<(u32, String)> = None;
    for line in proc_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags_hex = cols[3];
        let metric_str = cols[6];
        let mask = cols[7];

        if dest != "00000000" || mask != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if flags & 0x1 == 0 {
            continue;
        }
        if is_non_physical_interface(iface) || is_virtual_iface(iface) {
            continue;
        }
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);
        match &best {
            Some((best_metric, _)) if metric >= *best_metric => {}
            _ => best = Some((metric, iface.to_string())),
        }
    }
    best.map(|(_, iface)| iface)
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_external_tun_from_proc_route(proc_route: &str) -> Option<String> {
    for line in proc_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        if flags & 0x1 == 0 {
            continue;
        }
        if is_fake_ip_cidr_hex(dest) || is_external_proxy_tun_name(iface) {
            return Some(iface.to_string());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn is_sysfs_virtual_interface(iface: &str) -> bool {
    let sysfs = std::path::Path::new("/sys/class/net").join(iface);
    std::fs::read_link(&sysfs)
        .ok()
        .map(|target| target.to_string_lossy().contains("/virtual/net/"))
        .unwrap_or(false)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn next_ws_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => Some((&trimmed[..idx], &trimmed[idx..])),
        None => Some((trimmed, "")),
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn parse_windows_netsh_interfaces(output: &str) -> Vec<(u32, String, bool)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let Some((idx_str, rest)) = next_ws_token(line) else {
            continue;
        };
        let Some((metric_str, rest)) = next_ws_token(rest) else {
            continue;
        };
        let Some((mtu_str, rest)) = next_ws_token(rest) else {
            continue;
        };
        let Some((state, rest)) = next_ws_token(rest) else {
            continue;
        };
        if idx_str.parse::<u32>().is_err() || mtu_str.parse::<u32>().is_err() {
            continue;
        }
        let Ok(metric) = metric_str.parse::<u32>() else {
            continue;
        };
        let name = rest.trim();
        if name.is_empty() {
            continue;
        }
        let connected = state.eq_ignore_ascii_case("connected") || state == "已连接";
        out.push((metric, name.to_string(), connected));
    }
    out
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn parse_default_physical_interface_from_windows_netsh(output: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for (metric, name, connected) in parse_windows_netsh_interfaces(output) {
        if !connected || is_non_physical_interface(&name) {
            continue;
        }
        match &best {
            Some((best_metric, _)) if metric >= *best_metric => {}
            _ => best = Some((metric, name)),
        }
    }
    best.map(|(_, name)| name)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn parse_external_tun_from_windows_netsh(output: &str) -> Option<String> {
    parse_windows_netsh_interfaces(output)
        .into_iter()
        .find(|(_, name, connected)| *connected && is_external_proxy_tun_name(name))
        .map(|(_, name, _)| name)
}

#[cfg(windows)]
fn query_windows_netsh_interfaces() -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("cmd")
        .args(["/C", "chcp 65001 >nul && netsh interface ipv4 show interfaces"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Detect the lowest-metric UP physical egress interface (e.g. `eth0`, `wlan0`, `WLAN`)
/// so unprivileged proxy/benchmark sockets can bypass conflicting third-party TUN rules.
pub fn detect_default_physical_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let proc_route = std::fs::read_to_string("/proc/net/route").ok()?;
        parse_default_physical_interface_from_proc_route(&proc_route, is_sysfs_virtual_interface)
    }
    #[cfg(windows)]
    {
        let netsh = query_windows_netsh_interfaces()?;
        parse_default_physical_interface_from_windows_netsh(&netsh)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

/// Detect whether another proxy TUN interface (e.g. Clash Verge `Meta`, `utun`) is active.
pub fn detect_external_tun_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(proc_route) = std::fs::read_to_string("/proc/net/route") {
            if let Some(found) = parse_external_tun_from_proc_route(&proc_route) {
                return Some(found);
            }
        }
        let entries = std::fs::read_dir("/sys/class/net").ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_external_proxy_tun_name(&name) && is_sysfs_virtual_interface(&name) {
                let state = std::fs::read_to_string(entry.path().join("operstate"))
                    .unwrap_or_default();
                if !state.trim().eq_ignore_ascii_case("down") {
                    return Some(name);
                }
            }
        }
        None
    }
    #[cfg(windows)]
    {
        let netsh = query_windows_netsh_interfaces()?;
        parse_external_tun_from_windows_netsh(&netsh)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

/// Compile a hardened `mihomo` runtime YAML with forced controller isolation,
/// TUN/DNS fake-ip protection, dual-path `fallback` strategy groups, and user rules.
#[allow(clippy::too_many_arguments)]
/// Reality nodes without an explicit setting get `support-x25519mlkem768: true`
/// (matches Clash Verge; explicit `false` is preserved).
fn default_reality_mlkem(ir: &mut ProxyNodeIR) {
    if let Some(r) = ir.reality_opts.as_mut() {
        if r.support_x25519mlkem768.is_none() {
            r.support_x25519mlkem768 = Some(true);
        }
    }
}

pub fn compile_runtime_yaml(
    routes: &[RouteRecord],
    rules: &[TrafficRuleDto],
    routing_mode: RoutingMode,
    active_route_id: Option<&str>,
    tun_enabled: bool,
    auto_failover: bool,
    mixed_port: u16,
    dns_port: u16,
    controller_addr: &str,
    controller_secret: Option<&str>,
) -> AppResult<CompiledRuntimeConfig> {
    let secret = controller_secret
        .map(ToString::to_string)
        .unwrap_or_else(generate_controller_secret);

    let ru5_enabled = rules
        .iter()
        .find(|r| r.id == "ru5")
        .map(|r| r.enabled)
        .unwrap_or(true);
    let failover_active = auto_failover && ru5_enabled;

    let mut proxy_irs: Vec<ProxyNodeIR> = Vec::new();
    let mut resolved_members: Vec<(String, String)> = Vec::new();
    let mut fallback_groups: Vec<serde_yaml::Value> = Vec::new();
    let mut seen_names = HashSet::new();

    for rec in routes {
        if rec.route.has_cf_fallback {
            // Check if proxy_ir_json stores a DualPath bundle or single ProxyNodeIR.
            if let Ok(pair) = serde_json::from_str::<Vec<ProxyNodeIR>>(&rec.proxy_ir_json) {
                if pair.len() >= 2 {
                    let mut members = Vec::new();
                    for mut p in pair {
                        default_reality_mlkem(&mut p);
                        if seen_names.insert(p.name.clone()) {
                            members.push(p.name.clone());
                            proxy_irs.push(p);
                        } else {
                            p.name = format!("{}-{}", p.name, rec.route.id);
                            seen_names.insert(p.name.clone());
                            members.push(p.name.clone());
                            proxy_irs.push(p);
                        }
                    }
                    let base_group = format!("{} (Tunnel 双路)", rec.route.short_name);
                    let group_name = if seen_names.insert(base_group.clone()) {
                        base_group
                    } else {
                        let dedup = format!("{base_group} ({})", rec.route.id);
                        seen_names.insert(dedup.clone());
                        dedup
                    };

                    let mut grp = serde_yaml::Mapping::new();
                    grp.insert("name".into(), group_name.clone().into());
                    grp.insert(
                        "type".into(),
                        if failover_active { "fallback" } else { "select" }.into(),
                    );
                    if failover_active {
                        grp.insert("url".into(), "https://www.gstatic.com/generate_204".into());
                        grp.insert("interval".into(), 20.into());
                        grp.insert("timeout".into(), 3000.into());
                        grp.insert("lazy".into(), false.into());
                    }
                    grp.insert(
                        "proxies".into(),
                        serde_yaml::Value::Sequence(
                            members.into_iter().map(serde_yaml::Value::String).collect(),
                        ),
                    );
                    fallback_groups.push(serde_yaml::Value::Mapping(grp));
                    resolved_members.push((rec.route.id.clone(), group_name));
                    continue;
                }
            }
        }

        if let Ok(mut ir) = serde_json::from_str::<ProxyNodeIR>(&rec.proxy_ir_json) {
            default_reality_mlkem(&mut ir);
            if !seen_names.insert(ir.name.clone()) {
                ir.name = format!("{} ({})", ir.name, rec.route.id);
                seen_names.insert(ir.name.clone());
            }
            resolved_members.push((rec.route.id.clone(), ir.name.clone()));
            proxy_irs.push(ir);
        }
    }

    // Put the active route first in PROXY / AI-SERVICES select lists while keeping unique names stable.
    if let Some(active_id) = active_route_id {
        if let Some(pos) = resolved_members.iter().position(|(id, _)| id == active_id) {
            let active_entry = resolved_members.remove(pos);
            resolved_members.insert(0, active_entry);
        }
    }

    let compatible_nodes: Vec<String> = resolved_members
        .into_iter()
        .map(|(_, name)| name)
        .collect();

    let mut groups = fallback_groups;
    let use_auto_failover = failover_active && compatible_nodes.len() >= 2;
    let mut proxy_group_members = Vec::with_capacity(compatible_nodes.len() + 2);
    if use_auto_failover {
        let mut auto_grp = serde_yaml::Mapping::new();
        auto_grp.insert("name".into(), "AUTO-FAILOVER".into());
        auto_grp.insert("type".into(), "fallback".into());
        auto_grp.insert("url".into(), "https://www.gstatic.com/generate_204".into());
        auto_grp.insert("interval".into(), 20.into());
        auto_grp.insert("timeout".into(), 3000.into());
        auto_grp.insert("lazy".into(), false.into());
        auto_grp.insert(
            "proxies".into(),
            serde_yaml::Value::Sequence(
                compatible_nodes
                    .iter()
                    .cloned()
                    .map(serde_yaml::Value::String)
                    .collect(),
            ),
        );
        groups.push(serde_yaml::Value::Mapping(auto_grp));
        proxy_group_members.push("AUTO-FAILOVER".to_string());
    }
    proxy_group_members.extend(compatible_nodes.iter().cloned());
    proxy_group_members.push("DIRECT".to_string());

    let mut root = serde_yaml::Mapping::new();
    root.insert("mixed-port".into(), mixed_port.into());
    root.insert("allow-lan".into(), false.into());
    let mode_str = match routing_mode {
        RoutingMode::GlobalProxy => "global",
        _ => "rule",
    };
    root.insert("mode".into(), mode_str.into());
    root.insert("log-level".into(), "warning".into());
    root.insert("ipv6".into(), true.into());

    // Forced controller isolation: NEVER expose TCP external-controller.
    if cfg!(windows) || controller_addr.starts_with(r"\\.\pipe\") {
        root.insert("external-controller-pipe".into(), controller_addr.into());
    } else {
        root.insert("external-controller-unix".into(), controller_addr.into());
    }
    root.insert("secret".into(), secret.clone().into());

    root.insert("unified-delay".into(), true.into());
    root.insert("tcp-concurrent".into(), true.into());
    root.insert("find-process-mode".into(), "strict".into());

    // When Wayline is not driving its own TUN and an external TUN (e.g. Clash Verge Meta)
    // captures default traffic, bind outbound sockets to the physical NIC so latency probes
    // and system-proxy mode do not double-hop through another local TUN.
    if !tun_enabled && detect_external_tun_interface().is_some() {
        if let Some(physical_iface) = detect_default_physical_interface() {
            root.insert("interface-name".into(), physical_iface.into());
        }
    }

    let mut profile = serde_yaml::Mapping::new();
    profile.insert("store-selected".into(), false.into());
    profile.insert("store-fake-ip".into(), true.into());
    root.insert("profile".into(), serde_yaml::Value::Mapping(profile));

    // Sniffer configuration
    let mut sniff_map = serde_yaml::Mapping::new();
    let mut http_sniff = serde_yaml::Mapping::new();
    http_sniff.insert(
        "ports".into(),
        serde_yaml::Value::Sequence(vec![80.into(), "8080-8880".into()]),
    );
    http_sniff.insert("override-destination".into(), true.into());
    sniff_map.insert("HTTP".into(), serde_yaml::Value::Mapping(http_sniff));

    let mut tls_sniff = serde_yaml::Mapping::new();
    tls_sniff.insert("ports".into(), serde_yaml::Value::Sequence(vec![443.into(), 8443.into()]));
    sniff_map.insert("TLS".into(), serde_yaml::Value::Mapping(tls_sniff.clone()));
    sniff_map.insert("QUIC".into(), serde_yaml::Value::Mapping(tls_sniff));

    let mut sniffer = serde_yaml::Mapping::new();
    sniffer.insert("enable".into(), true.into());
    sniffer.insert("parse-pure-ip".into(), true.into());
    sniffer.insert("sniff".into(), serde_yaml::Value::Mapping(sniff_map));
    root.insert("sniffer".into(), serde_yaml::Value::Mapping(sniffer));

    // TUN configuration
    let mut tun = serde_yaml::Mapping::new();
    tun.insert("enable".into(), tun_enabled.into());
    #[cfg(windows)]
    tun.insert("device".into(), "Wayline".into());
    #[cfg(target_os = "linux")]
    tun.insert("device".into(), "wl-tun0".into());
    tun.insert(
        "stack".into(),
        if cfg!(target_os = "linux") {
            "gvisor"
        } else {
            "system"
        }
        .into(),
    );
    tun.insert(
        "dns-hijack".into(),
        serde_yaml::Value::Sequence(vec!["any:53".into(), "tcp://any:53".into()]),
    );
    tun.insert("auto-route".into(), true.into());
    tun.insert("auto-detect-interface".into(), true.into());
    tun.insert("strict-route".into(), (!cfg!(target_os = "linux")).into());
    #[cfg(target_os = "linux")]
    tun.insert(
        "route-exclude-address".into(),
        serde_yaml::Value::Sequence(vec!["100.64.0.0/10".into(), "fd7a:115c:a1e0::/48".into()]),
    );
    root.insert("tun".into(), serde_yaml::Value::Mapping(tun));

    // DNS configuration (Fake-IP + DoH)
    let mut dns = serde_yaml::Mapping::new();
    dns.insert("enable".into(), true.into());
    dns.insert("ipv6".into(), true.into());
    dns.insert("listen".into(), format!("127.0.0.1:{dns_port}").into());
    dns.insert("enhanced-mode".into(), "fake-ip".into());
    dns.insert("fake-ip-range".into(), "198.18.0.1/16".into());
    dns.insert("fake-ip-range6".into(), "2001:2::0/64".into());
    dns.insert("use-hosts".into(), true.into());
    dns.insert("use-system-hosts".into(), true.into());
    dns.insert(
        "fake-ip-filter".into(),
        serde_yaml::Value::Sequence(vec![
            "*.lan".into(),
            "*.local".into(),
            "+.stun.*.*".into(),
            "localhost.ptlogin2.qq.com".into(),
            "+.tailscale.com".into(),
            "+.tailscale.io".into(),
            "+.ts.net".into(),
        ]),
    );
    dns.insert("respect-rules".into(), false.into());
    dns.insert(
        "default-nameserver".into(),
        serde_yaml::Value::Sequence(vec!["223.5.5.5".into(), "119.29.29.29".into()]),
    );
    // Use IP-based DoH (port 443) for proxy server and direct lookups so external TUN
    // `dns-hijack: any:53` rules cannot return Fake-IPs (`198.18.0.x`) for proxy domains.
    dns.insert(
        "proxy-server-nameserver".into(),
        serde_yaml::Value::Sequence(vec![
            "https://223.5.5.5/dns-query".into(),
            "https://223.6.6.6/dns-query".into(),
            "https://1.12.12.12/dns-query".into(),
        ]),
    );
    dns.insert(
        "direct-nameserver".into(),
        serde_yaml::Value::Sequence(vec![
            "https://223.5.5.5/dns-query".into(),
            "https://223.6.6.6/dns-query".into(),
        ]),
    );
    dns.insert(
        "nameserver".into(),
        serde_yaml::Value::Sequence(vec![
            "https://dns.alidns.com/dns-query".into(),
            "https://doh.pub/dns-query".into(),
        ]),
    );
    dns.insert(
        "fallback".into(),
        serde_yaml::Value::Sequence(vec![
            "https://1.1.1.1/dns-query".into(),
            "https://dns.google/dns-query".into(),
        ]),
    );
    let mut fallback_filter = serde_yaml::Mapping::new();
    fallback_filter.insert("geoip".into(), false.into());
    dns.insert(
        "fallback-filter".into(),
        serde_yaml::Value::Mapping(fallback_filter),
    );
    root.insert("dns".into(), serde_yaml::Value::Mapping(dns));

    // Proxies
    let proxies_val = serde_yaml::to_value(&proxy_irs).map_err(|e| AppError::KernelError {
        message: format!("failed to serialize proxy IRs: {e}"),
    })?;
    root.insert("proxies".into(), proxies_val);

    // Proxy groups: fallback groups + PROXY + AI-SERVICES
    let mut proxy_select = serde_yaml::Mapping::new();
    proxy_select.insert("name".into(), "PROXY".into());
    proxy_select.insert("type".into(), "select".into());
    proxy_select.insert(
        "proxies".into(),
        serde_yaml::Value::Sequence(
            proxy_group_members
                .iter()
                .cloned()
                .map(serde_yaml::Value::String)
                .collect(),
        ),
    );
    groups.push(serde_yaml::Value::Mapping(proxy_select));

    let mut ai_select = serde_yaml::Mapping::new();
    ai_select.insert("name".into(), "AI-SERVICES".into());
    ai_select.insert("type".into(), "select".into());
    let mut ai_members = Vec::with_capacity(compatible_nodes.len() + 3);
    if use_auto_failover {
        ai_members.push("AUTO-FAILOVER".to_string());
    }
    ai_members.extend(compatible_nodes);
    ai_members.push("PROXY".to_string());
    ai_members.push("DIRECT".to_string());
    ai_select.insert(
        "proxies".into(),
        serde_yaml::Value::Sequence(
            ai_members
                .into_iter()
                .map(serde_yaml::Value::String)
                .collect(),
        ),
    );
    groups.push(serde_yaml::Value::Mapping(ai_select));
    root.insert("proxy-groups".into(), serde_yaml::Value::Sequence(groups));

    // Rules
    let compiled_rules = compile_rules(rules, routing_mode);
    root.insert(
        "rules".into(),
        serde_yaml::Value::Sequence(
            compiled_rules
                .into_iter()
                .map(serde_yaml::Value::String)
                .collect(),
        ),
    );

    let yaml = serde_yaml::to_string(&serde_yaml::Value::Mapping(root)).map_err(|e| {
        AppError::KernelError {
            message: format!("failed to render runtime YAML: {e}"),
        }
    })?;

    Ok(CompiledRuntimeConfig {
        yaml,
        controller_addr: controller_addr.to_string(),
        controller_secret: secret,
        mixed_port,
        dns_port,
    })
}

fn policy_target(policy: TrafficPolicy) -> &'static str {
    match policy {
        TrafficPolicy::Proxy => "PROXY",
        TrafficPolicy::Direct => "DIRECT",
        TrafficPolicy::Reject => "REJECT",
    }
}

fn compile_rules(rules: &[TrafficRuleDto], routing_mode: RoutingMode) -> Vec<String> {
    let mut out = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if matches!(rule.id.as_str(), "ru1" | "ru2" | "ru5")
            || rule.match_pattern == "FALLBACK,AUTO"
            || rule.match_pattern.starts_with("GEOIP,")
        {
            continue;
        }
        let target = policy_target(rule.policy);
        if let Some(prefix) = rule.match_pattern.strip_suffix(",no-resolve") {
            out.push(format!("{prefix},{target},no-resolve"));
        } else {
            out.push(format!("{},{target}", rule.match_pattern));
        }
    }

    let ru1_rule = rules.iter().find(|r| r.id == "ru1");
    let ru1_enabled = ru1_rule.map(|r| r.enabled).unwrap_or(true);
    if ru1_enabled {
        let ai_target = match ru1_rule.map(|r| r.policy) {
            Some(TrafficPolicy::Direct) => "DIRECT",
            Some(TrafficPolicy::Reject) => "REJECT",
            _ => "AI-SERVICES",
        };
        out.push(format!("DOMAIN-SUFFIX,openai.com,{ai_target}"));
        out.push(format!("DOMAIN-SUFFIX,anthropic.com,{ai_target}"));
        out.push(format!("DOMAIN-SUFFIX,claude.ai,{ai_target}"));
        out.push(format!(
            "DOMAIN-SUFFIX,generativelanguage.googleapis.com,{ai_target}"
        ));
    }

    if matches!(routing_mode, RoutingMode::Streaming) {
        out.push("DOMAIN-SUFFIX,netflix.com,PROXY".to_string());
        out.push("DOMAIN-SUFFIX,youtube.com,PROXY".to_string());
        out.push("DOMAIN-SUFFIX,disneyplus.com,PROXY".to_string());
    }

    // Always bypass Tailscale CGNAT/ULA and control-plane domains so TUN never loops Tailscale traffic.
    out.push("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string());
    out.push("IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve".to_string());
    out.push("DOMAIN-SUFFIX,ts.net,DIRECT".to_string());
    out.push("DOMAIN-SUFFIX,tailscale.com,DIRECT".to_string());
    out.push("DOMAIN-SUFFIX,tailscale.io,DIRECT".to_string());

    let ru2_rule = rules.iter().find(|r| r.id == "ru2");
    let ru2_enabled = ru2_rule.map(|r| r.enabled).unwrap_or(true);
    if ru2_enabled {
        // Offline LAN & private CIDR bypass (avoids requiring MMDB geoip download at boot)
        out.push("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string());
        out.push("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string());
        out.push("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string());
        out.push("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string());
        out.push("DOMAIN-SUFFIX,local,DIRECT".to_string());
        out.push("DOMAIN-SUFFIX,lan,DIRECT".to_string());

        if !matches!(routing_mode, RoutingMode::GlobalProxy) {
            let cn_target = ru2_rule
                .map(|r| policy_target(r.policy))
                .unwrap_or("DIRECT");
            for cn_domain in [
                "cn",
                "baidu.com",
                "qq.com",
                "weixin.qq.com",
                "bilibili.com",
                "taobao.com",
                "jd.com",
                "alipay.com",
                "zhihu.com",
                "163.com",
            ] {
                out.push(format!("DOMAIN-SUFFIX,{cn_domain},{cn_target}"));
            }
        }
    }

    out.push("MATCH,PROXY".to_string());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_malicious_top_level_fields_from_clash_yaml() {
        let malicious_yaml = r#"
external-controller: 0.0.0.0:9090
allow-lan: true
secret: "attacker-secret"
script:
  code: "os.execute('rm -rf /')"
proxies:
  - name: "Tokyo-Safe-01"
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: "11111111-1111-1111-1111-111111111111"
    tls: true
    udp: true
    network: tcp
    flow: xtls-rprx-vision
    servername: www.microsoft.com
    reality-opts:
      public-key: "pub123"
      short-id: "abcd"
  - name: "Bad-Exec-Proxy"
    type: external-script
    server: 127.0.0.1
    port: 8080
"#;
        let routes = parse_subscription_payload("sub-test", "VLESS Reality", malicious_yaml)
            .expect("valid whitelist node extracted");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].route.name, "Tokyo-Safe-01");

        let compiled = compile_runtime_yaml(
            &routes,
            &[],
            RoutingMode::SmartSplit,
            Some(&routes[0].route.id),
            true,
            true,
            17897,
            11053,
            "/var/run/wayline/mihomo.sock",
            None,
        )
        .unwrap();

        assert!(!compiled.yaml.contains("0.0.0.0:9090"));
        assert!(!compiled.yaml.contains("attacker-secret"));
        assert!(compiled.yaml.contains("allow-lan: false"));
        assert!(compiled.yaml.contains("mixed-port: 17897"));
        assert!(compiled.yaml.contains("127.0.0.1:11053"));
        assert!(
            compiled.yaml.contains("external-controller-unix:")
                || compiled.yaml.contains("external-controller-pipe:")
        );
        assert_eq!(compiled.controller_secret.len(), 64);
    }

    #[test]
    fn parses_base64_uri_subscription_and_builds_dual_path_fallback() {
        let raw_uris = "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=reality&pbk=PUBKEY&sid=01ab&sni=www.microsoft.com&type=tcp#Tokyo-Edge-01\ntrojan://secretpass@198.51.100.20:443?sni=sg.example.com#Singapore-Pro";
        let b64 = B64_STD.encode(raw_uris.as_bytes());
        let routes = parse_subscription_payload("sub-b64", "VLESS Reality", &b64).unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].route.city, "东京");
        assert_eq!(routes[1].route.city, "新加坡");

        let (p1, p2) = build_dual_path_nodes(&DualPathSpec {
            display_name: "Tokyo-Edge-01".to_string(),
            server_host: "198.51.100.24".to_string(),
            uuid: "22222222-2222-2222-2222-222222222222".to_string(),
            reality_public_key: "PUB".to_string(),
            reality_short_id: "1a2b".to_string(),
            reality_sni: "www.microsoft.com".to_string(),
            tunnel_domain: "tunnel.wayline-edge.example.com".to_string(),
            ws_path: "/wl-ws".to_string(),
        });
        assert_eq!(p1.name, "Tokyo-Edge-01__primary");
        assert_eq!(p2.name, "Tokyo-Edge-01__cf_tunnel");
        assert_eq!(p2.network.as_deref(), Some("ws"));
    }

    #[test]
    fn reality_nodes_default_mlkem_true_and_keep_explicit_false() {
        let uri = "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=reality&pbk=PUBKEY&sid=01ab&sni=www.microsoft.com&type=tcp#Reality-A";
        let routes = parse_subscription_payload("sub-r", "R", uri).unwrap();
        let compile = |routes: &[RouteRecord]| {
            compile_runtime_yaml(
                routes,
                &[],
                RoutingMode::SmartSplit,
                None,
                false,
                false,
                17899,
                11055,
                "127.0.0.1:19090",
                None,
            )
            .unwrap()
            .yaml
        };
        assert!(compile(&routes).contains("support-x25519mlkem768: true"));

        let mut explicit = routes.clone();
        let mut ir: ProxyNodeIR = serde_json::from_str(&explicit[0].proxy_ir_json).unwrap();
        ir.reality_opts.as_mut().unwrap().support_x25519mlkem768 = Some(false);
        explicit[0].proxy_ir_json = serde_json::to_string(&ir).unwrap();
        let yaml = compile(&explicit);
        assert!(yaml.contains("support-x25519mlkem768: false"));
        assert!(!yaml.contains("support-x25519mlkem768: true"));
    }

    #[test]
    fn parses_ss_sip002_and_avoids_geoip_rules() {
        let cred = B64_URL.encode(b"aes-256-gcm:my-secret-pw");
        let ss_uri = format!("ss://{cred}@1.2.3.4:8388#HK-SS-Test");
        let routes = parse_subscription_payload("sub-ss", "SS", &ss_uri).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].route.name, "HK-SS-Test");
        let ir: ProxyNodeIR = serde_json::from_str(&routes[0].proxy_ir_json).unwrap();
        assert_eq!(ir.proxy_type, "ss");
        assert_eq!(ir.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(ir.password.as_deref(), Some("my-secret-pw"));

        let compiled = compile_runtime_yaml(
            &routes,
            &[],
            RoutingMode::SmartSplit,
            Some(&routes[0].route.id),
            false,
            true,
            17898,
            11054,
            r"\\.\pipe\wayline-mihomo",
            None,
        )
        .unwrap();
        assert!(!compiled.yaml.contains("GEOIP,"));
        assert!(compiled.yaml.contains("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"));
    }

    #[test]
    fn parses_extended_uris_and_honors_rule_toggles() {
        let uris = [
            "vless://11111111-1111-1111-1111-111111111111@203.0.113.1:8080?security=none&type=tcp#Plain-VLESS",
            "trojan://p%40ss%3Aword@203.0.113.2:443?sni=cdn.example.com&insecure=1&alpn=h2,http/1.1#Trojan-Edge",
            "vmess://22222222-2222-2222-2222-222222222222@203.0.113.3:443?encryption=auto&type=ws&security=tls&sni=ws.example.com&path=%2Fws&allowInsecure=true&alpn=h2#VMess-Std",
        ]
        .join("\n");
        let mut routes = parse_subscription_payload("sub-ext", "Auto", &uris).unwrap();
        assert_eq!(routes.len(), 3);

        let ir_vless: ProxyNodeIR = serde_json::from_str(&routes[0].proxy_ir_json).unwrap();
        assert_eq!(ir_vless.tls, Some(false));
        assert_eq!(routes[0].route.protocol, "VLESS");

        let ir_trojan: ProxyNodeIR = serde_json::from_str(&routes[1].proxy_ir_json).unwrap();
        assert_eq!(ir_trojan.password.as_deref(), Some("p@ss:word"));
        assert_eq!(ir_trojan.skip_cert_verify, Some(true));
        assert_eq!(
            ir_trojan.alpn,
            Some(vec!["h2".to_string(), "http/1.1".to_string()])
        );

        let ir_vmess: ProxyNodeIR = serde_json::from_str(&routes[2].proxy_ir_json).unwrap();
        assert_eq!(ir_vmess.uuid.as_deref(), Some("22222222-2222-2222-2222-222222222222"));
        assert_eq!(ir_vmess.tls, Some(true));
        assert_eq!(ir_vmess.skip_cert_verify, Some(true));
        assert_eq!(ir_vmess.ws_opts.as_ref().map(|w| w.path.as_str()), Some("/ws"));

        // Duplicate name across subscriptions gets deterministic resolved name
        let mut dup = routes[0].clone();
        dup.route.id = "r-sub-dup001".to_string();
        routes.push(dup);
        let name_map = resolve_route_proxy_names(&routes);
        assert_eq!(name_map.get(&routes[0].route.id).map(String::as_str), Some("Plain-VLESS"));
        assert_eq!(
            name_map.get("r-sub-dup001").map(String::as_str),
            Some("Plain-VLESS (r-sub-dup001)")
        );

        let rules = vec![
            TrafficRuleDto {
                id: "ru1".to_string(),
                kind: wl_core::models::RuleKind::BuiltinGroup,
                name: "AI".to_string(),
                description: String::new(),
                match_pattern: "DOMAIN-SUFFIX,openai.com".to_string(),
                policy: TrafficPolicy::Proxy,
                enabled: false,
                priority: 10,
                updated_at: 0,
            },
            TrafficRuleDto {
                id: "ru2".to_string(),
                kind: wl_core::models::RuleKind::BuiltinGroup,
                name: "CN".to_string(),
                description: String::new(),
                match_pattern: "GEOIP,CN".to_string(),
                policy: TrafficPolicy::Direct,
                enabled: false,
                priority: 20,
                updated_at: 0,
            },
            TrafficRuleDto {
                id: "ru5".to_string(),
                kind: wl_core::models::RuleKind::BuiltinGroup,
                name: "Failover".to_string(),
                description: String::new(),
                match_pattern: "FALLBACK,AUTO".to_string(),
                policy: TrafficPolicy::Proxy,
                enabled: false,
                priority: 50,
                updated_at: 0,
            },
        ];

        let compiled = compile_runtime_yaml(
            &routes,
            &rules,
            RoutingMode::AiDedicated,
            Some("r-sub-dup001"),
            false,
            false,
            17901,
            11055,
            "/tmp/test-mihomo.sock",
            Some("fixed-secret"),
        )
        .unwrap();

        assert!(!compiled.yaml.contains("openai.com"));
        assert!(!compiled.yaml.contains("claude.ai"));
        assert!(!compiled.yaml.contains("baidu.com"));
        assert!(!compiled.yaml.contains("AUTO-FAILOVER"));
        assert!(compiled.yaml.contains("Plain-VLESS (r-sub-dup001)"));
        assert!(compiled.yaml.contains("Trojan-Edge"));
        assert!(compiled.yaml.contains("proxy-server-nameserver"));
        assert!(compiled.yaml.contains("https://223.5.5.5/dns-query"));
        assert!(compiled.yaml.contains("fallback-filter:"));
        assert!(compiled.yaml.contains("geoip: false"));
        assert!(compiled.yaml.contains("store-selected: false"));

        // Verify AUTO-FAILOVER is placed first in both PROXY and AI-SERVICES when enabled
        let compiled_failover = compile_runtime_yaml(
            &routes,
            &[],
            RoutingMode::SmartSplit,
            Some("r-sub-dup001"),
            false,
            true,
            17902,
            11056,
            "/tmp/test-mihomo-failover.sock",
            Some("fixed-secret"),
        )
        .unwrap();
        let doc: serde_yaml::Value = serde_yaml::from_str(&compiled_failover.yaml).unwrap();
        let groups = doc.get("proxy-groups").and_then(|v| v.as_sequence()).unwrap();
        for gname in ["PROXY", "AI-SERVICES"] {
            let grp = groups
                .iter()
                .find(|g| g.get("name").and_then(|v| v.as_str()) == Some(gname))
                .unwrap();
            let first = grp
                .get("proxies")
                .and_then(|v| v.as_sequence())
                .and_then(|s| s.first())
                .and_then(|v| v.as_str());
            assert_eq!(first, Some("AUTO-FAILOVER"), "{gname} must prioritize AUTO-FAILOVER first");
        }
    }

    #[test]
    fn parses_proc_net_route_for_physical_egress_and_external_tun() {
        let with_meta = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t011FA8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
Meta\t000012C6\t00000000\t0001\t0\t0\t0\tFCFFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_default_physical_interface_from_proc_route(with_meta, |_| false).as_deref(),
            Some("eth0")
        );
        assert_eq!(
            parse_external_tun_from_proc_route(with_meta).as_deref(),
            Some("Meta")
        );

        let clean_host = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t011FA8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";
        assert_eq!(
            parse_default_physical_interface_from_proc_route(clean_host, |_| false).as_deref(),
            Some("wlan0")
        );
        assert_eq!(parse_external_tun_from_proc_route(clean_host), None);
    }

    #[test]
    fn parses_windows_netsh_for_physical_egress_and_external_tun() {
        let with_meta = "\
Idx     Met         MTU          State                Name
---  ----------  ----------  ------------  ---------------------------
  1          75  4294967295  connected     Loopback Pseudo-Interface 1
 36           0        9000  connected     Meta
 17          40        1500  connected     WLAN
  8          65        1500  disconnected  蓝牙网络连接
 12          25        1500  disconnected  本地连接* 1
  7           5        1500  disconnected  以太网
 18          25        1500  disconnected  本地连接* 2
";
        assert_eq!(
            parse_default_physical_interface_from_windows_netsh(with_meta).as_deref(),
            Some("WLAN")
        );
        assert_eq!(
            parse_external_tun_from_windows_netsh(with_meta).as_deref(),
            Some("Meta")
        );

        let with_wayline_tun = "\
Idx     Met         MTU          State                Name
---  ----------  ----------  ------------  ---------------------------
  1          75  4294967295  connected     Loopback Pseudo-Interface 1
 42           0        9000  connected     Wayline
  7           5        1500  connected     以太网
 17          40        1500  connected     WLAN
";
        assert_eq!(
            parse_default_physical_interface_from_windows_netsh(with_wayline_tun).as_deref(),
            Some("以太网")
        );
        assert_eq!(
            parse_external_tun_from_windows_netsh(with_wayline_tun),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_tun_disables_strict_route_and_excludes_tailscale() {
        let routes = parse_subscription_payload(
            "sub-tun",
            "Auto",
            "vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?security=reality&pbk=PUBKEY&sid=01ab&sni=www.microsoft.com#Test-Node",
        )
        .unwrap();
        let compiled = compile_runtime_yaml(
            &routes,
            &[],
            RoutingMode::SmartSplit,
            Some(&routes[0].route.id),
            true,
            false,
            17898,
            11054,
            "/tmp/test-tun.sock",
            Some("secret"),
        )
        .unwrap();
        let doc: serde_yaml::Value = serde_yaml::from_str(&compiled.yaml).unwrap();
        let tun = doc.get("tun").and_then(|v| v.as_mapping()).unwrap();
        assert_eq!(tun.get("enable").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(tun.get("stack").and_then(|v| v.as_str()), Some("gvisor"));
        assert_eq!(tun.get("strict-route").and_then(|v| v.as_bool()), Some(false));
        let excludes: Vec<&str> = tun
            .get("route-exclude-address")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(excludes.contains(&"100.64.0.0/10"));
        let dns = doc.get("dns").and_then(|v| v.as_mapping()).unwrap();
        assert_eq!(dns.get("ipv6").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            dns.get("fake-ip-range6").and_then(|v| v.as_str()),
            Some("2001:2::0/64")
        );
    }
}
