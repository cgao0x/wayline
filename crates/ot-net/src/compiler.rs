use std::collections::{BTreeMap, HashSet};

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

use ot_core::models::{
    RouteNode, RouteRecord, RouteSource, RoutingMode, TrafficPolicy, TrafficRuleDto,
};
use ot_core::{AppError, AppResult};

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
        return parse_vmess_json_uri(authority_and_path);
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

    let (uuid, password) = if normalized_type == "vless" {
        (Some(userinfo.to_string()), None)
    } else {
        (None, Some(userinfo.to_string()))
    };

    Some(ProxyNodeIR {
        name,
        proxy_type: normalized_type,
        server,
        port,
        uuid,
        password,
        cipher: None,
        network,
        tls: Some(security.as_deref() != Some("none")),
        udp: Some(true),
        flow: params.get("flow").cloned(),
        servername: params.get("sni").cloned(),
        sni: params.get("sni").cloned(),
        client_fingerprint: params.get("fp").cloned(),
        reality_opts,
        ws_opts,
        skip_cert_verify: None,
        alpn: None,
    })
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
        "vless" => "VLESS TLS".to_string(),
        "hysteria2" => "Hysteria2".to_string(),
        "trojan" => "Trojan TLS".to_string(),
        "anytls" => "AnyTLS".to_string(),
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

/// Compile a hardened `mihomo` runtime YAML with forced controller isolation,
/// TUN/DNS fake-ip protection, dual-path `fallback` strategy groups, and user rules.
pub fn compile_runtime_yaml(
    routes: &[RouteRecord],
    rules: &[TrafficRuleDto],
    routing_mode: RoutingMode,
    active_route_id: Option<&str>,
    tun_enabled: bool,
    controller_addr: &str,
    controller_secret: Option<&str>,
) -> AppResult<CompiledRuntimeConfig> {
    let secret = controller_secret
        .map(ToString::to_string)
        .unwrap_or_else(generate_controller_secret);

    let mut proxy_irs: Vec<ProxyNodeIR> = Vec::new();
    let mut proxy_group_members: Vec<String> = Vec::new();
    let mut fallback_groups: Vec<serde_yaml::Value> = Vec::new();
    let mut seen_names = HashSet::new();

    // Put the active route first in PROXY select list if present.
    let mut ordered_routes: Vec<&RouteRecord> = routes.iter().collect();
    if let Some(active_id) = active_route_id {
        ordered_routes.sort_by_key(|r| if r.route.id == active_id { 0 } else { 1 });
    }

    for rec in ordered_routes {
        if rec.route.has_cf_fallback {
            // Check if proxy_ir_json stores a DualPath bundle or single ProxyNodeIR.
            if let Ok(pair) = serde_json::from_str::<Vec<ProxyNodeIR>>(&rec.proxy_ir_json) {
                if pair.len() >= 2 {
                    let group_name = format!("{} (Tunnel 双路)", rec.route.short_name);
                    let mut members = Vec::new();
                    for mut p in pair {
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
                    let mut grp = serde_yaml::Mapping::new();
                    grp.insert("name".into(), group_name.clone().into());
                    grp.insert("type".into(), "fallback".into());
                    grp.insert("url".into(), "https://www.gstatic.com/generate_204".into());
                    grp.insert("interval".into(), 20.into());
                    grp.insert("timeout".into(), 3000.into());
                    grp.insert("lazy".into(), false.into());
                    grp.insert(
                        "proxies".into(),
                        serde_yaml::Value::Sequence(
                            members.into_iter().map(serde_yaml::Value::String).collect(),
                        ),
                    );
                    fallback_groups.push(serde_yaml::Value::Mapping(grp));
                    proxy_group_members.push(group_name);
                    continue;
                }
            }
        }

        if let Ok(mut ir) = serde_json::from_str::<ProxyNodeIR>(&rec.proxy_ir_json) {
            if !seen_names.insert(ir.name.clone()) {
                ir.name = format!("{} ({})", ir.name, rec.route.id);
                seen_names.insert(ir.name.clone());
            }
            proxy_group_members.push(ir.name.clone());
            proxy_irs.push(ir);
        }
    }

    if proxy_group_members.is_empty() {
        proxy_group_members.push("DIRECT".to_string());
    } else {
        proxy_group_members.push("DIRECT".to_string());
    }

    let mut root = serde_yaml::Mapping::new();
    root.insert("mixed-port".into(), 7897.into());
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

    let mut profile = serde_yaml::Mapping::new();
    profile.insert("store-selected".into(), true.into());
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
    tun.insert(
        "stack".into(),
        if cfg!(target_os = "linux") {
            "mixed"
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
    tun.insert("strict-route".into(), true.into());
    root.insert("tun".into(), serde_yaml::Value::Mapping(tun));

    // DNS configuration (Fake-IP + DoH)
    let mut dns = serde_yaml::Mapping::new();
    dns.insert("enable".into(), true.into());
    dns.insert("listen".into(), "127.0.0.1:1053".into());
    dns.insert("enhanced-mode".into(), "fake-ip".into());
    dns.insert("fake-ip-range".into(), "198.18.0.1/16".into());
    dns.insert(
        "fake-ip-filter".into(),
        serde_yaml::Value::Sequence(vec![
            "*.lan".into(),
            "*.local".into(),
            "+.stun.*.*".into(),
            "localhost.ptlogin2.qq.com".into(),
        ]),
    );
    dns.insert(
        "default-nameserver".into(),
        serde_yaml::Value::Sequence(vec!["223.5.5.5".into(), "119.29.29.29".into()]),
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
    root.insert("dns".into(), serde_yaml::Value::Mapping(dns));

    // Proxies
    let proxies_val = serde_yaml::to_value(&proxy_irs).map_err(|e| AppError::KernelError {
        message: format!("failed to serialize proxy IRs: {e}"),
    })?;
    root.insert("proxies".into(), proxies_val);

    // Proxy groups: fallback groups + PROXY + AI-SERVICES
    let mut groups = fallback_groups;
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
    let mut ai_members = vec!["PROXY".to_string()];
    for m in &proxy_group_members {
        if m != "DIRECT" && !ai_members.contains(m) {
            ai_members.insert(0, m.clone());
            break;
        }
    }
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
    })
}

fn compile_rules(rules: &[TrafficRuleDto], routing_mode: RoutingMode) -> Vec<String> {
    let mut out = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let target = match rule.policy {
            TrafficPolicy::Proxy => "PROXY",
            TrafficPolicy::Direct => "DIRECT",
            TrafficPolicy::Reject => "REJECT",
        };
        if rule.match_pattern == "FALLBACK,AUTO" || rule.match_pattern.starts_with("GEOIP,") {
            continue;
        }
        out.push(format!("{},{}", rule.match_pattern, target));
    }

    match routing_mode {
        RoutingMode::AiDedicated => {
            out.push("DOMAIN-SUFFIX,openai.com,AI-SERVICES".to_string());
            out.push("DOMAIN-SUFFIX,anthropic.com,AI-SERVICES".to_string());
            out.push("DOMAIN-SUFFIX,claude.ai,AI-SERVICES".to_string());
            out.push("DOMAIN-SUFFIX,generativelanguage.googleapis.com,AI-SERVICES".to_string());
        }
        RoutingMode::Streaming => {
            out.push("DOMAIN-SUFFIX,netflix.com,PROXY".to_string());
            out.push("DOMAIN-SUFFIX,youtube.com,PROXY".to_string());
            out.push("DOMAIN-SUFFIX,disneyplus.com,PROXY".to_string());
        }
        RoutingMode::SmartSplit | RoutingMode::GlobalProxy => {
            out.push("DOMAIN-SUFFIX,openai.com,AI-SERVICES".to_string());
            out.push("DOMAIN-SUFFIX,anthropic.com,AI-SERVICES".to_string());
            out.push("DOMAIN-SUFFIX,claude.ai,AI-SERVICES".to_string());
        }
    }

    // Offline LAN & private CIDR bypass (avoids requiring MMDB geoip download at boot)
    out.push("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string());
    out.push("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string());
    out.push("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string());
    out.push("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string());
    out.push("DOMAIN-SUFFIX,local,DIRECT".to_string());
    out.push("DOMAIN-SUFFIX,lan,DIRECT".to_string());

    if !matches!(routing_mode, RoutingMode::GlobalProxy) {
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
            out.push(format!("DOMAIN-SUFFIX,{cn_domain},DIRECT"));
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
            "/var/run/opentruth/mihomo.sock",
            None,
        )
        .unwrap();

        assert!(!compiled.yaml.contains("0.0.0.0:9090"));
        assert!(!compiled.yaml.contains("attacker-secret"));
        assert!(compiled.yaml.contains("allow-lan: false"));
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
            tunnel_domain: "tunnel.opentruth-edge.example.com".to_string(),
            ws_path: "/ot-ws".to_string(),
        });
        assert_eq!(p1.name, "Tokyo-Edge-01__primary");
        assert_eq!(p2.name, "Tokyo-Edge-01__cf_tunnel");
        assert_eq!(p2.network.as_deref(), Some("ws"));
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
            r"\\.\pipe\opentruth-mihomo",
            None,
        )
        .unwrap();
        assert!(!compiled.yaml.contains("GEOIP,"));
        assert!(compiled.yaml.contains("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"));
    }
}
