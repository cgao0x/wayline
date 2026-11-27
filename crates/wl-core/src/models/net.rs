use serde::{Deserialize, Serialize};
use specta::Type;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    SmartSplit,
    AiDedicated,
    Streaming,
    GlobalProxy,
}

impl RoutingMode {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::SmartSplit => "smart_split",
            Self::AiDedicated => "ai_dedicated",
            Self::Streaming => "streaming",
            Self::GlobalProxy => "global_proxy",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "smart_split" => Some(Self::SmartSplit),
            "ai_dedicated" => Some(Self::AiDedicated),
            "streaming" => Some(Self::Streaming),
            "global_proxy" => Some(Self::GlobalProxy),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum RouteSource {
    PublicEdge,
    SelfHosted,
    Subscription,
}

impl RouteSource {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::PublicEdge => "public_edge",
            Self::SelfHosted => "self_hosted",
            Self::Subscription => "subscription",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "public_edge" => Some(Self::PublicEdge),
            "self_hosted" => Some(Self::SelfHosted),
            "subscription" => Some(Self::Subscription),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct RouteNode {
    pub id: String,
    pub name: String,
    pub short_name: String,
    pub source: RouteSource,
    pub subscription_id: Option<String>,
    pub server_id: Option<String>,
    pub protocol: String,
    pub scene: String,
    pub city: String,
    pub latency_ms: Option<u32>,
    pub has_cf_fallback: bool,
    pub active_path: Option<String>,
}

/// Internal DB/compiler representation carrying sanitized proxy IR JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRecord {
    pub route: RouteNode,
    pub proxy_ir_json: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct SubscriptionInfo {
    pub id: String,
    pub name: String,
    pub url_masked: String,
    pub preferred_proto: String,
    pub node_count: u32,
    pub updated_at: i64,
}

/// Internal subscription record including Keyring reference and HTTP ETag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionRecord {
    pub info: SubscriptionInfo,
    pub url_key_ref: String,
    pub etag: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct NetworkSnapshot {
    pub connected: bool,
    pub routing_mode: RoutingMode,
    pub active_route_id: Option<String>,
    pub tun_enabled: bool,
    pub system_proxy_enabled: bool,
    pub auto_failover: bool,
    pub routes: Vec<RouteNode>,
    pub subscriptions: Vec<SubscriptionInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum BenchProgressEvent {
    Started {
        total: u32,
    },
    NodeResult {
        route_id: String,
        latency_ms: Option<u32>,
        done: u32,
        total: u32,
    },
    Finished {
        elapsed_ms: u64,
    },
}
