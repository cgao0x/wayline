use serde::{Deserialize, Serialize};
use specta::Type;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum TrafficPolicy {
    Proxy,
    Direct,
    Reject,
}

impl TrafficPolicy {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Direct => "direct",
            Self::Reject => "reject",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "proxy" => Some(Self::Proxy),
            "direct" => Some(Self::Direct),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    BuiltinGroup,
    DomainOverride,
    ProcessOverride,
}

impl RuleKind {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::BuiltinGroup => "builtin_group",
            Self::DomainOverride => "domain_override",
            Self::ProcessOverride => "process_override",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "builtin_group" => Some(Self::BuiltinGroup),
            "domain_override" => Some(Self::DomainOverride),
            "process_override" => Some(Self::ProcessOverride),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct TrafficRuleDto {
    pub id: String,
    pub kind: RuleKind,
    pub name: String,
    pub description: String,
    pub match_pattern: String,
    pub policy: TrafficPolicy,
    pub enabled: bool,
    pub priority: i32,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ActiveConnectionItem {
    pub id: String,
    pub target_host: String,
    pub process_name: String,
    pub exit_node: String,
    pub protocol: String,
    pub down_bps: u64,
    pub up_bps: u64,
    pub policy: TrafficPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct TrafficFrame {
    pub timestamp_ms: i64,
    pub down_bps: u64,
    pub up_bps: u64,
    pub active_conn_count: u32,
    pub blocked_today_count: u64,
    pub connections: Vec<ActiveConnectionItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum DiagStepEvent {
    DohCheck {
        ok: bool,
        latency_ms: u32,
        summary: String,
    },
    Tls13Alpn {
        ok: bool,
        negotiated: String,
        summary: String,
    },
    ExitIpPurity {
        ok: bool,
        risk_score: u8,
        asn: String,
        summary: String,
    },
    WebRtcLeak {
        ok: bool,
        leaked_ips: Vec<String>,
        summary: String,
    },
    Completed {
        all_passed: bool,
    },
}
