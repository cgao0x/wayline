use serde::{Deserialize, Serialize};
use specta::Type;

use super::ai::{ApprovalDecision, RiskLevel};
use super::net::RoutingMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    Light,
    Dark,
    System,
}

impl ThemeMode {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::System => "system",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, Default)]
#[serde(rename_all = "snake_case")]
pub enum LanguageMode {
    #[default]
    System,
    ZhCn,
    EnUs,
}

impl LanguageMode {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::ZhCn => "zh_cn",
            Self::EnUs => "en_us",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "system" => Some(Self::System),
            "zh_cn" | "zh-CN" | "zh" => Some(Self::ZhCn),
            "en_us" | "en-US" | "en" => Some(Self::EnUs),
            _ => None,
        }
    }
}

pub const ALLOWED_TELEMETRY_REFRESH_INTERVALS_SECS: [u32; 5] = [15, 30, 60, 300, 900];

fn default_telemetry_refresh_interval_secs() -> u32 {
    60
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum AiProtocol {
    OpenAiChat,
    OpenAiResponses,
    Claude,
    Gemini,
    Ollama,
}

impl AiProtocol {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::OpenAiChat => "open_ai_chat",
            Self::OpenAiResponses => "open_ai_responses",
            Self::Claude => "claude",
            Self::Gemini => "gemini",
            Self::Ollama => "ollama",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "open_ai_chat" | "openai_chat" | "openai" => Some(Self::OpenAiChat),
            "open_ai_responses" | "openai_responses" | "responses" => Some(Self::OpenAiResponses),
            "claude" | "anthropic" => Some(Self::Claude),
            "gemini" => Some(Self::Gemini),
            "ollama" => Some(Self::Ollama),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AiProviderProfile {
    pub id: String,
    pub name: String,
    pub protocol: AiProtocol,
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub has_api_key: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AppSettingsDto {
    pub theme: ThemeMode,
    #[serde(default)]
    pub language: LanguageMode,
    pub routing_mode: RoutingMode,
    pub active_route_id: Option<String>,
    pub ai_model: String,
    #[serde(default)]
    pub ai_providers: Vec<AiProviderProfile>,
    pub require_approval: bool,
    pub readonly_auto: bool,
    pub tun_mode: bool,
    pub auto_failover: bool,
    #[serde(default)]
    pub keepalive_on_exit: bool,
    pub auto_launch: bool,
    pub sidecar_width: u16,
    pub sync_endpoint: Option<String>,
    #[serde(default)]
    pub telemetry_auto_refresh: bool,
    #[serde(default = "default_telemetry_refresh_interval_secs")]
    pub telemetry_refresh_interval_secs: u32,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct SettingsPatch {
    pub theme: Option<ThemeMode>,
    pub language: Option<LanguageMode>,
    pub routing_mode: Option<RoutingMode>,
    pub active_route_id: Option<Option<String>>,
    pub ai_model: Option<String>,
    pub require_approval: Option<bool>,
    pub readonly_auto: Option<bool>,
    pub tun_mode: Option<bool>,
    pub auto_failover: Option<bool>,
    pub keepalive_on_exit: Option<bool>,
    pub auto_launch: Option<bool>,
    pub sidecar_width: Option<u16>,
    pub sync_endpoint: Option<Option<String>>,
    pub telemetry_auto_refresh: Option<bool>,
    pub telemetry_refresh_interval_secs: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    SshKey,
    SubUrl,
    AiKey,
    CfToken,
    SyncMasterKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct SyncDeviceDto {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub is_current: bool,
    pub last_sync_at: i64,
    pub last_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct SyncStatusDto {
    pub last_sync_at: Option<i64>,
    pub revision: u64,
    pub devices: Vec<SyncDeviceDto>,
    pub synced_entities: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AuditLogDto {
    pub id: i64,
    pub plan_id: String,
    pub session_id: String,
    pub server_id: String,
    pub server_name: String,
    pub model_used: String,
    pub risk_level: RiskLevel,
    pub approval_decision: ApprovalDecision,
    pub command_text: String,
    pub command_sha256: String,
    pub exit_code: Option<i32>,
    pub output_summary: Option<String>,
    pub duration_ms: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct TunPrivilegeStatusDto {
    pub supported: bool,
    pub ready: bool,
    pub mode: String,
    pub needs_elevation: bool,
    pub mihomo_path: Option<String>,
    pub manual_command: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct TunElevationResultDto {
    pub status: String,
    pub tun_status: TunPrivilegeStatusDto,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AuditExportResultDto {
    pub path: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct DaemonStatusDto {
    pub installed: bool,
    pub running: bool,
    pub tun_iface: Option<String>,
    pub endpoint: String,
    pub can_auto_install: bool,
}

/// Input payload for append-only audit log insertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAuditLog {
    pub plan_id: String,
    pub session_id: String,
    pub server_id: String,
    pub server_name: String,
    pub model_used: String,
    pub risk_level: RiskLevel,
    pub approval_decision: ApprovalDecision,
    pub command_text: String,
    pub command_sha256: String,
    pub exit_code: Option<i32>,
    pub output_summary: Option<String>,
    pub duration_ms: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTombstone {
    pub entity_type: String,
    pub entity_id: String,
    pub deleted_at: i64,
}
