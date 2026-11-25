use serde::{Deserialize, Serialize};
use specta::Type;

use super::net::RouteNode;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "type", content = "server_id", rename_all = "snake_case")]
pub enum HostScope {
    Single(String),
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    ReadOnly,
    Mutation,
    Forbidden,
}

impl RiskLevel {
    /// SQLite CHECK constraint uses `'readonly' | 'mutation' | 'forbidden'`.
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "readonly",
            Self::Mutation => "mutation",
            Self::Forbidden => "forbidden",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "readonly" | "read_only" => Some(Self::ReadOnly),
            "mutation" => Some(Self::Mutation),
            "forbidden" => Some(Self::Forbidden),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    PendingApproval,
    Running,
    Completed,
    Failed,
    Cancelled,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    ManualApproved,
    AutoReadonly,
    AutoUnrestricted,
    Cancelled,
    Rejected,
    Aborted,
}

impl ApprovalDecision {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::ManualApproved => "manual_approved",
            Self::AutoReadonly => "auto_readonly",
            Self::AutoUnrestricted => "auto_unrestricted",
            Self::Cancelled => "cancelled",
            Self::Rejected => "rejected",
            Self::Aborted => "aborted",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "manual_approved" => Some(Self::ManualApproved),
            "auto_readonly" => Some(Self::AutoReadonly),
            "auto_unrestricted" => Some(Self::AutoUnrestricted),
            "cancelled" => Some(Self::Cancelled),
            "rejected" => Some(Self::Rejected),
            "aborted" => Some(Self::Aborted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AiPlanLogEntry {
    pub host_name: String,
    pub ts: String,
    pub level: String,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AiExecutionPlanDto {
    pub plan_id: String,
    pub title: String,
    pub scope: HostScope,
    pub target_host_names: Vec<String>,
    pub command: String,
    pub command_sha256: String,
    pub risk: RiskLevel,
    pub ast_summary: Vec<String>,
    pub status: PlanStatus,
    pub expires_at: i64,
    #[serde(default)]
    pub logs: Vec<AiPlanLogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum AiStreamEvent {
    TextDelta {
        message_id: String,
        delta: String,
    },
    PlanProposed {
        message_id: String,
        plan: AiExecutionPlanDto,
    },
    PlanLog {
        plan_id: String,
        host_name: String,
        ts: String,
        level: String,
        line: String,
    },
    PlanFinished {
        plan_id: String,
        status: PlanStatus,
        exit_code: Option<i32>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AiMessageDto {
    pub id: String,
    pub session_id: String,
    pub role: String,
    pub content: String,
    pub plan: Option<AiExecutionPlanDto>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AiSessionDto {
    pub id: String,
    pub title: String,
    pub default_scope: HostScope,
    pub messages: Vec<AiMessageDto>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum DeployStepEvent {
    Started {
        server_id: String,
        total_steps: u32,
    },
    StepProgress {
        step: u32,
        key: String,
        title: String,
        status: String,
        detail: String,
    },
    Completed {
        route: RouteNode,
    },
    Failed {
        step: u32,
        reason: String,
    },
}
