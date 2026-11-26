use serde::{Deserialize, Serialize};
use specta::Type;
use thiserror::Error;

#[derive(Debug, Clone, Error, Serialize, Deserialize, Type)]
#[serde(tag = "code", content = "detail", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AppError {
    #[error("数据库操作失败: {message}")]
    StorageError { message: String },

    #[error("特权守护进程未连接或无权限: {reason}")]
    DaemonUnavailable { reason: String },

    #[error("mihomo 内核控制异常: {message}")]
    KernelError { message: String },

    #[error("订阅解析失败: {reason}")]
    SubscriptionInvalid { reason: String },

    #[error("SSH 主机密钥指纹发生变更，疑似中间人攻击")]
    SshHostKeyMismatch {
        server_id: String,
        expected_fp: String,
        actual_fp: String,
    },

    #[error("SSH 会话错误: {message}")]
    SshError { message: String },

    #[error("命令被安全策略拒绝: {reason}")]
    PolicyForbidden { reason: String },

    #[error("审批校验失败（哈希不匹配或已过期）: {plan_id}")]
    ApprovalInvalid { plan_id: String },

    #[error("凭证访问失败: {message}")]
    KeyringError { message: String },

    #[error("AI 模型调用失败: {provider} - {message}")]
    AiProviderError { provider: String, message: String },

    #[error("参数校验失败: {field} - {reason}")]
    ValidationError { field: String, reason: String },

    #[error("资源不存在: {resource}")]
    NotFound { resource: String },
}

pub type AppResult<T> = Result<T, AppError>;

impl From<rusqlite::Error> for AppError {
    fn from(err: rusqlite::Error) -> Self {
        Self::StorageError {
            message: err.to_string(),
        }
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        Self::StorageError {
            message: format!("JSON serialization error: {err}"),
        }
    }
}
