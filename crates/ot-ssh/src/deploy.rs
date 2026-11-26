use ot_core::models::{DeployStepEvent, RouteNode};
use ot_core::{AppError, AppResult, Database, EventBus};
use ot_sync::SecretStore;

use crate::pool::SshPool;

/// Honest stub for dual-path node deployment while real provisioning is under refactor.
/// Never fabricates keys, domains, or fake latency routes.
pub async fn deploy_dual_path_node<F>(
    pool: &SshPool,
    db: &Database,
    secrets: &SecretStore,
    event_bus: Option<&EventBus>,
    server_id: &str,
    mut on_event: F,
) -> AppResult<RouteNode>
where
    F: FnMut(DeployStepEvent) + Send,
{
    let _ = (pool, db, secrets, event_bus, server_id, &mut on_event);
    Err(AppError::ValidationError {
        field: "deploy".into(),
        reason: "一键双路节点部署尚在重构中（当前版本不写入伪造节点），请先通过 AI 助手或 SSH 终端真实部署配置".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn deploy_dual_path_returns_honest_validation_error_without_fake_routes() {
        let db = Database::open_in_memory().unwrap();
        let pool = SshPool::new();
        let secrets = SecretStore::new();
        let err = deploy_dual_path_node(&pool, &db, &secrets, None, "srv-1", |_| {})
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::ValidationError { .. }));
        assert!(err.to_string().contains("当前版本不写入伪造节点"));
        assert!(db.list_routes().unwrap().is_empty());
    }
}
