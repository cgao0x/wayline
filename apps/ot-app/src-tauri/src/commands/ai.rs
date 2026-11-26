use tauri::ipc::Channel;
use tauri::State;

use ot_core::models::{AiSessionDto, AiStreamEvent, DeployStepEvent, HostScope, RouteNode};
use ot_core::AppResult;
use ot_ssh::deploy_dual_path_node;

use crate::state::AppState;

#[tauri::command]
#[specta::specta]
pub async fn ai_list_sessions(state: State<'_, AppState>) -> AppResult<Vec<AiSessionDto>> {
    let _ = state
        .db
        .expire_stale_pending_plans(chrono::Utc::now().timestamp());
    state.db.list_ai_sessions()
}

#[tauri::command]
#[specta::specta]
pub async fn ai_create_session(
    state: State<'_, AppState>,
    scope: HostScope,
) -> AppResult<AiSessionDto> {
    let title = match &scope {
        HostScope::All => "全部主机运维对话".to_string(),
        HostScope::Single(sid) => format!("主机运维 ({sid})"),
    };
    state.db.create_ai_session(&title, &scope)
}

#[tauri::command]
#[specta::specta]
pub async fn ai_send_prompt(
    state: State<'_, AppState>,
    session_id: String,
    scope: HostScope,
    model_id: String,
    prompt: String,
    attached_terminal_ctx: Option<String>,
    on_event: Channel<AiStreamEvent>,
) -> AppResult<()> {
    state
        .ai_orchestrator
        .send_prompt(
            &session_id,
            scope,
            &model_id,
            &prompt,
            attached_terminal_ctx,
            |ev| {
                let _ = on_event.send(ev);
            },
        )
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn ai_approve_plan(
    state: State<'_, AppState>,
    plan_id: String,
    expected_sha256: String,
    on_event: Channel<AiStreamEvent>,
) -> AppResult<()> {
    state
        .ai_orchestrator
        .approve_and_execute(&plan_id, &expected_sha256, |ev| {
            let _ = on_event.send(ev);
        })
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn ai_cancel_plan(state: State<'_, AppState>, plan_id: String) -> AppResult<()> {
    state.ai_orchestrator.cancel_plan(&plan_id).await
}

#[tauri::command]
#[specta::specta]
pub async fn ai_abort_running_plan(
    state: State<'_, AppState>,
    plan_id: String,
) -> AppResult<()> {
    state.ai_orchestrator.abort_running_plan(&plan_id).await
}

#[tauri::command]
#[specta::specta]
pub async fn ai_deploy_dual_path_node(
    state: State<'_, AppState>,
    server_id: String,
    on_event: Channel<DeployStepEvent>,
) -> AppResult<RouteNode> {
    deploy_dual_path_node(
        &state.ssh_pool,
        &state.db,
        &state.secrets,
        Some(&state.event_bus),
        &server_id,
        |ev| {
            let _ = on_event.send(ev);
        },
    )
    .await
}
