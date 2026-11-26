use std::time::{Duration, Instant};

use tauri::ipc::Channel;
use tauri::State;

use ot_core::models::{AiSessionDto, AiStreamEvent, DeployStepEvent, HostScope, RouteNode, SecretKind};
use ot_core::{AppError, AppResult};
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

#[tauri::command]
#[specta::specta]
pub async fn ai_test_provider(
    state: State<'_, AppState>,
    provider_id: String,
    base_url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
) -> AppResult<String> {
    let norm = provider_id.trim().to_ascii_lowercase();
    let provider_key = if norm.contains("openai") || norm.contains("gpt") {
        "openai"
    } else if norm.contains("gemini") {
        "gemini"
    } else if norm.contains("claude") || norm.contains("anthropic") {
        "claude"
    } else if norm.contains("ollama") || norm.contains("本地") {
        "ollama"
    } else {
        return Err(AppError::ValidationError {
            field: "provider_id".to_string(),
            reason: format!("不支持的 AI 提供商: {provider_id}"),
        });
    };

    let read_opt = |id: &str| -> AppResult<Option<String>> {
        Ok(state
            .secrets
            .get_secret(SecretKind::AiKey, id)?
            .map(|z| z.as_str().trim().to_string())
            .filter(|s| !s.is_empty()))
    };

    let clean_opt = |val: Option<String>| -> Option<String> {
        val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };

    let resolved_key = if provider_key == "ollama" {
        None
    } else {
        match clean_opt(api_key) {
            Some(k) => Some(k),
            None => read_opt(provider_key)?,
        }
    };

    let display_name = match provider_key {
        "openai" => "OpenAI",
        "gemini" => "Gemini",
        "claude" => "Claude",
        _ => "Ollama",
    };

    if provider_key != "ollama" && resolved_key.is_none() {
        return Err(AppError::AiProviderError {
            provider: display_name.to_string(),
            message: format!("尚未配置 {display_name} API Key，请先填写或保存密钥后再测试"),
        });
    }

    let resolved_base = match clean_opt(base_url) {
        Some(b) => b,
        None => match provider_key {
            "openai" => read_opt("openai_base_url")?
                .unwrap_or_else(|| "https://api.openai.com/v1".to_string()),
            "gemini" => read_opt("gemini_base_url")?
                .unwrap_or_else(|| "https://generativelanguage.googleapis.com/v1beta".to_string()),
            "claude" => read_opt("claude_base_url")?
                .unwrap_or_else(|| "https://api.anthropic.com/v1".to_string()),
            _ => read_opt("ollama_url")?
                .or_else(|| std::env::var("OPENTRUTH_OLLAMA_URL").ok())
                .unwrap_or_else(|| "http://127.0.0.1:11434".to_string()),
        },
    };

    let resolved_model = match clean_opt(model) {
        Some(m) => m,
        None => match provider_key {
            "openai" => read_opt("openai_model")?.unwrap_or_else(|| "gpt-4o".to_string()),
            "gemini" => read_opt("gemini_model")?.unwrap_or_else(|| "gemini-2.5-pro".to_string()),
            "claude" => {
                read_opt("claude_model")?.unwrap_or_else(|| "claude-3-7-sonnet-latest".to_string())
            }
            _ => read_opt("ollama_model")?.unwrap_or_else(|| "qwen2.5:14b".to_string()),
        },
    };

    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| AppError::AiProviderError {
            provider: display_name.to_string(),
            message: format!("HTTP 客户端初始化失败: {e}"),
        })?;

    let key_str = resolved_key.as_deref().unwrap_or("");
    let started = Instant::now();

    let req = match provider_key {
        "openai" => {
            let endpoint = format!("{}/models", resolved_base.trim_end_matches('/'));
            client.get(endpoint).bearer_auth(key_str)
        }
        "gemini" => {
            let endpoint = format!(
                "{}/models?key={key_str}",
                resolved_base.trim_end_matches('/')
            );
            client.get(endpoint)
        }
        "claude" => {
            let trimmed = resolved_base.trim_end_matches('/');
            let endpoint = if trimmed.ends_with("/v1") {
                format!("{trimmed}/models")
            } else {
                format!("{trimmed}/v1/models")
            };
            client
                .get(endpoint)
                .header("x-api-key", key_str)
                .header("anthropic-version", "2023-06-01")
        }
        _ => {
            let endpoint = format!("{}/api/tags", resolved_base.trim_end_matches('/'));
            client.get(endpoint)
        }
    };

    let resp = req.send().await.map_err(|e| {
        let mut msg = e.to_string();
        if !key_str.is_empty() {
            msg = msg.replace(key_str, "***");
        }
        AppError::AiProviderError {
            provider: display_name.to_string(),
            message: format!("网络请求失败: {msg}"),
        }
    })?;

    let elapsed_ms = started.elapsed().as_millis();
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();

    if !status.is_success() {
        let mut snippet: String = body.trim().chars().take(300).collect();
        if !key_str.is_empty() {
            snippet = snippet.replace(key_str, "***");
        }
        return Err(AppError::AiProviderError {
            provider: display_name.to_string(),
            message: if snippet.is_empty() {
                format!("HTTP {status}")
            } else {
                format!("HTTP {status}: {snippet}")
            },
        });
    }

    let model_count = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|val| match provider_key {
            "openai" | "claude" => val.get("data").and_then(|v| v.as_array()).map(|a| a.len()),
            "gemini" | "ollama" => val
                .get("models")
                .and_then(|v| v.as_array())
                .map(|a| a.len()),
            _ => None,
        });

    match model_count {
        Some(cnt) => Ok(format!(
            "{display_name} 连通测试成功：可用模型 {cnt} 个（目标模型 {resolved_model}，耗时 {elapsed_ms}ms）"
        )),
        None => Ok(format!(
            "{display_name} 连通测试成功（HTTP {}，目标模型 {resolved_model}，耗时 {elapsed_ms}ms）",
            status.as_u16()
        )),
    }
}
