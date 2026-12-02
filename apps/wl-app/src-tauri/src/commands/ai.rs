use std::time::{Duration, Instant};

use tauri::ipc::Channel;
use tauri::State;
use uuid::Uuid;

use wl_core::models::{
    AiProtocol, AiProviderProfile, AiSessionDto, AiStreamEvent, DeployStepEvent, HostScope,
    RouteNode, SecretKind,
};
use wl_core::{AppError, AppResult, BusEvent};
use wl_ssh::deploy_dual_path_node;

use crate::commands::sys::hydrate_ai_providers;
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

#[allow(clippy::too_many_arguments)]
#[tauri::command]
#[specta::specta]
pub async fn ai_upsert_provider(
    state: State<'_, AppState>,
    id: Option<String>,
    name: String,
    protocol: AiProtocol,
    base_url: String,
    model: String,
    api_key: Option<String>,
) -> AppResult<AiProviderProfile> {
    let clean_name = name.trim();
    let clean_url = base_url.trim();
    let clean_model = model.trim();
    if clean_name.is_empty() {
        return Err(AppError::ValidationError {
            field: "name".to_string(),
            reason: "请输入供应商名称".to_string(),
        });
    }
    if !(clean_url.starts_with("http://") || clean_url.starts_with("https://")) {
        return Err(AppError::ValidationError {
            field: "base_url".to_string(),
            reason: "站点或端点地址须以 http:// 或 https:// 开头".to_string(),
        });
    }
    if clean_model.is_empty() {
        return Err(AppError::ValidationError {
            field: "model".to_string(),
            reason: "请输入模型 ID".to_string(),
        });
    }

    let profile_id = id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("prov-{}", &Uuid::new_v4().to_string()[..8]));

    let secret_id = format!("profile:{profile_id}");
    if let Some(key) = api_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        state.secrets.set_secret(SecretKind::AiKey, &secret_id, key)?;
    }

    let has_api_key = state
        .secrets
        .get_secret(SecretKind::AiKey, &secret_id)
        .ok()
        .flatten()
        .is_some();

    let now = chrono::Utc::now().timestamp();
    let profile = AiProviderProfile {
        id: profile_id,
        name: clean_name.to_string(),
        protocol,
        base_url: clean_url.to_string(),
        model: clean_model.to_string(),
        has_api_key,
        updated_at: now,
    };

    state.db.upsert_ai_provider(&profile)?;

    if let Ok(mut settings) = state.db.get_settings() {
        // Auto-select newly added provider if settings.ai_model is still pointing to a legacy label
        // and this is the first custom provider.
        hydrate_ai_providers(&state, &mut settings);
        if settings.ai_providers.len() == 1 && !settings.ai_model.starts_with("profile:") {
            let new_ref = format!("profile:{}", profile.id);
            if let Ok(mut updated) = state.db.update_settings(wl_core::models::SettingsPatch {
                ai_model: Some(new_ref),
                ..Default::default()
            }) {
                hydrate_ai_providers(&state, &mut updated);
                settings = updated;
            }
        }
        state.event_bus.publish(BusEvent::SettingsChanged(settings));
    }

    Ok(profile)
}

#[tauri::command]
#[specta::specta]
pub async fn ai_delete_provider(state: State<'_, AppState>, id: String) -> AppResult<()> {
    let clean_id = id.trim().strip_prefix("profile:").unwrap_or(id.trim());
    state.db.delete_ai_provider(clean_id)?;
    let _ = state
        .secrets
        .delete_secret(SecretKind::AiKey, &format!("profile:{clean_id}"));

    if let Ok(mut settings) = state.db.get_settings() {
        hydrate_ai_providers(&state, &mut settings);
        let removed_ref = format!("profile:{clean_id}");
        if settings.ai_model == removed_ref {
            let fallback_model = settings
                .ai_providers
                .first()
                .map(|p| format!("profile:{}", p.id))
                .unwrap_or_else(|| "Gemini 2.5 Pro".to_string());
            if let Ok(mut updated) = state.db.update_settings(wl_core::models::SettingsPatch {
                ai_model: Some(fallback_model),
                ..Default::default()
            }) {
                hydrate_ai_providers(&state, &mut updated);
                settings = updated;
            }
        }
        state.event_bus.publish(BusEvent::SettingsChanged(settings));
    }
    Ok(())
}

fn derive_probe_base_url(protocol: AiProtocol, raw_url: &str) -> String {
    let trimmed = raw_url.trim().trim_end_matches('/');
    match protocol {
        AiProtocol::OpenAiChat => trimmed
            .strip_suffix("/chat/completions")
            .unwrap_or(trimmed)
            .to_string(),
        AiProtocol::OpenAiResponses => trimmed
            .strip_suffix("/responses")
            .unwrap_or(trimmed)
            .to_string(),
        AiProtocol::Claude => trimmed
            .strip_suffix("/messages")
            .unwrap_or(trimmed)
            .to_string(),
        AiProtocol::Ollama => trimmed
            .strip_suffix("/api/chat")
            .unwrap_or(trimmed)
            .to_string(),
        AiProtocol::Gemini => trimmed
            .split("/models/")
            .next()
            .unwrap_or(trimmed)
            .to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
#[specta::specta]
pub async fn ai_test_provider(
    state: State<'_, AppState>,
    provider_id: String,
    protocol: Option<AiProtocol>,
    base_url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
) -> AppResult<String> {
    let clean_opt = |val: Option<String>| -> Option<String> {
        val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };
    let read_opt = |id: &str| -> AppResult<Option<String>> {
        Ok(state
            .secrets
            .get_secret(SecretKind::AiKey, id)?
            .map(|z| z.as_str().trim().to_string())
            .filter(|s| !s.is_empty()))
    };

    let lookup_id = provider_id.trim().strip_prefix("profile:").unwrap_or(provider_id.trim());
    let saved_profile = state.db.get_ai_provider(lookup_id)?;

    let effective_protocol = protocol
        .or_else(|| saved_profile.as_ref().map(|p| p.protocol))
        .unwrap_or_else(|| {
            let norm = provider_id.trim().to_ascii_lowercase();
            if norm.contains("responses") {
                AiProtocol::OpenAiResponses
            } else if norm.contains("openai") || norm.contains("gpt") {
                AiProtocol::OpenAiChat
            } else if norm.contains("claude") || norm.contains("anthropic") {
                AiProtocol::Claude
            } else if norm.contains("ollama") || norm.contains("本地") {
                AiProtocol::Ollama
            } else {
                AiProtocol::Gemini
            }
        });

    let display_name = saved_profile
        .as_ref()
        .map(|p| p.name.clone())
        .unwrap_or_else(|| match effective_protocol {
            AiProtocol::OpenAiChat => "OpenAI Chat".to_string(),
            AiProtocol::OpenAiResponses => "OpenAI Responses".to_string(),
            AiProtocol::Claude => "Claude".to_string(),
            AiProtocol::Gemini => "Gemini".to_string(),
            AiProtocol::Ollama => "Ollama".to_string(),
        });

    let resolved_key = match clean_opt(api_key) {
        Some(k) => Some(k),
        None => {
            if let Some(p) = &saved_profile {
                read_opt(&format!("profile:{}", p.id))?
            } else {
                let legacy_id = match effective_protocol {
                    AiProtocol::OpenAiChat | AiProtocol::OpenAiResponses => "openai",
                    AiProtocol::Claude => "claude",
                    AiProtocol::Gemini => "gemini",
                    AiProtocol::Ollama => "ollama",
                };
                read_opt(legacy_id)?
            }
        }
    };

    if effective_protocol != AiProtocol::Ollama && resolved_key.is_none() {
        return Err(AppError::AiProviderError {
            provider: display_name.clone(),
            message: format!("尚未配置 {display_name} API Key，请先填写或保存密钥后再测试"),
        });
    }

    let resolved_base = match clean_opt(base_url) {
        Some(b) => b,
        None => {
            if let Some(p) = &saved_profile {
                p.base_url.clone()
            } else {
                match effective_protocol {
                    AiProtocol::OpenAiChat | AiProtocol::OpenAiResponses => read_opt("openai_base_url")?
                        .unwrap_or_else(|| "https://api.openai.com/v1".to_string()),
                    AiProtocol::Gemini => read_opt("gemini_base_url")?
                        .unwrap_or_else(|| "https://generativelanguage.googleapis.com/v1beta".to_string()),
                    AiProtocol::Claude => read_opt("claude_base_url")?
                        .unwrap_or_else(|| "https://api.anthropic.com/v1".to_string()),
                    AiProtocol::Ollama => read_opt("ollama_url")?
                        .or_else(|| std::env::var("WAYLINE_OLLAMA_URL").ok())
                        .unwrap_or_else(|| "http://127.0.0.1:11434".to_string()),
                }
            }
        }
    };

    let resolved_model = match clean_opt(model) {
        Some(m) => m,
        None => {
            if let Some(p) = &saved_profile {
                p.model.clone()
            } else {
                match effective_protocol {
                    AiProtocol::OpenAiChat | AiProtocol::OpenAiResponses => {
                        read_opt("openai_model")?.unwrap_or_else(|| "gpt-4o".to_string())
                    }
                    AiProtocol::Gemini => {
                        read_opt("gemini_model")?.unwrap_or_else(|| "gemini-2.5-pro".to_string())
                    }
                    AiProtocol::Claude => read_opt("claude_model")?
                        .unwrap_or_else(|| "claude-3-7-sonnet-latest".to_string()),
                    AiProtocol::Ollama => {
                        read_opt("ollama_model")?.unwrap_or_else(|| "qwen2.5:14b".to_string())
                    }
                }
            }
        }
    };

    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| AppError::AiProviderError {
            provider: display_name.clone(),
            message: format!("HTTP 客户端初始化失败: {e}"),
        })?;

    let key_str = resolved_key.as_deref().unwrap_or("");
    let probe_base = derive_probe_base_url(effective_protocol, &resolved_base);
    let started = Instant::now();

    let req = match effective_protocol {
        AiProtocol::OpenAiChat | AiProtocol::OpenAiResponses => {
            let endpoint = format!("{probe_base}/models");
            let mut rb = client.get(endpoint);
            if !key_str.is_empty() {
                rb = rb.bearer_auth(key_str);
            }
            rb
        }
        AiProtocol::Gemini => {
            let endpoint = format!("{probe_base}/models?key={key_str}");
            client.get(endpoint)
        }
        AiProtocol::Claude => {
            let endpoint = if probe_base.ends_with("/v1") {
                format!("{probe_base}/models")
            } else {
                format!("{probe_base}/v1/models")
            };
            client
                .get(endpoint)
                .header("x-api-key", key_str)
                .header("anthropic-version", "2023-06-01")
        }
        AiProtocol::Ollama => {
            let endpoint = format!("{probe_base}/api/tags");
            let mut rb = client.get(endpoint);
            if !key_str.is_empty() {
                rb = rb.bearer_auth(key_str);
            }
            rb
        }
    };

    let resp = req.send().await.map_err(|e| {
        let mut msg = e.to_string();
        if !key_str.is_empty() {
            msg = msg.replace(key_str, "***");
        }
        AppError::AiProviderError {
            provider: display_name.clone(),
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
            provider: display_name,
            message: if snippet.is_empty() {
                format!("HTTP {status}")
            } else {
                format!("HTTP {status}: {snippet}")
            },
        });
    }

    let model_count = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|val| match effective_protocol {
            AiProtocol::OpenAiChat | AiProtocol::OpenAiResponses | AiProtocol::Claude => {
                val.get("data").and_then(|v| v.as_array()).map(|a| a.len())
            }
            AiProtocol::Gemini | AiProtocol::Ollama => val
                .get("models")
                .and_then(|v| v.as_array())
                .map(|a| a.len()),
        });

    match model_count {
        Some(cnt) => Ok(format!(
            "{display_name} 连通测试成功：可用模型 {cnt} 个 · 模型 {resolved_model} · {elapsed_ms} ms"
        )),
        None => Ok(format!(
            "{display_name} 连通测试成功：HTTP {} · 模型 {resolved_model} · {elapsed_ms} ms",
            status.as_u16()
        )),
    }
}
