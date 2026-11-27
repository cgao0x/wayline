use std::sync::atomic::Ordering;

use chrono::Utc;
use tauri::ipc::Channel;
use tauri::State;
use uuid::Uuid;

use wl_core::models::{
    BenchProgressEvent, NetworkSnapshot, RoutingMode, SecretKind, SettingsPatch, SubscriptionInfo,
    SubscriptionRecord,
};
use wl_core::{AppError, AppResult, BusEvent};
use wl_net::benchmark_routes_concurrent;
use wl_net::compiler::{
    mask_subscription_url, parse_subscription_payload, resolve_route_proxy_names,
};

use crate::state::AppState;

#[tauri::command]
#[specta::specta]
pub async fn net_get_snapshot(state: State<'_, AppState>) -> AppResult<NetworkSnapshot> {
    state.build_network_snapshot()
}

#[tauri::command]
#[specta::specta]
pub async fn net_set_connected(
    state: State<'_, AppState>,
    connected: bool,
) -> AppResult<NetworkSnapshot> {
    if connected {
        if !state.db.get_settings()?.tun_mode {
            state.system_proxy_active.store(true, Ordering::SeqCst);
        }
        state.connect_active_mihomo().await?;
    } else {
        state.stop_local_mihomo().await;
    }

    let snap = state.build_network_snapshot()?;
    state
        .event_bus
        .publish(BusEvent::NetworkSnapshotChanged(snap.clone()));
    Ok(snap)
}

#[tauri::command]
#[specta::specta]
pub async fn net_set_system_proxy(
    state: State<'_, AppState>,
    enabled: bool,
) -> AppResult<NetworkSnapshot> {
    state.set_system_proxy_enabled(enabled).await?;
    let snap = state.build_network_snapshot()?;
    state
        .event_bus
        .publish(BusEvent::NetworkSnapshotChanged(snap.clone()));
    Ok(snap)
}

#[tauri::command]
#[specta::specta]
pub async fn net_set_tun_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> AppResult<NetworkSnapshot> {
    if enabled {
        let status = state.probe_tun_privilege_status().await;
        if !status.ready {
            return Err(AppError::ValidationError {
                field: "tun_mode".to_string(),
                reason: "TUN 权限或守护进程尚未就绪，请先在设置中完成授权".to_string(),
            });
        }
    }
    state.set_tun_enabled(enabled).await?;
    let snap = state.build_network_snapshot()?;
    state
        .event_bus
        .publish(BusEvent::NetworkSnapshotChanged(snap.clone()));
    Ok(snap)
}

#[tauri::command]
#[specta::specta]
pub async fn net_select_route(
    state: State<'_, AppState>,
    route_id: String,
) -> AppResult<NetworkSnapshot> {
    let route = state.db.get_route(&route_id)?;
    state.db.update_settings(SettingsPatch {
        active_route_id: Some(Some(route.id.clone())),
        ..Default::default()
    })?;

    if state.connected.load(Ordering::SeqCst) {
        let settings = state.db.get_settings()?;
        let all_routes = state.db.list_routes_with_ir()?;
        let rules = state.db.list_rules()?;
        let ru5_enabled = rules
            .iter()
            .find(|r| r.id == "ru5")
            .map(|r| r.enabled)
            .unwrap_or(true);
        if settings.auto_failover && ru5_enabled && all_routes.len() >= 2 {
            state.reload_active_mihomo_config().await?;
        } else {
            let name_map = resolve_route_proxy_names(&all_routes);
            let fallback_name = if route.has_cf_fallback {
                format!("{} (Tunnel 双路)", route.short_name)
            } else {
                route.name.clone()
            };
            let target_name = name_map
                .get(&route.id)
                .cloned()
                .unwrap_or(fallback_name);

            if let Some(client) = state.mihomo.read().await.as_ref() {
                client.select_proxy("PROXY", &target_name).await?;
                client.select_proxy("AI-SERVICES", &target_name).await?;
            }
        }
    }

    let snap = state.build_network_snapshot()?;
    state
        .event_bus
        .publish(BusEvent::NetworkSnapshotChanged(snap.clone()));
    Ok(snap)
}

#[tauri::command]
#[specta::specta]
pub async fn net_set_routing_mode(
    state: State<'_, AppState>,
    mode: RoutingMode,
) -> AppResult<NetworkSnapshot> {
    state.db.update_settings(SettingsPatch {
        routing_mode: Some(mode),
        ..Default::default()
    })?;

    if state.connected.load(Ordering::SeqCst) {
        state.reload_active_mihomo_config().await?;
    }

    let snap = state.build_network_snapshot()?;
    state
        .event_bus
        .publish(BusEvent::NetworkSnapshotChanged(snap.clone()));
    Ok(snap)
}

#[tauri::command]
#[specta::specta]
pub async fn net_benchmark_routes(
    state: State<'_, AppState>,
    route_ids: Option<Vec<String>>,
    on_event: Channel<BenchProgressEvent>,
) -> AppResult<()> {
    if let Some(client) = state.mihomo.read().await.clone() {
        return benchmark_routes_concurrent(&state.db, Some(&client), route_ids, 8, |ev| {
            let _ = on_event.send(ev);
        })
        .await;
    }

    match state.start_ephemeral_benchmark_mihomo().await {
        Ok((client, _guard)) => {
            benchmark_routes_concurrent(&state.db, Some(&client), route_ids, 8, |ev| {
                let _ = on_event.send(ev);
            })
            .await
        }
        Err(err) => {
            tracing::warn!("未能启动临时 mihomo 测速内核，回退到直连应用层探针: {err}");
            benchmark_routes_concurrent(&state.db, None, route_ids, 8, |ev| {
                let _ = on_event.send(ev);
            })
            .await
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn net_import_subscription(
    state: State<'_, AppState>,
    name: String,
    url: String,
    preferred_proto: String,
) -> AppResult<NetworkSnapshot> {
    let trimmed_name = name.trim();
    let trimmed_input = url.trim();
    if trimmed_name.is_empty() || trimmed_input.is_empty() {
        return Err(AppError::ValidationError {
            field: "url".to_string(),
            reason: "名称与订阅链接（或节点内容）不能为空".to_string(),
        });
    }

    let is_http_url = trimmed_input.starts_with("http://") || trimmed_input.starts_with("https://");
    let body = if is_http_url {
        fetch_subscription_text(trimmed_input).await?
    } else {
        trimmed_input.to_string()
    };

    let sub_id = format!("sub-{}", &Uuid::new_v4().to_string()[..8]);
    let records = parse_subscription_payload(&sub_id, &preferred_proto, &body)?;
    let url_key_ref = state
        .secrets
        .set_secret(SecretKind::SubUrl, &sub_id, trimmed_input)?;
    let now = Utc::now().timestamp();

    let rec = SubscriptionRecord {
        info: SubscriptionInfo {
            id: sub_id.clone(),
            name: trimmed_name.to_string(),
            url_masked: if is_http_url {
                mask_subscription_url(trimmed_input)
            } else {
                format!("手动粘贴节点 ({} 条)", records.len())
            },
            preferred_proto,
            node_count: u32::try_from(records.len()).unwrap_or(u32::MAX),
            updated_at: now,
        },
        url_key_ref,
        etag: None,
        created_at: now,
    };

    state.db.upsert_subscription(&rec)?;
    for r in &records {
        state.db.upsert_route(r)?;
    }

    if state.connected.load(Ordering::SeqCst) {
        let _ = state.reload_active_mihomo_config().await;
    }

    let snap = state.build_network_snapshot()?;
    state
        .event_bus
        .publish(BusEvent::NetworkSnapshotChanged(snap.clone()));
    Ok(snap)
}

#[tauri::command]
#[specta::specta]
pub async fn net_refresh_subscription(
    state: State<'_, AppState>,
    sub_id: String,
) -> AppResult<NetworkSnapshot> {
    let mut sub_rec = state.db.get_subscription_record(&sub_id)?;
    let raw_url = state
        .secrets
        .get_secret(SecretKind::SubUrl, &sub_id)?
        .ok_or_else(|| AppError::KeyringError {
            message: format!("subscription URL missing from Keyring for {sub_id}"),
        })?;

    let raw_trimmed = raw_url.as_str().trim();
    let body = if raw_trimmed.starts_with("http://") || raw_trimmed.starts_with("https://") {
        fetch_subscription_text(raw_trimmed).await?
    } else {
        raw_trimmed.to_string()
    };
    let records = parse_subscription_payload(&sub_id, &sub_rec.info.preferred_proto, &body)?;
    sub_rec.info.node_count = u32::try_from(records.len()).unwrap_or(u32::MAX);
    sub_rec.info.updated_at = Utc::now().timestamp();

    state.db.upsert_subscription(&sub_rec)?;
    state.db.replace_subscription_routes(&sub_id, &records)?;

    let settings = state.db.get_settings()?;
    let remaining_routes = state.db.list_routes()?;
    if let Some(active_id) = settings.active_route_id.as_deref() {
        if !remaining_routes.iter().any(|r| r.id == active_id) {
            state.db.update_settings(SettingsPatch {
                active_route_id: Some(remaining_routes.first().map(|r| r.id.clone())),
                ..Default::default()
            })?;
        }
    }

    if state.connected.load(Ordering::SeqCst) {
        let _ = state.reload_active_mihomo_config().await;
    }

    let snap = state.build_network_snapshot()?;
    state
        .event_bus
        .publish(BusEvent::NetworkSnapshotChanged(snap.clone()));
    Ok(snap)
}

#[tauri::command]
#[specta::specta]
pub async fn net_delete_subscription(
    state: State<'_, AppState>,
    sub_id: String,
) -> AppResult<NetworkSnapshot> {
    state.db.delete_subscription(&sub_id)?;
    let _ = state.secrets.delete_secret(SecretKind::SubUrl, &sub_id);

    let settings = state.db.get_settings()?;
    let remaining_routes = state.db.list_routes()?;
    if let Some(active_id) = settings.active_route_id.as_deref() {
        if !remaining_routes.iter().any(|r| r.id == active_id) {
            state.db.update_settings(SettingsPatch {
                active_route_id: Some(remaining_routes.first().map(|r| r.id.clone())),
                ..Default::default()
            })?;
        }
    }

    if state.connected.load(Ordering::SeqCst) {
        let _ = state.reload_active_mihomo_config().await;
    }

    let snap = state.build_network_snapshot()?;
    state
        .event_bus
        .publish(BusEvent::NetworkSnapshotChanged(snap.clone()));
    Ok(snap)
}

async fn fetch_subscription_text(url: &str) -> AppResult<String> {
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .use_rustls_tls()
        .build()
        .map_err(|e| AppError::SubscriptionInvalid {
            reason: format!("failed to create HTTP client: {e}"),
        })?;

    let resp = http
        .get(url.trim())
        .header("User-Agent", "clash-verge/2.0 Wayline/0.1")
        .send()
        .await
        .map_err(|e| AppError::SubscriptionInvalid {
            reason: format!("failed to download subscription: {e}"),
        })?;

    if !resp.status().is_success() {
        return Err(AppError::SubscriptionInvalid {
            reason: format!("subscription server returned HTTP {}", resp.status()),
        });
    }

    resp.text()
        .await
        .map_err(|e| AppError::SubscriptionInvalid {
            reason: format!("failed to read subscription body: {e}"),
        })
}
