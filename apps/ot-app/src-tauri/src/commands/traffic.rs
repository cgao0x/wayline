use std::sync::atomic::Ordering;
use std::time::Duration;

use chrono::Utc;
use tauri::ipc::Channel;
use tauri::State;

use ot_core::models::{
    ActiveConnectionItem, DiagStepEvent, RuleKind, TrafficFrame, TrafficPolicy, TrafficRuleDto,
};
use ot_core::{AppResult, BusEvent};
use ot_net::run_four_step_diagnostics;

use crate::state::AppState;

#[tauri::command]
#[specta::specta]
pub async fn traffic_subscribe(
    state: State<'_, AppState>,
    on_frame: Channel<TrafficFrame>,
) -> AppResult<()> {
    if state.traffic_subscribed.swap(true, Ordering::SeqCst) {
        return Ok(());
    }

    let app_state = state.inner().clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(1000));
        let mut prev_conn_bytes: std::collections::HashMap<String, (u64, u64)> =
            std::collections::HashMap::new();
        loop {
            interval.tick().await;
            if !app_state.traffic_visible.load(Ordering::SeqCst)
                || app_state.traffic_paused.load(Ordering::SeqCst)
            {
                continue;
            }

            let mut down_bps = 0u64;
            let mut up_bps = 0u64;
            let mut connections: Vec<ActiveConnectionItem> = Vec::new();
            let mut active_conn_count: u32 = 0;

            if app_state.connected.load(Ordering::SeqCst) {
                if let Some(client) = app_state.mihomo.read().await.as_ref() {
                    if let Ok(snap) = client.get_connections().await {
                        let now_inst = std::time::Instant::now();
                        let elapsed_secs = {
                            let mut prev = app_state.prev_traffic_sample.lock().await;
                            let rate = if let Some((prev_t, prev_d, prev_u)) = *prev {
                                let secs = now_inst.duration_since(prev_t).as_secs_f64().max(0.25);
                                down_bps = ((snap.download_total.saturating_sub(prev_d)) as f64
                                    / secs)
                                    .round() as u64;
                                up_bps = ((snap.upload_total.saturating_sub(prev_u)) as f64
                                    / secs)
                                    .round() as u64;
                                secs
                            } else {
                                1.0
                            };
                            *prev = Some((now_inst, snap.download_total, snap.upload_total));
                            rate
                        };

                        active_conn_count =
                            u32::try_from(snap.connections.len()).unwrap_or(u32::MAX);
                        let mut next_conn_bytes =
                            std::collections::HashMap::with_capacity(snap.connections.len());
                        for c in snap.connections.into_iter().take(100) {
                            let cur_down = c.download;
                            let cur_up = c.upload;
                            let (c_down_bps, c_up_bps) =
                                if let Some(&(pd, pu)) = prev_conn_bytes.get(&c.id) {
                                    (
                                        ((cur_down.saturating_sub(pd)) as f64 / elapsed_secs)
                                            .round() as u64,
                                        ((cur_up.saturating_sub(pu)) as f64 / elapsed_secs)
                                            .round() as u64,
                                    )
                                } else {
                                    (0, 0)
                                };
                            next_conn_bytes.insert(c.id.clone(), (cur_down, cur_up));
                            let mut item = c.into_active_item();
                            item.down_bps = c_down_bps;
                            item.up_bps = c_up_bps;
                            connections.push(item);
                        }
                        prev_conn_bytes = next_conn_bytes;
                    }
                }
            } else {
                *app_state.prev_traffic_sample.lock().await = None;
                prev_conn_bytes.clear();
            }

            let frame = TrafficFrame {
                timestamp_ms: Utc::now().timestamp_millis(),
                down_bps,
                up_bps,
                active_conn_count,
                blocked_today_count: app_state.blocked_today.load(Ordering::Relaxed),
                connections,
            };

            if on_frame.send(frame).is_err() {
                app_state.traffic_subscribed.store(false, Ordering::SeqCst);
                break;
            }
        }
    });

    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn traffic_set_ui_visibility(
    state: State<'_, AppState>,
    visible: bool,
    paused: bool,
) -> AppResult<()> {
    state.traffic_visible.store(visible, Ordering::SeqCst);
    state.traffic_paused.store(paused, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn traffic_override_policy(
    state: State<'_, AppState>,
    conn_id: Option<String>,
    target_host: String,
    policy: TrafficPolicy,
) -> AppResult<()> {
    let clean_host = target_host.trim().to_string();
    let rule = TrafficRuleDto {
        id: format!("ovr-{clean_host}"),
        kind: RuleKind::DomainOverride,
        name: format!("域名策略覆写 ({clean_host})"),
        description: format!("针对 {clean_host} 的自定义流量策略"),
        match_pattern: format!("DOMAIN-SUFFIX,{clean_host}"),
        policy,
        enabled: true,
        priority: 5,
        updated_at: Utc::now().timestamp(),
    };
    state.db.upsert_rule(&rule)?;

    if let Some(cid) = conn_id {
        if let Some(client) = state.mihomo.read().await.as_ref() {
            let _ = client.close_connection(&cid).await;
        }
    }

    state.event_bus.publish(BusEvent::TrafficPolicyChanged {
        target_host: clean_host,
        policy,
    });
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn traffic_list_rules(state: State<'_, AppState>) -> AppResult<Vec<TrafficRuleDto>> {
    state.db.list_rules()
}

#[tauri::command]
#[specta::specta]
pub async fn traffic_toggle_rule(
    state: State<'_, AppState>,
    rule_id: String,
    enabled: bool,
) -> AppResult<()> {
    state.db.toggle_rule(&rule_id, enabled)
}

#[tauri::command]
#[specta::specta]
pub async fn traffic_run_diagnostics(
    _state: State<'_, AppState>,
    on_step: Channel<DiagStepEvent>,
) -> AppResult<()> {
    run_four_step_diagnostics(|step| {
        let _ = on_step.send(step);
    })
    .await?;
    Ok(())
}
