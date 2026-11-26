use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::time::Duration;

use chrono::Utc;
use tauri::ipc::Channel;
use tauri::State;
use uuid::Uuid;

use ot_core::models::{
    ActiveConnectionItem, DiagStepEvent, RuleKind, TrafficFrame, TrafficPolicy, TrafficRuleDto,
};
use ot_core::{AppError, AppResult, BusEvent};
use ot_net::run_four_step_diagnostics;

use crate::state::AppState;

#[tauri::command]
#[specta::specta]
pub async fn traffic_subscribe(
    state: State<'_, AppState>,
    on_frame: Channel<TrafficFrame>,
) -> AppResult<()> {
    let gen = state.traffic_sub_gen.fetch_add(1, Ordering::SeqCst) + 1;
    state.traffic_visible.store(true, Ordering::SeqCst);
    state.traffic_paused.store(false, Ordering::SeqCst);
    state.traffic_subscribed.store(true, Ordering::SeqCst);

    let app_state = state.inner().clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(1000));
        let mut prev_conn_bytes: HashMap<String, (u64, u64)> = HashMap::new();
        let mut seen_rejected_ids: HashSet<String> = HashSet::new();
        let mut rejected_fifo: VecDeque<String> = VecDeque::new();

        loop {
            interval.tick().await;
            if app_state.traffic_sub_gen.load(Ordering::SeqCst) != gen {
                break;
            }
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
                let client_opt = app_state.mihomo.read().await.clone();
                if let Some(client) = client_opt {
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
                            HashMap::with_capacity(snap.connections.len());
                        let mut all_items: Vec<(u64, ActiveConnectionItem)> =
                            Vec::with_capacity(snap.connections.len());

                        for c in snap.connections {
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

                            let is_reject = c
                                .chains
                                .first()
                                .is_some_and(|ch| ch == "REJECT" || ch == "REJECT-DROP")
                                || c.rule.to_ascii_uppercase().contains("REJECT");
                            if is_reject && seen_rejected_ids.insert(c.id.clone()) {
                                app_state.blocked_today.fetch_add(1, Ordering::Relaxed);
                                rejected_fifo.push_back(c.id.clone());
                                if rejected_fifo.len() > 4096 {
                                    if let Some(old_id) = rejected_fifo.pop_front() {
                                        seen_rejected_ids.remove(&old_id);
                                    }
                                }
                            }

                            let mut item = c.into_active_item();
                            item.down_bps = c_down_bps;
                            item.up_bps = c_up_bps;
                            let total_bps = c_down_bps.saturating_add(c_up_bps);
                            let total_bytes = cur_down.saturating_add(cur_up);
                            let sort_key = total_bps
                                .saturating_mul(1_000_000)
                                .saturating_add(total_bytes.min(999_999));
                            all_items.push((sort_key, item));
                        }
                        prev_conn_bytes = next_conn_bytes;

                        all_items.sort_by(|a, b| b.0.cmp(&a.0));
                        connections = all_items
                            .into_iter()
                            .take(100)
                            .map(|(_, item)| item)
                            .collect();
                    }
                }
            } else {
                *app_state.prev_traffic_sample.lock().await = None;
                prev_conn_bytes.clear();
            }

            if app_state.traffic_sub_gen.load(Ordering::SeqCst) != gen {
                break;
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
                if app_state.traffic_sub_gen.load(Ordering::SeqCst) == gen {
                    app_state.traffic_subscribed.store(false, Ordering::SeqCst);
                }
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

    state.reload_active_mihomo_config().await?;

    if let Some(client) = state.mihomo.read().await.as_ref() {
        let mut closed_ids: HashSet<String> = HashSet::new();
        if let Ok(snap) = client.get_connections().await {
            for conn in snap.connections {
                let conn_host = if !conn.metadata.host.is_empty() {
                    conn.metadata.host.as_str()
                } else {
                    conn.metadata.destination_ip.as_str()
                };
                if host_matches_override(conn_host, &clean_host) && closed_ids.insert(conn.id.clone())
                {
                    let _ = client.close_connection(&conn.id).await;
                }
            }
        }
        if let Some(cid) = conn_id {
            if closed_ids.insert(cid.clone()) {
                let _ = client.close_connection(&cid).await;
            }
        }
    }

    state.event_bus.publish(BusEvent::TrafficPolicyChanged {
        target_host: clean_host,
        policy,
    });
    Ok(())
}

fn host_matches_override(conn_host: &str, target_host: &str) -> bool {
    let ch = conn_host.trim().trim_end_matches('.');
    let th = target_host.trim().trim_end_matches('.');
    if ch.is_empty() || th.is_empty() {
        return false;
    }
    if ch.eq_ignore_ascii_case(th) {
        return true;
    }
    let ch_lower = ch.to_ascii_lowercase();
    let th_lower = th.to_ascii_lowercase();
    ch_lower.ends_with(&format!(".{th_lower}"))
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
    state.db.toggle_rule(&rule_id, enabled)?;
    state.reload_active_mihomo_config().await?;
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn traffic_delete_rule(
    state: State<'_, AppState>,
    rule_id: String,
) -> AppResult<()> {
    state.db.delete_rule(&rule_id)?;
    state.reload_active_mihomo_config().await?;
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
#[specta::specta]
pub async fn traffic_add_rule(
    state: State<'_, AppState>,
    name: String,
    description: String,
    match_expr: String,
    policy: TrafficPolicy,
) -> AppResult<TrafficRuleDto> {
    let clean_name = name.trim().to_string();
    let raw_expr = match_expr.trim();
    if clean_name.is_empty() {
        return Err(AppError::ValidationError {
            field: "name".to_string(),
            reason: "规则名称不能为空".to_string(),
        });
    }
    if raw_expr.is_empty() || raw_expr.contains('\n') || raw_expr.contains('\r') || raw_expr.contains('\0') {
        return Err(AppError::ValidationError {
            field: "match_expr".to_string(),
            reason: "匹配表达式不能为空或包含换行控制符".to_string(),
        });
    }

    let normalized_expr = if raw_expr.contains(',') {
        raw_expr.to_string()
    } else if !raw_expr.chars().any(char::is_whitespace) {
        format!("DOMAIN-SUFFIX,{raw_expr}")
    } else {
        return Err(AppError::ValidationError {
            field: "match_expr".to_string(),
            reason: "请输入合法的 Clash 规则表达式（如 DOMAIN-SUFFIX,example.com 或 IP-CIDR,1.2.3.0/24）".to_string(),
        });
    };

    let clean_desc = description.trim();
    let kind = if normalized_expr
        .to_ascii_uppercase()
        .starts_with("PROCESS-NAME,")
    {
        RuleKind::ProcessOverride
    } else {
        RuleKind::DomainOverride
    };

    let rule = TrafficRuleDto {
        id: format!("ru-custom-{}", &Uuid::new_v4().to_string()[..8]),
        kind,
        name: clean_name,
        description: if clean_desc.is_empty() {
            String::new()
        } else {
            clean_desc.to_string()
        },
        match_pattern: normalized_expr,
        policy,
        enabled: true,
        priority: 8,
        updated_at: Utc::now().timestamp(),
    };

    state.db.insert_custom_rule(&rule)?;
    state.reload_active_mihomo_config().await?;
    Ok(rule)
}

#[tauri::command]
#[specta::specta]
pub async fn traffic_run_diagnostics(
    state: State<'_, AppState>,
    on_step: Channel<DiagStepEvent>,
) -> AppResult<()> {
    let connected = state.connected.load(Ordering::SeqCst);
    let port = state.active_mixed_port.load(Ordering::SeqCst);
    let proxy_port = if connected && port > 0 {
        Some(port)
    } else {
        None
    };

    run_four_step_diagnostics(connected, proxy_port, |step| {
        let _ = on_step.send(step);
    })
    .await?;
    Ok(())
}
