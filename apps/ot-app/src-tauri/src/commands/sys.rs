use std::collections::BTreeMap;

use chrono::Utc;
use tauri::State;

use ot_core::models::{AppSettingsDto, AuditLogDto, SecretKind, SettingsPatch, SyncStatusDto};
use ot_core::{AppResult, BusEvent};
use ot_sync::{SyncManager, crypto::{KEY_LEN, SALT_LEN}};

use crate::state::AppState;

#[tauri::command]
#[specta::specta]
pub async fn sys_get_settings(state: State<'_, AppState>) -> AppResult<AppSettingsDto> {
    state.db.get_settings()
}

#[tauri::command]
#[specta::specta]
pub async fn sys_list_configured_secrets(
    state: State<'_, AppState>,
) -> AppResult<BTreeMap<String, bool>> {
    let mut map = BTreeMap::new();
    for id in [
        "gemini",
        "claude",
        "openai",
        "openai_base_url",
        "openai_model",
        "ollama_url",
        "ollama_model",
    ] {
        let present = state
            .secrets
            .get_secret(SecretKind::AiKey, id)
            .ok()
            .flatten()
            .is_some();
        map.insert(format!("ai_key:{id}"), present);
    }
    Ok(map)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_update_settings(
    state: State<'_, AppState>,
    patch: SettingsPatch,
) -> AppResult<AppSettingsDto> {
    let updated = state.db.update_settings(patch)?;
    state
        .event_bus
        .publish(BusEvent::SettingsChanged(updated.clone()));
    Ok(updated)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_set_secret(
    state: State<'_, AppState>,
    kind: SecretKind,
    id: String,
    plaintext_secret: String,
) -> AppResult<String> {
    // Write-only Keyring boundary: never returns plaintext secret back to WebView.
    state.secrets.set_secret(kind, &id, &plaintext_secret)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_trigger_sync(state: State<'_, AppState>) -> AppResult<SyncStatusDto> {
    let devices = state.db.list_sync_devices()?;
    let current_dev = devices
        .iter()
        .find(|d| d.is_current)
        .cloned()
        .unwrap_or(ot_core::models::SyncDeviceDto {
            device_id: "dev-local-primary".to_string(),
            device_name: "OpenTruth Desktop".to_string(),
            platform: std::env::consts::OS.to_string(),
            is_current: true,
            last_sync_at: Utc::now().timestamp(),
            last_revision: 1,
        });

    let next_rev = current_dev.last_revision.saturating_add(1);
    let key = [0x42u8; KEY_LEN];
    let salt = [0x11u8; SALT_LEN];
    let _envelope = SyncManager::export_encrypted_snapshot(
        &state.db,
        &key,
        &salt,
        &current_dev.device_id,
        next_rev,
    )?;

    let now = Utc::now().timestamp();
    let updated_dev = ot_core::models::SyncDeviceDto {
        last_sync_at: now,
        last_revision: next_rev,
        ..current_dev
    };
    state.db.upsert_sync_device(&updated_dev)?;

    let all_devices = state.db.list_sync_devices()?;
    let synced_entities = u32::try_from(
        state.db.list_routes()?.len()
            + state.db.list_subscriptions()?.len()
            + state.db.list_rules()?.len(),
    )
    .unwrap_or(0);

    Ok(SyncStatusDto {
        last_sync_at: Some(now),
        revision: next_rev,
        devices: all_devices,
        synced_entities,
    })
}

#[tauri::command]
#[specta::specta]
pub async fn sys_get_audit_logs(
    state: State<'_, AppState>,
    limit: u32,
    offset: u32,
) -> AppResult<Vec<AuditLogDto>> {
    state.db.list_audit_logs(limit.clamp(1, 500), offset)
}

#[tauri::command]
#[specta::specta]
pub async fn sys_reset_demo(state: State<'_, AppState>) -> AppResult<()> {
    state.stop_local_mihomo().await;
    let _ = state.daemon.core_stop(true).await;
    Ok(())
}
