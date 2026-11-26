use std::collections::HashMap;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use wl_core::{
    models::{
        AppSettingsDto, RouteRecord, ServerRecord, SettingsPatch, SubscriptionRecord,
        SyncDeviceDto, SyncStatusDto, SyncTombstone, TrafficRuleDto,
    },
    AppResult, Database,
};

use crate::crypto::{
    decrypt_with_key, encrypt_with_key, EncryptedEnvelope, KEY_LEN, SALT_LEN,
};

pub const SYNC_SNAPSHOT_VERSION: u32 = 1;

/// Plaintext sync snapshot serialized inside an `EncryptedEnvelope`.
/// Sensitive credentials (SSH private keys, API keys, subscription tokens) are NEVER included.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncSnapshot {
    pub version: u32,
    pub revision: u64,
    pub exported_at: i64,
    pub device_id: String,
    pub settings: AppSettingsDto,
    pub subscriptions: Vec<SubscriptionRecord>,
    pub routes: Vec<RouteRecord>,
    pub rules: Vec<TrafficRuleDto>,
    #[serde(default)]
    pub servers: Vec<ServerRecord>,
    pub tombstones: Vec<SyncTombstone>,
}

/// Coordinates encrypted snapshot export and tombstone-safe CRDT-style merge.
pub struct SyncManager;

impl SyncManager {
    /// Build an unencrypted `SyncSnapshot` from SQLite state (omitting all Keyring secrets).
    pub fn build_snapshot(
        db: &Database,
        device_id: &str,
        revision: u64,
    ) -> AppResult<SyncSnapshot> {
        let settings = db.get_settings()?;
        let subs = db.list_subscriptions()?;
        let mut sub_records = Vec::with_capacity(subs.len());
        for s in subs {
            if let Ok(rec) = db.get_subscription_record(&s.id) {
                sub_records.push(rec);
            }
        }
        let routes = db.list_routes_with_ir()?;
        let rules = db.list_rules()?;
        let servers = db.list_server_records()?;
        let tombstones = db.list_tombstones()?;

        Ok(SyncSnapshot {
            version: SYNC_SNAPSHOT_VERSION,
            revision,
            exported_at: Utc::now().timestamp(),
            device_id: device_id.to_string(),
            settings,
            subscriptions: sub_records,
            routes,
            rules,
            servers,
            tombstones,
        })
    }

    /// Serialize and encrypt the local snapshot with `XChaCha20-Poly1305`.
    pub fn export_encrypted_snapshot(
        db: &Database,
        key: &[u8; KEY_LEN],
        salt: &[u8; SALT_LEN],
        device_id: &str,
        revision: u64,
    ) -> AppResult<EncryptedEnvelope> {
        let snapshot = Self::build_snapshot(db, device_id, revision)?;
        let json = serde_json::to_vec(&snapshot)?;
        encrypt_with_key(key, salt, &json)
    }

    /// Decrypt a remote encrypted snapshot and merge it into `db`, respecting
    /// `sync_tombstones` so deleted subscriptions, routes, rules, or servers never resurrect.
    pub fn apply_remote_snapshot(
        db: &Database,
        key: &[u8; KEY_LEN],
        envelope: &EncryptedEnvelope,
    ) -> AppResult<SyncStatusDto> {
        let plaintext = decrypt_with_key(key, envelope)?;
        let remote: SyncSnapshot = serde_json::from_slice(&plaintext)?;

        let mut merged_tombstones: HashMap<(String, String), i64> = HashMap::new();
        for t in db.list_tombstones()? {
            merged_tombstones
                .entry((t.entity_type, t.entity_id))
                .and_modify(|ts| *ts = (*ts).max(t.deleted_at))
                .or_insert(t.deleted_at);
        }
        for t in &remote.tombstones {
            db.record_tombstone(&t.entity_type, &t.entity_id, t.deleted_at)?;
            merged_tombstones
                .entry((t.entity_type.clone(), t.entity_id.clone()))
                .and_modify(|ts| *ts = (*ts).max(t.deleted_at))
                .or_insert(t.deleted_at);
        }

        // Purge local entities deleted on remote after their last local update.
        for sub in db.list_subscriptions()? {
            if let Some(&del_ts) = merged_tombstones.get(&("subscription".to_string(), sub.id.clone())) {
                if del_ts >= sub.updated_at {
                    let _ = db.delete_subscription(&sub.id);
                }
            }
        }
        for route in db.list_routes_with_ir()? {
            if let Some(&del_ts) = merged_tombstones.get(&("route".to_string(), route.route.id.clone())) {
                if del_ts >= route.updated_at {
                    let _ = db.delete_route(&route.route.id);
                }
            }
        }
        for rule in db.list_rules()? {
            if let Some(&del_ts) = merged_tombstones.get(&("rule".to_string(), rule.id.clone())) {
                if del_ts >= rule.updated_at {
                    let _ = db.delete_rule(&rule.id);
                }
            }
        }
        for srv in db.list_server_records()? {
            if let Some(&del_ts) =
                merged_tombstones.get(&("server".to_string(), srv.overview.id.clone()))
            {
                if del_ts >= srv.updated_at {
                    let _ = db.delete_server(&srv.overview.id);
                }
            }
        }

        let mut applied_count: u32 = 0;

        // Apply remote subscriptions if not tombstoned.
        for sub in &remote.subscriptions {
            let tomb = merged_tombstones.get(&("subscription".to_string(), sub.info.id.clone()));
            if tomb.is_some_and(|&d| d >= sub.info.updated_at) {
                continue;
            }
            db.upsert_subscription(sub)?;
            applied_count += 1;
        }

        // Apply remote routes if not tombstoned (and parent subscription wasn't deleted).
        for route in &remote.routes {
            let route_tomb = merged_tombstones.get(&("route".to_string(), route.route.id.clone()));
            if route_tomb.is_some_and(|&d| d >= route.updated_at) {
                continue;
            }
            if let Some(sub_id) = &route.route.subscription_id {
                let sub_tomb = merged_tombstones.get(&("subscription".to_string(), sub_id.clone()));
                if sub_tomb.is_some_and(|&d| d >= route.updated_at) {
                    continue;
                }
            }
            db.upsert_route(route)?;
            applied_count += 1;
        }

        // Apply remote rules if not tombstoned.
        for rule in &remote.rules {
            let tomb = merged_tombstones.get(&("rule".to_string(), rule.id.clone()));
            if tomb.is_some_and(|&d| d >= rule.updated_at) {
                continue;
            }
            db.upsert_rule(rule)?;
            applied_count += 1;
        }

        // Apply remote server metadata if not tombstoned (never carries plaintext secrets).
        for srv in &remote.servers {
            let tomb = merged_tombstones.get(&("server".to_string(), srv.overview.id.clone()));
            if tomb.is_some_and(|&d| d >= srv.updated_at) {
                continue;
            }
            db.upsert_server_metadata(srv)?;
            applied_count += 1;
        }

        // Apply newer settings (Last-Write-Wins on updated_at).
        let local_settings = db.get_settings()?;
        if remote.settings.updated_at > local_settings.updated_at {
            db.update_settings(SettingsPatch {
                theme: Some(remote.settings.theme),
                language: Some(remote.settings.language),
                routing_mode: Some(remote.settings.routing_mode),
                active_route_id: Some(remote.settings.active_route_id.clone()),
                ai_model: Some(remote.settings.ai_model.clone()),
                require_approval: Some(remote.settings.require_approval),
                readonly_auto: Some(remote.settings.readonly_auto),
                tun_mode: Some(remote.settings.tun_mode),
                auto_failover: Some(remote.settings.auto_failover),
                keepalive_on_exit: Some(remote.settings.keepalive_on_exit),
                auto_launch: Some(remote.settings.auto_launch),
                sidecar_width: Some(remote.settings.sidecar_width),
                sync_endpoint: Some(remote.settings.sync_endpoint.clone()),
                telemetry_auto_refresh: Some(remote.settings.telemetry_auto_refresh),
                telemetry_refresh_interval_secs: Some(remote.settings.telemetry_refresh_interval_secs),
            })?;
            applied_count += 1;
        }

        let now = Utc::now().timestamp();
        db.upsert_sync_device(&SyncDeviceDto {
            device_id: remote.device_id.clone(),
            device_name: format!("Synced Peer ({})", remote.device_id),
            platform: "linux".to_string(),
            is_current: false,
            last_sync_at: now,
            last_revision: remote.revision,
        })?;

        let devices = db.list_sync_devices()?;
        Ok(SyncStatusDto {
            last_sync_at: Some(now),
            revision: remote.revision,
            devices,
            synced_entities: applied_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::derive_key_argon2id;

    #[test]
    fn tombstone_prevents_deleted_subscription_resurrection() {
        use wl_core::models::{
            RouteNode, RouteRecord, RouteSource, SubscriptionInfo, SubscriptionRecord,
        };

        let local_db = Database::open_in_memory().unwrap();
        let remote_db = Database::open_in_memory().unwrap();

        let salt = [7u8; SALT_LEN];
        let key = derive_key_argon2id(b"sync-master-passphrase", &salt).unwrap();

        let sub = SubscriptionRecord {
            info: SubscriptionInfo {
                id: "sub2".to_string(),
                name: "Test Sub 2".to_string(),
                url_masked: "https://sub.example.com/sub2".to_string(),
                preferred_proto: "VLESS Reality".to_string(),
                node_count: 1,
                updated_at: 1795611400,
            },
            url_key_ref: "sub_url:sub2".to_string(),
            etag: None,
            created_at: 1795611400,
        };
        let route = RouteRecord {
            route: RouteNode {
                id: "r-de-fra".to_string(),
                name: "Frankfurt Test".to_string(),
                short_name: "Frankfurt".to_string(),
                source: RouteSource::Subscription,
                subscription_id: Some("sub2".to_string()),
                server_id: None,
                protocol: "AnyTLS".to_string(),
                scene: "Custom".to_string(),
                city: "法兰克福".to_string(),
                latency_ms: None,
                has_cf_fallback: false,
                active_path: Some("primary".to_string()),
            },
            proxy_ir_json: r#"{"name":"Frankfurt Test","type":"anytls","server":"1.1.1.1","port":443}"#
                .to_string(),
            created_at: 1795611400,
            updated_at: 1795611400,
        };

        local_db.upsert_subscription(&sub).unwrap();
        local_db.upsert_route(&route).unwrap();
        remote_db.upsert_subscription(&sub).unwrap();
        remote_db.upsert_route(&route).unwrap();

        // Remote still has sub2; local deletes sub2 at a future timestamp.
        let future_ts = Utc::now().timestamp() + 60;
        local_db.delete_subscription("sub2").unwrap();
        local_db
            .record_tombstone("subscription", "sub2", future_ts)
            .unwrap();
        local_db
            .record_tombstone("route", "r-de-fra", future_ts)
            .unwrap();

        let env = SyncManager::export_encrypted_snapshot(&remote_db, &key, &salt, "dev-remote", 2)
            .unwrap();
        SyncManager::apply_remote_snapshot(&local_db, &key, &env).unwrap();

        let subs = local_db.list_subscriptions().unwrap();
        assert!(!subs.iter().any(|s| s.id == "sub2"));
        let routes = local_db.list_routes().unwrap();
        assert!(!routes.iter().any(|r| r.id == "r-de-fra"));
    }

    #[test]
    fn server_metadata_sync_and_tombstone_work() {
        use wl_core::models::{ServerOverview, SshAuthMethod};

        let local_db = Database::open_in_memory().unwrap();
        let remote_db = Database::open_in_memory().unwrap();

        let salt = [9u8; SALT_LEN];
        let key = derive_key_argon2id(b"server-sync-test", &salt).unwrap();

        let srv1 = ServerOverview {
            id: "srv-1".to_string(),
            name: "Edge-1".to_string(),
            region: "JP".to_string(),
            spec: "2C4G".to_string(),
            host: "203.0.113.10".to_string(),
            port: 22,
            username: "root".to_string(),
            os_name: "Ubuntu 24.04".to_string(),
            cpu_pct: 10.0,
            mem_used_mb: 1024,
            mem_total_mb: 4096,
            disk_used_gb: 20,
            disk_total_gb: 80,
            load_1m: 0.1,
            uptime_days: 5,
            status: "online".to_string(),
            services: vec![],
        };
        let srv2 = ServerOverview {
            id: "srv-2".to_string(),
            name: "Edge-2".to_string(),
            host: "203.0.113.20".to_string(),
            ..srv1.clone()
        };

        remote_db
            .insert_server(&srv1, &SshAuthMethod::SshAgent)
            .unwrap();
        remote_db
            .insert_server(&srv2, &SshAuthMethod::SshAgent)
            .unwrap();
        local_db
            .insert_server(&srv2, &SshAuthMethod::SshAgent)
            .unwrap();

        let future_ts = Utc::now().timestamp() + 60;
        local_db.delete_server("srv-2").unwrap();
        local_db
            .record_tombstone("server", "srv-2", future_ts)
            .unwrap();

        let env = SyncManager::export_encrypted_snapshot(&remote_db, &key, &salt, "dev-remote", 3)
            .unwrap();
        SyncManager::apply_remote_snapshot(&local_db, &key, &env).unwrap();

        let local_servers = local_db.list_servers().unwrap();
        assert!(local_servers.iter().any(|s| s.id == "srv-1"));
        assert!(!local_servers.iter().any(|s| s.id == "srv-2"));
    }
}
