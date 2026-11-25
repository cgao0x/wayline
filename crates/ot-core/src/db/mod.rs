use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{AppError, AppResult};
use crate::models::{
    AiExecutionPlanDto, AiMessageDto, AiSessionDto, AppSettingsDto, ApprovalDecision, AuditLogDto,
    HostScope, KnownHostEntry, ManagedServiceStatus, NewAuditLog, RouteNode, RouteRecord,
    RouteSource, RoutingMode, RuleKind, ServerCredentialMeta, ServerOverview, SettingsPatch,
    SshAuthMethod, SubscriptionInfo, SubscriptionRecord, SyncDeviceDto, SyncTombstone, ThemeMode,
    TrafficPolicy, TrafficRuleDto,
};

const SCHEMA_SQL: &str = include_str!("schema.sql");

/// Ephemeral runtime telemetry supplement for a server (hydrated on startup/refresh).
#[derive(Debug, Clone)]
pub struct ServerTelemetryExtra {
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_used_gb: u64,
    pub disk_total_gb: u64,
    pub load_1m: f32,
    pub uptime_days: u32,
    pub services: Vec<ManagedServiceStatus>,
}

/// Thread-safe SQLite WAL persistence handle (Single Source of Truth).
#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    telemetry_cache: Arc<RwLock<HashMap<String, ServerTelemetryExtra>>>,
    active_paths: Arc<RwLock<HashMap<String, String>>>,
}

impl Database {
    /// Open or create the SQLite WAL database at `path`, apply Pragmas, migrate DDL,
    /// and seed initial defaults on first boot.
    pub fn open(path: impl AsRef<Path>) -> AppResult<Self> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| AppError::StorageError {
                    message: format!("failed to create db directory: {e}"),
                })?;
            }
        }
        let conn = Connection::open(path)?;
        Self::init_connection(conn)
    }

    /// Open an isolated in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> AppResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> AppResult<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;

        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            telemetry_cache: Arc::new(RwLock::new(Self::default_telemetry_map())),
            active_paths: Arc::new(RwLock::new(HashMap::new())),
        };
        db.seed_defaults_if_empty()?;
        Ok(db)
    }

    fn lock_conn(&self) -> AppResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| AppError::StorageError {
            message: "SQLite connection mutex poisoned".to_string(),
        })
    }

    fn now_ts() -> i64 {
        Utc::now().timestamp()
    }

    fn default_telemetry_map() -> HashMap<String, ServerTelemetryExtra> {
        HashMap::new()
    }

    fn seed_defaults_if_empty(&self) -> AppResult<()> {
        let now = Self::now_ts();
        let conn = self.lock_conn()?;

        let settings_exists: i64 = conn.query_row(
            "SELECT COUNT(*) FROM app_settings WHERE id = 1",
            [],
            |r| r.get(0),
        )?;
        if settings_exists == 0 {
            conn.execute(
                "INSERT INTO app_settings (
                    id, theme, routing_mode, active_route_id, ai_model,
                    require_approval, readonly_auto, tun_mode, auto_failover,
                    auto_launch, sidecar_width, sync_endpoint, updated_at
                ) VALUES (1, 'system', 'smart_split', NULL, 'Gemini 2.5 Pro', 1, 1, 0, 1, 0, 356, NULL, ?1)",
                params![now],
            )?;
        }

        let rule_count: i64 = conn.query_row("SELECT COUNT(*) FROM rules", [], |r| r.get(0))?;
        if rule_count == 0 {
            let demo_rules = [
                (
                    "ru1",
                    "builtin_group",
                    "AI 服务固定高纯净出口",
                    "OpenAI、Claude、Gemini 等对话与 API 自动锁定低风控节点",
                    "DOMAIN-SUFFIX,openai.com",
                    "proxy",
                    1,
                    10,
                ),
                (
                    "ru2",
                    "builtin_group",
                    "局域网与国内常用服务直连",
                    "私有网段与常见国内站点绕过隧道，保持最低延迟",
                    "GEOIP,CN",
                    "direct",
                    1,
                    20,
                ),
                (
                    "ru3",
                    "builtin_group",
                    "恶意域名与遥测追踪拦截",
                    "在 DNS 解析层拦截已知广告脚本与异常外连请求",
                    "DOMAIN-KEYWORD,tracker",
                    "reject",
                    1,
                    30,
                ),
                (
                    "ru4",
                    "builtin_group",
                    "GitHub 与容器镜像加速",
                    "代码拉取与 Docker Pull 流量分流至高带宽节点",
                    "DOMAIN-SUFFIX,github.com",
                    "proxy",
                    1,
                    40,
                ),
                (
                    "ru5",
                    "builtin_group",
                    "主线路异常自动切换备用隧道",
                    "连续 3 次握手超时时自动切换到 Cloudflare Tunnel 兜底路线",
                    "FALLBACK,AUTO",
                    "proxy",
                    1,
                    50,
                ),
            ];
            for rule in demo_rules {
                conn.execute(
                    "INSERT INTO rules (id, kind, name, description, match_pattern, policy, enabled, priority, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        rule.0, rule.1, rule.2, rule.3, rule.4, rule.5, rule.6, rule.7, now
                    ],
                )?;
            }
        }

        let dev_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM sync_devices", [], |r| r.get(0))?;
        if dev_count == 0 {
            let platform = if cfg!(target_os = "macos") {
                "macos"
            } else if cfg!(target_os = "windows") {
                "windows"
            } else {
                "linux"
            };
            let device_name = std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| "Local Workstation".to_string());
            conn.execute(
                "INSERT INTO sync_devices (device_id, device_name, platform, is_current, last_sync_at, last_revision)
                 VALUES (?1, ?2, ?3, 1, ?4, 1)",
                params!["dev-local-primary", device_name, platform, now],
            )?;
        }

        let session_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM ai_sessions", [], |r| r.get(0))?;
        if session_count == 0 {
            conn.execute(
                "INSERT INTO ai_sessions (id, title, default_scope_type, default_server_id, created_at, updated_at)
                 VALUES ('sess-default', '运维与网络助手', 'all', NULL, ?1, ?1)",
                params![now],
            )?;
            conn.execute(
                "INSERT INTO ai_messages (id, session_id, role, content, plan_id, plan_json, created_at)
                 VALUES ('m0', 'sess-default', 'assistant', ?1, NULL, NULL, ?2)",
                params![
                    "就绪。请在「设置」中填入大模型 API Key（支持 Gemini、Claude、OpenAI 兼容接口或本地 Ollama），并在「路线」「云主机」添加真实节点或 SSH 主机后开始使用。",
                    now
                ],
            )?;
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Settings CRUD
    // -----------------------------------------------------------------------

    pub fn get_settings(&self) -> AppResult<AppSettingsDto> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT theme, routing_mode, active_route_id, ai_model, require_approval,
                    readonly_auto, tun_mode, auto_failover, auto_launch, sidecar_width,
                    sync_endpoint, updated_at
             FROM app_settings WHERE id = 1",
            [],
            |row| {
                let theme_str: String = row.get(0)?;
                let mode_str: String = row.get(1)?;
                Ok(AppSettingsDto {
                    theme: ThemeMode::from_db_str(&theme_str).unwrap_or(ThemeMode::System),
                    routing_mode: RoutingMode::from_db_str(&mode_str)
                        .unwrap_or(RoutingMode::SmartSplit),
                    active_route_id: row.get(2)?,
                    ai_model: row.get(3)?,
                    require_approval: row.get::<_, i64>(4)? != 0,
                    readonly_auto: row.get::<_, i64>(5)? != 0,
                    tun_mode: row.get::<_, i64>(6)? != 0,
                    auto_failover: row.get::<_, i64>(7)? != 0,
                    auto_launch: row.get::<_, i64>(8)? != 0,
                    sidecar_width: row.get::<_, u16>(9)?,
                    sync_endpoint: row.get(10)?,
                    updated_at: row.get(11)?,
                })
            },
        )
        .map_err(AppError::from)
    }

    pub fn update_settings(&self, patch: SettingsPatch) -> AppResult<AppSettingsDto> {
        let mut current = self.get_settings()?;
        if let Some(v) = patch.theme {
            current.theme = v;
        }
        if let Some(v) = patch.routing_mode {
            current.routing_mode = v;
        }
        if let Some(v) = patch.active_route_id {
            current.active_route_id = v;
        }
        if let Some(v) = patch.ai_model {
            current.ai_model = v;
        }
        if let Some(v) = patch.require_approval {
            current.require_approval = v;
        }
        if let Some(v) = patch.readonly_auto {
            current.readonly_auto = v;
        }
        if let Some(v) = patch.tun_mode {
            current.tun_mode = v;
        }
        if let Some(v) = patch.auto_failover {
            current.auto_failover = v;
        }
        if let Some(v) = patch.auto_launch {
            current.auto_launch = v;
        }
        if let Some(v) = patch.sidecar_width {
            if !(280..=520).contains(&v) {
                return Err(AppError::ValidationError {
                    field: "sidecar_width".to_string(),
                    reason: "must be between 280 and 520".to_string(),
                });
            }
            current.sidecar_width = v;
        }
        if let Some(v) = patch.sync_endpoint {
            current.sync_endpoint = v;
        }

        let now = Self::now_ts();
        current.updated_at = now;

        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE app_settings SET
                theme = ?1,
                routing_mode = ?2,
                active_route_id = ?3,
                ai_model = ?4,
                require_approval = ?5,
                readonly_auto = ?6,
                tun_mode = ?7,
                auto_failover = ?8,
                auto_launch = ?9,
                sidecar_width = ?10,
                sync_endpoint = ?11,
                updated_at = ?12
             WHERE id = 1",
            params![
                current.theme.as_db_str(),
                current.routing_mode.as_db_str(),
                current.active_route_id,
                current.ai_model,
                i32::from(current.require_approval),
                i32::from(current.readonly_auto),
                i32::from(current.tun_mode),
                i32::from(current.auto_failover),
                i32::from(current.auto_launch),
                current.sidecar_width,
                current.sync_endpoint,
                current.updated_at,
            ],
        )?;
        Ok(current)
    }

    // -----------------------------------------------------------------------
    // Subscriptions & Routes CRUD
    // -----------------------------------------------------------------------

    pub fn list_subscriptions(&self) -> AppResult<Vec<SubscriptionInfo>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, url_masked, preferred_proto, node_count, last_updated_at
             FROM subscriptions ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SubscriptionInfo {
                id: row.get(0)?,
                name: row.get(1)?,
                url_masked: row.get(2)?,
                preferred_proto: row.get(3)?,
                node_count: row.get::<_, u32>(4)?,
                updated_at: row.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    pub fn get_subscription_record(&self, id: &str) -> AppResult<SubscriptionRecord> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, name, url_masked, url_key_ref, preferred_proto, node_count, last_updated_at, etag, created_at
             FROM subscriptions WHERE id = ?1",
            params![id],
            |row| {
                Ok(SubscriptionRecord {
                    info: SubscriptionInfo {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        url_masked: row.get(2)?,
                        preferred_proto: row.get(4)?,
                        node_count: row.get::<_, u32>(5)?,
                        updated_at: row.get(6)?,
                    },
                    url_key_ref: row.get(3)?,
                    etag: row.get(7)?,
                    created_at: row.get(8)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound {
            resource: format!("subscription:{id}"),
        })
    }

    pub fn upsert_subscription(&self, rec: &SubscriptionRecord) -> AppResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO subscriptions (
                id, name, url_masked, url_key_ref, preferred_proto, node_count,
                last_updated_at, etag, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                url_masked = excluded.url_masked,
                url_key_ref = excluded.url_key_ref,
                preferred_proto = excluded.preferred_proto,
                node_count = excluded.node_count,
                last_updated_at = excluded.last_updated_at,
                etag = excluded.etag,
                updated_at = excluded.updated_at",
            params![
                rec.info.id,
                rec.info.name,
                rec.info.url_masked,
                rec.url_key_ref,
                rec.info.preferred_proto,
                rec.info.node_count,
                rec.info.updated_at,
                rec.etag,
                rec.created_at,
                rec.info.updated_at,
            ],
        )?;
        conn.execute(
            "DELETE FROM sync_tombstones WHERE entity_type = 'subscription' AND entity_id = ?1",
            params![rec.info.id],
        )?;
        Ok(())
    }

    pub fn delete_subscription(&self, id: &str) -> AppResult<()> {
        let now = Self::now_ts();
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;

        let route_ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id FROM routes WHERE subscription_id = ?1")?;
            let rows = stmt.query_map(params![id], |r| r.get(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let affected = tx.execute("DELETE FROM subscriptions WHERE id = ?1", params![id])?;
        if affected == 0 {
            return Err(AppError::NotFound {
                resource: format!("subscription:{id}"),
            });
        }

        tx.execute(
            "INSERT INTO sync_tombstones (entity_type, entity_id, deleted_at)
             VALUES ('subscription', ?1, ?2)
             ON CONFLICT(entity_type, entity_id) DO UPDATE SET deleted_at = excluded.deleted_at",
            params![id, now],
        )?;
        for rid in route_ids {
            tx.execute(
                "INSERT INTO sync_tombstones (entity_type, entity_id, deleted_at)
                 VALUES ('route', ?1, ?2)
                 ON CONFLICT(entity_type, entity_id) DO UPDATE SET deleted_at = excluded.deleted_at",
                params![rid, now],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn list_routes(&self) -> AppResult<Vec<RouteNode>> {
        Ok(self
            .list_routes_with_ir()?
            .into_iter()
            .map(|r| r.route)
            .collect())
    }

    pub fn list_routes_with_ir(&self) -> AppResult<Vec<RouteRecord>> {
        let active_paths = self
            .active_paths
            .read()
            .map_err(|_| AppError::StorageError {
                message: "active_paths lock poisoned".to_string(),
            })?;
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, short_name, source, subscription_id, server_id,
                    protocol, scene, city, latency_ms, has_cf_fallback,
                    proxy_ir_json, created_at, updated_at
             FROM routes ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let src_str: String = row.get(3)?;
            let has_cf = row.get::<_, i64>(10)? != 0;
            let active_path = if has_cf {
                Some(
                    active_paths
                        .get(&id)
                        .cloned()
                        .unwrap_or_else(|| "primary".to_string()),
                )
            } else {
                None
            };
            Ok(RouteRecord {
                route: RouteNode {
                    id,
                    name: row.get(1)?,
                    short_name: row.get(2)?,
                    source: RouteSource::from_db_str(&src_str).unwrap_or(RouteSource::PublicEdge),
                    subscription_id: row.get(4)?,
                    server_id: row.get(5)?,
                    protocol: row.get(6)?,
                    scene: row.get(7)?,
                    city: row.get(8)?,
                    latency_ms: row.get::<_, Option<u32>>(9)?,
                    has_cf_fallback: has_cf,
                    active_path,
                },
                proxy_ir_json: row.get(11)?,
                created_at: row.get(12)?,
                updated_at: row.get(13)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    pub fn get_route(&self, id: &str) -> AppResult<RouteNode> {
        self.list_routes()?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| AppError::NotFound {
                resource: format!("route:{id}"),
            })
    }

    pub fn upsert_route(&self, rec: &RouteRecord) -> AppResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO routes (
                id, name, short_name, source, subscription_id, server_id,
                protocol, scene, city, latency_ms, has_cf_fallback,
                proxy_ir_json, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                short_name = excluded.short_name,
                source = excluded.source,
                subscription_id = excluded.subscription_id,
                server_id = excluded.server_id,
                protocol = excluded.protocol,
                scene = excluded.scene,
                city = excluded.city,
                latency_ms = excluded.latency_ms,
                has_cf_fallback = excluded.has_cf_fallback,
                proxy_ir_json = excluded.proxy_ir_json,
                updated_at = excluded.updated_at",
            params![
                rec.route.id,
                rec.route.name,
                rec.route.short_name,
                rec.route.source.as_db_str(),
                rec.route.subscription_id,
                rec.route.server_id,
                rec.route.protocol,
                rec.route.scene,
                rec.route.city,
                rec.route.latency_ms,
                i32::from(rec.route.has_cf_fallback),
                rec.proxy_ir_json,
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        conn.execute(
            "DELETE FROM sync_tombstones WHERE entity_type = 'route' AND entity_id = ?1",
            params![rec.route.id],
        )?;
        Ok(())
    }

    pub fn update_route_latency(&self, id: &str, latency_ms: Option<u32>) -> AppResult<()> {
        let now = Self::now_ts();
        let conn = self.lock_conn()?;
        let affected = conn.execute(
            "UPDATE routes SET latency_ms = ?1, updated_at = ?2 WHERE id = ?3",
            params![latency_ms, now, id],
        )?;
        if affected == 0 {
            return Err(AppError::NotFound {
                resource: format!("route:{id}"),
            });
        }
        Ok(())
    }

    pub fn set_route_active_path(&self, id: &str, path: &str) -> AppResult<()> {
        let mut guard = self
            .active_paths
            .write()
            .map_err(|_| AppError::StorageError {
                message: "active_paths lock poisoned".to_string(),
            })?;
        guard.insert(id.to_string(), path.to_string());
        Ok(())
    }

    pub fn delete_route(&self, id: &str) -> AppResult<()> {
        let now = Self::now_ts();
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let affected = tx.execute("DELETE FROM routes WHERE id = ?1", params![id])?;
        if affected == 0 {
            return Err(AppError::NotFound {
                resource: format!("route:{id}"),
            });
        }
        tx.execute(
            "INSERT INTO sync_tombstones (entity_type, entity_id, deleted_at)
             VALUES ('route', ?1, ?2)
             ON CONFLICT(entity_type, entity_id) DO UPDATE SET deleted_at = excluded.deleted_at",
            params![id, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Traffic Rules CRUD
    // -----------------------------------------------------------------------

    pub fn list_rules(&self) -> AppResult<Vec<TrafficRuleDto>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, kind, name, description, match_pattern, policy, enabled, priority, updated_at
             FROM rules ORDER BY priority ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let kind_str: String = row.get(1)?;
            let pol_str: String = row.get(5)?;
            Ok(TrafficRuleDto {
                id: row.get(0)?,
                kind: RuleKind::from_db_str(&kind_str).unwrap_or(RuleKind::BuiltinGroup),
                name: row.get(2)?,
                description: row.get(3)?,
                match_pattern: row.get(4)?,
                policy: TrafficPolicy::from_db_str(&pol_str).unwrap_or(TrafficPolicy::Proxy),
                enabled: row.get::<_, i64>(6)? != 0,
                priority: row.get(7)?,
                updated_at: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    pub fn upsert_rule(&self, rule: &TrafficRuleDto) -> AppResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO rules (id, kind, name, description, match_pattern, policy, enabled, priority, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                kind = excluded.kind,
                name = excluded.name,
                description = excluded.description,
                match_pattern = excluded.match_pattern,
                policy = excluded.policy,
                enabled = excluded.enabled,
                priority = excluded.priority,
                updated_at = excluded.updated_at",
            params![
                rule.id,
                rule.kind.as_db_str(),
                rule.name,
                rule.description,
                rule.match_pattern,
                rule.policy.as_db_str(),
                i32::from(rule.enabled),
                rule.priority,
                rule.updated_at,
            ],
        )?;
        conn.execute(
            "DELETE FROM sync_tombstones WHERE entity_type = 'rule' AND entity_id = ?1",
            params![rule.id],
        )?;
        Ok(())
    }

    pub fn toggle_rule(&self, rule_id: &str, enabled: bool) -> AppResult<()> {
        let now = Self::now_ts();
        let conn = self.lock_conn()?;
        let affected = conn.execute(
            "UPDATE rules SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
            params![i32::from(enabled), now, rule_id],
        )?;
        if affected == 0 {
            return Err(AppError::NotFound {
                resource: format!("rule:{rule_id}"),
            });
        }
        Ok(())
    }

    pub fn delete_rule(&self, rule_id: &str) -> AppResult<()> {
        let now = Self::now_ts();
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let affected = tx.execute("DELETE FROM rules WHERE id = ?1", params![rule_id])?;
        if affected == 0 {
            return Err(AppError::NotFound {
                resource: format!("rule:{rule_id}"),
            });
        }
        tx.execute(
            "INSERT INTO sync_tombstones (entity_type, entity_id, deleted_at)
             VALUES ('rule', ?1, ?2)
             ON CONFLICT(entity_type, entity_id) DO UPDATE SET deleted_at = excluded.deleted_at",
            params![rule_id, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Servers & Known Hosts CRUD
    // -----------------------------------------------------------------------

    pub fn list_servers(&self) -> AppResult<Vec<ServerOverview>> {
        let cache = self
            .telemetry_cache
            .read()
            .map_err(|_| AppError::StorageError {
                message: "telemetry_cache lock poisoned".to_string(),
            })?;
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, region, spec, host, port, username, os_name,
                    last_cpu_pct, last_mem_pct, last_disk_pct, last_status
             FROM servers ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let cpu_pct: f32 = row.get::<_, f64>(8)? as f32;
            let mem_pct: f64 = row.get(9)?;
            let disk_pct: f64 = row.get(10)?;
            let extra = cache.get(&id);

            let mem_total_mb = extra.map(|e| e.mem_total_mb).unwrap_or(4096);
            let mem_used_mb = extra
                .map(|e| e.mem_used_mb)
                .unwrap_or_else(|| ((mem_total_mb as f64) * (mem_pct / 100.0)).round() as u64);
            let disk_total_gb = extra.map(|e| e.disk_total_gb).unwrap_or(50);
            let disk_used_gb = extra
                .map(|e| e.disk_used_gb)
                .unwrap_or_else(|| ((disk_total_gb as f64) * (disk_pct / 100.0)).round() as u64);

            Ok(ServerOverview {
                id,
                name: row.get(1)?,
                region: row.get(2)?,
                spec: row.get(3)?,
                host: row.get(4)?,
                port: row.get::<_, u16>(5)?,
                username: row.get(6)?,
                os_name: row.get(7)?,
                cpu_pct,
                mem_used_mb,
                mem_total_mb,
                disk_used_gb,
                disk_total_gb,
                load_1m: extra.map(|e| e.load_1m).unwrap_or(cpu_pct / 100.0),
                uptime_days: extra.map(|e| e.uptime_days).unwrap_or(1),
                status: row.get(11)?,
                services: extra.map(|e| e.services.clone()).unwrap_or_default(),
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    pub fn get_server(&self, id: &str) -> AppResult<ServerOverview> {
        self.list_servers()?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| AppError::NotFound {
                resource: format!("server:{id}"),
            })
    }

    pub fn get_server_credential_meta(&self, id: &str) -> AppResult<ServerCredentialMeta> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, name, host, port, username, auth_method, key_ref_id
             FROM servers WHERE id = ?1",
            params![id],
            |row| {
                let method_str: String = row.get(5)?;
                let key_ref_id: Option<String> = row.get(6)?;
                let auth_method = match method_str.as_str() {
                    "managed_ed25519" => SshAuthMethod::ManagedEd25519 {
                        key_ref_id: key_ref_id.unwrap_or_default(),
                    },
                    "password" => SshAuthMethod::Password {
                        key_ref_id: key_ref_id.unwrap_or_default(),
                    },
                    _ => SshAuthMethod::SshAgent,
                };
                Ok(ServerCredentialMeta {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    host: row.get(2)?,
                    port: row.get::<_, u16>(3)?,
                    username: row.get(4)?,
                    auth_method,
                })
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound {
            resource: format!("server:{id}"),
        })
    }

    pub fn insert_server(
        &self,
        overview: &ServerOverview,
        auth_method: &SshAuthMethod,
    ) -> AppResult<()> {
        let now = Self::now_ts();
        let conn = self.lock_conn()?;
        let mem_pct = if overview.mem_total_mb > 0 {
            (overview.mem_used_mb as f64 / overview.mem_total_mb as f64) * 100.0
        } else {
            0.0
        };
        let disk_pct = if overview.disk_total_gb > 0 {
            (overview.disk_used_gb as f64 / overview.disk_total_gb as f64) * 100.0
        } else {
            0.0
        };

        conn.execute(
            "INSERT INTO servers (
                id, name, region, spec, host, port, username, auth_method,
                key_ref_id, os_name, last_cpu_pct, last_mem_pct, last_disk_pct,
                last_status, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
            params![
                overview.id,
                overview.name,
                overview.region,
                overview.spec,
                overview.host,
                overview.port,
                overview.username,
                auth_method.as_db_str(),
                auth_method.key_ref_id(),
                overview.os_name,
                overview.cpu_pct as f64,
                mem_pct,
                disk_pct,
                overview.status,
                now,
            ],
        )?;
        conn.execute(
            "DELETE FROM sync_tombstones WHERE entity_type = 'server' AND entity_id = ?1",
            params![overview.id],
        )?;

        let mut cache = self
            .telemetry_cache
            .write()
            .map_err(|_| AppError::StorageError {
                message: "telemetry_cache lock poisoned".to_string(),
            })?;
        cache.insert(
            overview.id.clone(),
            ServerTelemetryExtra {
                mem_used_mb: overview.mem_used_mb,
                mem_total_mb: overview.mem_total_mb,
                disk_used_gb: overview.disk_used_gb,
                disk_total_gb: overview.disk_total_gb,
                load_1m: overview.load_1m,
                uptime_days: overview.uptime_days,
                services: overview.services.clone(),
            },
        );
        Ok(())
    }

    pub fn update_server_telemetry(&self, overview: &ServerOverview) -> AppResult<()> {
        let now = Self::now_ts();
        let mem_pct = if overview.mem_total_mb > 0 {
            (overview.mem_used_mb as f64 / overview.mem_total_mb as f64) * 100.0
        } else {
            0.0
        };
        let disk_pct = if overview.disk_total_gb > 0 {
            (overview.disk_used_gb as f64 / overview.disk_total_gb as f64) * 100.0
        } else {
            0.0
        };

        {
            let conn = self.lock_conn()?;
            let affected = conn.execute(
                "UPDATE servers SET
                    os_name = ?1,
                    last_cpu_pct = ?2,
                    last_mem_pct = ?3,
                    last_disk_pct = ?4,
                    last_status = ?5,
                    updated_at = ?6
                 WHERE id = ?7",
                params![
                    overview.os_name,
                    overview.cpu_pct as f64,
                    mem_pct,
                    disk_pct,
                    overview.status,
                    now,
                    overview.id,
                ],
            )?;
            if affected == 0 {
                return Err(AppError::NotFound {
                    resource: format!("server:{}", overview.id),
                });
            }
        }

        let mut cache = self
            .telemetry_cache
            .write()
            .map_err(|_| AppError::StorageError {
                message: "telemetry_cache lock poisoned".to_string(),
            })?;
        cache.insert(
            overview.id.clone(),
            ServerTelemetryExtra {
                mem_used_mb: overview.mem_used_mb,
                mem_total_mb: overview.mem_total_mb,
                disk_used_gb: overview.disk_used_gb,
                disk_total_gb: overview.disk_total_gb,
                load_1m: overview.load_1m,
                uptime_days: overview.uptime_days,
                services: overview.services.clone(),
            },
        );
        Ok(())
    }

    pub fn delete_server(&self, id: &str) -> AppResult<()> {
        let now = Self::now_ts();
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let affected = tx.execute("DELETE FROM servers WHERE id = ?1", params![id])?;
        if affected == 0 {
            return Err(AppError::NotFound {
                resource: format!("server:{id}"),
            });
        }
        tx.execute(
            "INSERT INTO sync_tombstones (entity_type, entity_id, deleted_at)
             VALUES ('server', ?1, ?2)
             ON CONFLICT(entity_type, entity_id) DO UPDATE SET deleted_at = excluded.deleted_at",
            params![id, now],
        )?;
        tx.commit()?;

        if let Ok(mut cache) = self.telemetry_cache.write() {
            cache.remove(id);
        }
        Ok(())
    }

    pub fn get_known_host(
        &self,
        host: &str,
        port: u16,
        algorithm: &str,
    ) -> AppResult<Option<KnownHostEntry>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT host, port, algorithm, public_key_b64, sha256_fingerprint, first_seen_at, last_verified_at
             FROM known_hosts WHERE host = ?1 AND port = ?2 AND algorithm = ?3",
            params![host, port, algorithm],
            |row| {
                Ok(KnownHostEntry {
                    host: row.get(0)?,
                    port: row.get::<_, u16>(1)?,
                    algorithm: row.get(2)?,
                    public_key_b64: row.get(3)?,
                    sha256_fingerprint: row.get(4)?,
                    first_seen_at: row.get(5)?,
                    last_verified_at: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(AppError::from)
    }

    pub fn upsert_known_host(&self, entry: &KnownHostEntry) -> AppResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO known_hosts (host, port, algorithm, public_key_b64, sha256_fingerprint, first_seen_at, last_verified_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(host, port, algorithm) DO UPDATE SET
                public_key_b64 = excluded.public_key_b64,
                sha256_fingerprint = excluded.sha256_fingerprint,
                last_verified_at = excluded.last_verified_at",
            params![
                entry.host,
                entry.port,
                entry.algorithm,
                entry.public_key_b64,
                entry.sha256_fingerprint,
                entry.first_seen_at,
                entry.last_verified_at,
            ],
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // AI Sessions & Messages CRUD
    // -----------------------------------------------------------------------

    pub fn list_ai_sessions(&self) -> AppResult<Vec<AiSessionDto>> {
        let conn = self.lock_conn()?;
        let mut s_stmt = conn.prepare(
            "SELECT id, title, default_scope_type, default_server_id, created_at, updated_at
             FROM ai_sessions ORDER BY updated_at DESC",
        )?;
        let raw_sessions: Vec<(String, String, String, Option<String>, i64, i64)> = s_stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut m_stmt = conn.prepare(
            "SELECT id, session_id, role, content, plan_json, created_at
             FROM ai_messages WHERE session_id = ?1 ORDER BY created_at ASC",
        )?;

        let mut result = Vec::with_capacity(raw_sessions.len());
        for (id, title, scope_type, server_id, created_at, updated_at) in raw_sessions {
            let default_scope = match scope_type.as_str() {
                "all" => HostScope::All,
                _ => HostScope::Single(server_id.unwrap_or_default()),
            };
            let messages = m_stmt
                .query_map(params![id], |row| {
                    let plan_json: Option<String> = row.get(4)?;
                    let plan = plan_json
                        .as_deref()
                        .and_then(|raw| serde_json::from_str::<AiExecutionPlanDto>(raw).ok());
                    Ok(AiMessageDto {
                        id: row.get(0)?,
                        session_id: row.get(1)?,
                        role: row.get(2)?,
                        content: row.get(3)?,
                        plan,
                        created_at: row.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            result.push(AiSessionDto {
                id,
                title,
                default_scope,
                messages,
                created_at,
                updated_at,
            });
        }

        Ok(result)
    }

    pub fn create_ai_session(&self, title: &str, scope: &HostScope) -> AppResult<AiSessionDto> {
        let now = Self::now_ts();
        let id = format!("sess-{}", uuid::Uuid::new_v4());
        let (scope_type, server_id) = match scope {
            HostScope::All => ("all", None),
            HostScope::Single(sid) => ("single", Some(sid.as_str())),
        };

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO ai_sessions (id, title, default_scope_type, default_server_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![id, title, scope_type, server_id, now],
        )?;

        Ok(AiSessionDto {
            id,
            title: title.to_string(),
            default_scope: scope.clone(),
            messages: Vec::new(),
            created_at: now,
            updated_at: now,
        })
    }

    pub fn append_ai_message(&self, msg: &AiMessageDto) -> AppResult<()> {
        let plan_id = msg.plan.as_ref().map(|p| p.plan_id.clone());
        let plan_json = msg
            .plan
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO ai_messages (id, session_id, role, content, plan_id, plan_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                msg.id,
                msg.session_id,
                msg.role,
                msg.content,
                plan_id,
                plan_json,
                msg.created_at,
            ],
        )?;
        conn.execute(
            "UPDATE ai_sessions SET updated_at = ?1 WHERE id = ?2",
            params![msg.created_at, msg.session_id],
        )?;
        Ok(())
    }

    pub fn update_ai_message_plan(
        &self,
        plan_id: &str,
        plan: &AiExecutionPlanDto,
    ) -> AppResult<()> {
        let plan_json = serde_json::to_string(plan)?;
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE ai_messages SET plan_json = ?1 WHERE plan_id = ?2",
            params![plan_json, plan_id],
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Append-Only Audit Logs (No UPDATE/DELETE allowed at service boundary)
    // -----------------------------------------------------------------------

    pub fn insert_audit_log(&self, entry: &NewAuditLog) -> AppResult<i64> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO audit_logs (
                plan_id, session_id, server_id, server_name, model_used,
                risk_level, approval_decision, command_text, command_sha256,
                exit_code, output_summary, duration_ms, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                entry.plan_id,
                entry.session_id,
                entry.server_id,
                entry.server_name,
                entry.model_used,
                entry.risk_level.as_db_str(),
                entry.approval_decision.as_db_str(),
                entry.command_text,
                entry.command_sha256,
                entry.exit_code,
                entry.output_summary,
                entry.duration_ms,
                entry.created_at,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_audit_logs(&self, limit: u32, offset: u32) -> AppResult<Vec<AuditLogDto>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, plan_id, session_id, server_id, server_name, model_used,
                    risk_level, approval_decision, command_text, command_sha256,
                    exit_code, output_summary, duration_ms, created_at
             FROM audit_logs
             ORDER BY created_at DESC, id DESC
             LIMIT ?1 OFFSET ?2",
        )?;
        let rows = stmt.query_map(params![limit, offset], |row| {
            let risk_str: String = row.get(6)?;
            let dec_str: String = row.get(7)?;
            Ok(AuditLogDto {
                id: row.get(0)?,
                plan_id: row.get(1)?,
                session_id: row.get(2)?,
                server_id: row.get(3)?,
                server_name: row.get(4)?,
                model_used: row.get(5)?,
                risk_level: crate::models::RiskLevel::from_db_str(&risk_str)
                    .unwrap_or(crate::models::RiskLevel::Mutation),
                approval_decision: ApprovalDecision::from_db_str(&dec_str)
                    .unwrap_or(ApprovalDecision::ManualApproved),
                command_text: row.get(8)?,
                command_sha256: row.get(9)?,
                exit_code: row.get(10)?,
                output_summary: row.get(11)?,
                duration_ms: row.get(12)?,
                created_at: row.get(13)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    // -----------------------------------------------------------------------
    // Sync Devices & Tombstones
    // -----------------------------------------------------------------------

    pub fn list_sync_devices(&self) -> AppResult<Vec<SyncDeviceDto>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT device_id, device_name, platform, is_current, last_sync_at, last_revision
             FROM sync_devices ORDER BY is_current DESC, last_sync_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SyncDeviceDto {
                device_id: row.get(0)?,
                device_name: row.get(1)?,
                platform: row.get(2)?,
                is_current: row.get::<_, i64>(3)? != 0,
                last_sync_at: row.get(4)?,
                last_revision: row.get::<_, i64>(5)?.max(0) as u64,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    pub fn upsert_sync_device(&self, dev: &SyncDeviceDto) -> AppResult<()> {
        let conn = self.lock_conn()?;
        let rev = i64::try_from(dev.last_revision).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO sync_devices (device_id, device_name, platform, is_current, last_sync_at, last_revision)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(device_id) DO UPDATE SET
                device_name = excluded.device_name,
                platform = excluded.platform,
                is_current = excluded.is_current,
                last_sync_at = excluded.last_sync_at,
                last_revision = excluded.last_revision",
            params![
                dev.device_id,
                dev.device_name,
                dev.platform,
                i32::from(dev.is_current),
                dev.last_sync_at,
                rev,
            ],
        )?;
        Ok(())
    }

    pub fn list_tombstones(&self) -> AppResult<Vec<SyncTombstone>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT entity_type, entity_id, deleted_at FROM sync_tombstones ORDER BY deleted_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SyncTombstone {
                entity_type: row.get(0)?,
                entity_id: row.get(1)?,
                deleted_at: row.get(2)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    pub fn record_tombstone(
        &self,
        entity_type: &str,
        entity_id: &str,
        deleted_at: i64,
    ) -> AppResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO sync_tombstones (entity_type, entity_id, deleted_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(entity_type, entity_id) DO UPDATE SET
                deleted_at = MAX(sync_tombstones.deleted_at, excluded.deleted_at)",
            params![entity_type, entity_id, deleted_at],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::RiskLevel;

    #[test]
    fn seeds_all_eleven_tables_and_defaults() {
        let db = Database::open_in_memory().expect("in-memory db must open");
        let settings = db.get_settings().expect("settings seeded");
        assert_eq!(settings.ai_model, "Gemini 2.5 Pro");
        assert!(settings.require_approval);
        assert!(!settings.tun_mode);
        assert!(settings.active_route_id.is_none());
        assert_eq!(db.list_servers().unwrap().len(), 0);
        assert_eq!(db.list_routes().unwrap().len(), 0);
        assert_eq!(db.list_rules().unwrap().len(), 5);
        assert_eq!(db.list_subscriptions().unwrap().len(), 0);
        assert_eq!(db.list_ai_sessions().unwrap().len(), 1);
        assert_eq!(db.list_sync_devices().unwrap().len(), 1);
    }

    #[test]
    fn settings_patch_and_audit_log_append_work() {
        let db = Database::open_in_memory().unwrap();
        let updated = db
            .update_settings(SettingsPatch {
                require_approval: Some(false),
                sidecar_width: Some(420),
                ..Default::default()
            })
            .unwrap();
        assert!(!updated.require_approval);
        assert_eq!(updated.sidecar_width, 420);

        let log_id = db
            .insert_audit_log(&NewAuditLog {
                plan_id: "plan-1".to_string(),
                session_id: "sess-default".to_string(),
                server_id: "srv-tokyo".to_string(),
                server_name: "Tokyo-Edge-01".to_string(),
                model_used: "Gemini 2.5 Pro".to_string(),
                risk_level: RiskLevel::ReadOnly,
                approval_decision: ApprovalDecision::AutoReadonly,
                command_text: "uptime && df -h".to_string(),
                command_sha256: "abc123".to_string(),
                exit_code: Some(0),
                output_summary: Some("up 19 days".to_string()),
                duration_ms: Some(120),
                created_at: 1795611400,
            })
            .unwrap();
        assert!(log_id > 0);

        let logs = db.list_audit_logs(20, 0).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].risk_level, RiskLevel::ReadOnly);
    }

    #[test]
    fn delete_subscription_writes_tombstones() {
        let db = Database::open_in_memory().unwrap();
        let sub = SubscriptionRecord {
            info: SubscriptionInfo {
                id: "sub-test".to_string(),
                name: "Test Sub".to_string(),
                url_masked: "https://sub.example.com/sub".to_string(),
                preferred_proto: "VLESS Reality".to_string(),
                node_count: 1,
                updated_at: 1795611400,
            },
            url_key_ref: "sub_url:sub-test".to_string(),
            etag: None,
            created_at: 1795611400,
        };
        let route = RouteRecord {
            route: RouteNode {
                id: "r-test-1".to_string(),
                name: "Test Route".to_string(),
                short_name: "Test".to_string(),
                source: RouteSource::Subscription,
                subscription_id: Some("sub-test".to_string()),
                server_id: None,
                protocol: "VLESS Reality".to_string(),
                scene: "Custom".to_string(),
                city: "Tokyo".to_string(),
                latency_ms: None,
                has_cf_fallback: false,
                active_path: Some("primary".to_string()),
            },
            proxy_ir_json: r#"{"name":"Test Route","type":"vless","server":"1.1.1.1","port":443}"#
                .to_string(),
            created_at: 1795611400,
            updated_at: 1795611400,
        };
        db.upsert_subscription(&sub).unwrap();
        db.upsert_route(&route).unwrap();
        db.delete_subscription("sub-test").unwrap();
        let tombstones = db.list_tombstones().unwrap();
        assert!(tombstones
            .iter()
            .any(|t| t.entity_type == "subscription" && t.entity_id == "sub-test"));
        assert!(tombstones
            .iter()
            .any(|t| t.entity_type == "route" && t.entity_id == "r-test-1"));
    }
}
