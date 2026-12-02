use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{AppError, AppResult};
use crate::models::{
    AiExecutionPlanDto, AiMessageDto, AiProtocol, AiProviderProfile, AiSessionDto, AppSettingsDto,
    ApprovalDecision, AuditLogDto, HostScope, KnownHostEntry, LanguageMode, ManagedServiceStatus,
    NewAuditLog, PlanStatus, RouteNode, RouteRecord, RouteSource, RoutingMode, RuleKind,
    ServerCredentialMeta, ServerOverview, ServerRecord, SettingsPatch, SshAuthMethod,
    SubscriptionInfo, SubscriptionRecord, SyncDeviceDto, SyncTombstone, ThemeMode, TrafficPolicy,
    TrafficRuleDto, ALLOWED_TELEMETRY_REFRESH_INTERVALS_SECS,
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
        Self::migrate_schema(&conn)?;

        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            telemetry_cache: Arc::new(RwLock::new(Self::default_telemetry_map())),
            active_paths: Arc::new(RwLock::new(HashMap::new())),
        };
        db.seed_defaults_if_empty()?;
        Ok(db)
    }

    fn table_columns(conn: &Connection, table: &str) -> AppResult<HashSet<String>> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<HashSet<_>, _>>()?;
        Ok(cols)
    }

    fn migrate_schema(conn: &Connection) -> AppResult<()> {
        let settings_cols = Self::table_columns(conn, "app_settings")?;
        if !settings_cols.contains("keepalive_on_exit") {
            conn.execute(
                "ALTER TABLE app_settings ADD COLUMN keepalive_on_exit INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        if !settings_cols.contains("language") {
            conn.execute(
                "ALTER TABLE app_settings ADD COLUMN language TEXT NOT NULL DEFAULT 'system'",
                [],
            )?;
        }
        if !settings_cols.contains("telemetry_auto_refresh") {
            conn.execute(
                "ALTER TABLE app_settings ADD COLUMN telemetry_auto_refresh INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        if !settings_cols.contains("telemetry_refresh_interval_secs") {
            conn.execute(
                "ALTER TABLE app_settings ADD COLUMN telemetry_refresh_interval_secs INTEGER NOT NULL DEFAULT 60",
                [],
            )?;
        }

        let server_cols = Self::table_columns(conn, "servers")?;
        let server_migrations = [
            ("mem_used_mb", "INTEGER NOT NULL DEFAULT 0"),
            ("mem_total_mb", "INTEGER NOT NULL DEFAULT 0"),
            ("disk_used_gb", "INTEGER NOT NULL DEFAULT 0"),
            ("disk_total_gb", "INTEGER NOT NULL DEFAULT 0"),
            ("load_1m", "REAL NOT NULL DEFAULT 0"),
            ("uptime_days", "INTEGER NOT NULL DEFAULT 0"),
            ("services_json", "TEXT NOT NULL DEFAULT '[]'"),
        ];
        for (col, def) in server_migrations {
            if !server_cols.contains(col) {
                conn.execute(
                    &format!("ALTER TABLE servers ADD COLUMN {col} {def}"),
                    [],
                )?;
            }
        }
        Ok(())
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
                    id, theme, language, routing_mode, active_route_id, ai_model,
                    require_approval, readonly_auto, tun_mode, auto_failover,
                    keepalive_on_exit, auto_launch, sidecar_width, sync_endpoint,
                    telemetry_auto_refresh, telemetry_refresh_interval_secs, updated_at
                ) VALUES (1, 'system', 'system', 'smart_split', NULL, 'Gemini 2.5 Pro', 1, 1, 0, 1, 0, 0, 356, NULL, 0, 60, ?1)",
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
            "SELECT theme, language, routing_mode, active_route_id, ai_model, require_approval,
                    readonly_auto, tun_mode, auto_failover, keepalive_on_exit,
                    auto_launch, sidecar_width, sync_endpoint,
                    telemetry_auto_refresh, telemetry_refresh_interval_secs, updated_at
             FROM app_settings WHERE id = 1",
            [],
            |row| {
                let theme_str: String = row.get(0)?;
                let lang_str: String = row.get(1)?;
                let mode_str: String = row.get(2)?;
                let raw_interval: u32 = row.get(14)?;
                let interval_secs = if ALLOWED_TELEMETRY_REFRESH_INTERVALS_SECS.contains(&raw_interval)
                {
                    raw_interval
                } else {
                    60
                };
                Ok(AppSettingsDto {
                    theme: ThemeMode::from_db_str(&theme_str).unwrap_or(ThemeMode::System),
                    language: LanguageMode::from_db_str(&lang_str).unwrap_or(LanguageMode::System),
                    routing_mode: RoutingMode::from_db_str(&mode_str)
                        .unwrap_or(RoutingMode::SmartSplit),
                    active_route_id: row.get(3)?,
                    ai_model: row.get(4)?,
                    ai_providers: Vec::new(),
                    require_approval: row.get::<_, i64>(5)? != 0,
                    readonly_auto: row.get::<_, i64>(6)? != 0,
                    tun_mode: row.get::<_, i64>(7)? != 0,
                    auto_failover: row.get::<_, i64>(8)? != 0,
                    keepalive_on_exit: row.get::<_, i64>(9)? != 0,
                    auto_launch: row.get::<_, i64>(10)? != 0,
                    sidecar_width: row.get::<_, u16>(11)?,
                    sync_endpoint: row.get(12)?,
                    telemetry_auto_refresh: row.get::<_, i64>(13)? != 0,
                    telemetry_refresh_interval_secs: interval_secs,
                    updated_at: row.get(15)?,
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
        if let Some(v) = patch.language {
            current.language = v;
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
        if let Some(v) = patch.keepalive_on_exit {
            current.keepalive_on_exit = v;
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
        if let Some(v) = patch.telemetry_auto_refresh {
            current.telemetry_auto_refresh = v;
        }
        if let Some(v) = patch.telemetry_refresh_interval_secs {
            if !ALLOWED_TELEMETRY_REFRESH_INTERVALS_SECS.contains(&v) {
                return Err(AppError::ValidationError {
                    field: "telemetry_refresh_interval_secs".to_string(),
                    reason: "must be one of 15, 30, 60, 300, 900".to_string(),
                });
            }
            current.telemetry_refresh_interval_secs = v;
        }

        let now = Self::now_ts();
        current.updated_at = now;

        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE app_settings SET
                theme = ?1,
                language = ?2,
                routing_mode = ?3,
                active_route_id = ?4,
                ai_model = ?5,
                require_approval = ?6,
                readonly_auto = ?7,
                tun_mode = ?8,
                auto_failover = ?9,
                keepalive_on_exit = ?10,
                auto_launch = ?11,
                sidecar_width = ?12,
                sync_endpoint = ?13,
                telemetry_auto_refresh = ?14,
                telemetry_refresh_interval_secs = ?15,
                updated_at = ?16
             WHERE id = 1",
            params![
                current.theme.as_db_str(),
                current.language.as_db_str(),
                current.routing_mode.as_db_str(),
                current.active_route_id,
                current.ai_model,
                i32::from(current.require_approval),
                i32::from(current.readonly_auto),
                i32::from(current.tun_mode),
                i32::from(current.auto_failover),
                i32::from(current.keepalive_on_exit),
                i32::from(current.auto_launch),
                current.sidecar_width,
                current.sync_endpoint,
                i32::from(current.telemetry_auto_refresh),
                current.telemetry_refresh_interval_secs,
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

    /// Atomically replace all routes belonging to `sub_id`, removing stale routes
    /// (recording tombstones) and upserting `new_routes`.
    pub fn replace_subscription_routes(
        &self,
        sub_id: &str,
        new_routes: &[RouteRecord],
    ) -> AppResult<()> {
        let now = Self::now_ts();
        let new_ids: HashSet<&str> = new_routes.iter().map(|r| r.route.id.as_str()).collect();
        let mut removed_ids = Vec::new();

        {
            let mut conn = self.lock_conn()?;
            let tx = conn.transaction()?;

            let existing_ids: Vec<String> = {
                let mut stmt = tx.prepare("SELECT id FROM routes WHERE subscription_id = ?1")?;
                let rows = stmt.query_map(params![sub_id], |r| r.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };

            for old_id in existing_ids {
                if !new_ids.contains(old_id.as_str()) {
                    tx.execute("DELETE FROM routes WHERE id = ?1", params![old_id])?;
                    tx.execute(
                        "INSERT INTO sync_tombstones (entity_type, entity_id, deleted_at)
                         VALUES ('route', ?1, ?2)
                         ON CONFLICT(entity_type, entity_id) DO UPDATE SET deleted_at = excluded.deleted_at",
                        params![old_id, now],
                    )?;
                    removed_ids.push(old_id);
                }
            }

            for rec in new_routes {
                tx.execute(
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
                tx.execute(
                    "DELETE FROM sync_tombstones WHERE entity_type = 'route' AND entity_id = ?1",
                    params![rec.route.id],
                )?;
            }

            tx.commit()?;
        }

        if !removed_ids.is_empty() {
            if let Ok(mut guard) = self.active_paths.write() {
                for rid in removed_ids {
                    guard.remove(&rid);
                }
            }
        }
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
        let kind_str: String = match tx.query_row(
            "SELECT kind FROM rules WHERE id = ?1",
            params![rule_id],
            |row| row.get(0),
        ) {
            Ok(k) => k,
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                return Err(AppError::NotFound {
                    resource: format!("rule:{rule_id}"),
                });
            }
            Err(err) => return Err(AppError::from(err)),
        };
        if RuleKind::from_db_str(&kind_str) == Some(RuleKind::BuiltinGroup) {
            return Err(AppError::ValidationError {
                field: "rule_id".to_string(),
                reason: "系统内置基础规则不可删除，请使用开关禁用".to_string(),
            });
        }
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

    pub fn insert_custom_rule(&self, rule: &TrafficRuleDto) -> AppResult<()> {
        if rule.name.trim().is_empty() || rule.match_pattern.trim().is_empty() {
            return Err(AppError::ValidationError {
                field: "match_pattern".to_string(),
                reason: "rule name and match_pattern cannot be empty".to_string(),
            });
        }
        self.upsert_rule(rule)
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
                    last_cpu_pct, last_mem_pct, last_disk_pct, last_status,
                    mem_used_mb, mem_total_mb, disk_used_gb, disk_total_gb,
                    load_1m, uptime_days, services_json
             FROM servers ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let cpu_pct: f32 = row.get::<_, f64>(8)? as f32;
            let db_mem_used = row.get::<_, i64>(12)?.max(0) as u64;
            let db_mem_total = row.get::<_, i64>(13)?.max(0) as u64;
            let db_disk_used = row.get::<_, i64>(14)?.max(0) as u64;
            let db_disk_total = row.get::<_, i64>(15)?.max(0) as u64;
            let db_load_1m = row.get::<_, f64>(16)? as f32;
            let db_uptime_days = row.get::<_, i64>(17)?.max(0) as u32;
            let db_services_json: String = row.get(18)?;
            let extra = cache.get(&id);

            let mem_total_mb = extra.map(|e| e.mem_total_mb).unwrap_or(db_mem_total);
            let mem_used_mb = extra.map(|e| e.mem_used_mb).unwrap_or(db_mem_used);
            let disk_total_gb = extra.map(|e| e.disk_total_gb).unwrap_or(db_disk_total);
            let disk_used_gb = extra.map(|e| e.disk_used_gb).unwrap_or(db_disk_used);
            let load_1m = extra.map(|e| e.load_1m).unwrap_or(db_load_1m);
            let uptime_days = extra.map(|e| e.uptime_days).unwrap_or(db_uptime_days);
            let services = extra.map(|e| e.services.clone()).unwrap_or_else(|| {
                serde_json::from_str::<Vec<ManagedServiceStatus>>(&db_services_json)
                    .unwrap_or_default()
            });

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
                load_1m,
                uptime_days,
                status: row.get(11)?,
                services,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    pub fn list_server_records(&self) -> AppResult<Vec<ServerRecord>> {
        let overviews = self.list_servers()?;
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, auth_method, key_ref_id, created_at, updated_at FROM servers ORDER BY created_at ASC",
        )?;
        let meta_rows: HashMap<String, (SshAuthMethod, i64, i64)> = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let method_str: String = row.get(1)?;
                let key_ref_id: Option<String> = row.get(2)?;
                let auth_method = match method_str.as_str() {
                    "managed_ed25519" => SshAuthMethod::ManagedEd25519 {
                        key_ref_id: key_ref_id.unwrap_or_default(),
                    },
                    "password" => SshAuthMethod::Password {
                        key_ref_id: key_ref_id.unwrap_or_default(),
                    },
                    _ => SshAuthMethod::SshAgent,
                };
                Ok((id, (auth_method, row.get(3)?, row.get(4)?)))
            })?
            .collect::<Result<HashMap<_, _>, _>>()?;

        let mut records = Vec::with_capacity(overviews.len());
        for overview in overviews {
            if let Some((auth_method, created_at, updated_at)) = meta_rows.get(&overview.id) {
                records.push(ServerRecord {
                    overview,
                    auth_method: auth_method.clone(),
                    created_at: *created_at,
                    updated_at: *updated_at,
                });
            }
        }
        Ok(records)
    }

    pub fn upsert_server_metadata(&self, rec: &ServerRecord) -> AppResult<()> {
        let services_json = serde_json::to_string(&rec.overview.services)?;
        let mem_pct = if rec.overview.mem_total_mb > 0 {
            (rec.overview.mem_used_mb as f64 / rec.overview.mem_total_mb as f64) * 100.0
        } else {
            0.0
        };
        let disk_pct = if rec.overview.disk_total_gb > 0 {
            (rec.overview.disk_used_gb as f64 / rec.overview.disk_total_gb as f64) * 100.0
        } else {
            0.0
        };

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO servers (
                id, name, region, spec, host, port, username, auth_method,
                key_ref_id, os_name, last_cpu_pct, last_mem_pct, last_disk_pct,
                last_status, mem_used_mb, mem_total_mb, disk_used_gb, disk_total_gb,
                load_1m, uptime_days, services_json, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                region = excluded.region,
                spec = excluded.spec,
                host = excluded.host,
                port = excluded.port,
                username = excluded.username,
                auth_method = excluded.auth_method,
                key_ref_id = excluded.key_ref_id,
                os_name = excluded.os_name,
                updated_at = excluded.updated_at
            WHERE excluded.updated_at > servers.updated_at",
            params![
                rec.overview.id,
                rec.overview.name,
                rec.overview.region,
                rec.overview.spec,
                rec.overview.host,
                rec.overview.port,
                rec.overview.username,
                rec.auth_method.as_db_str(),
                rec.auth_method.key_ref_id(),
                rec.overview.os_name,
                rec.overview.cpu_pct as f64,
                mem_pct,
                disk_pct,
                rec.overview.status,
                i64::try_from(rec.overview.mem_used_mb).unwrap_or(i64::MAX),
                i64::try_from(rec.overview.mem_total_mb).unwrap_or(i64::MAX),
                i64::try_from(rec.overview.disk_used_gb).unwrap_or(i64::MAX),
                i64::try_from(rec.overview.disk_total_gb).unwrap_or(i64::MAX),
                rec.overview.load_1m as f64,
                i64::from(rec.overview.uptime_days),
                services_json,
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        conn.execute(
            "DELETE FROM sync_tombstones WHERE entity_type = 'server' AND entity_id = ?1",
            params![rec.overview.id],
        )?;
        Ok(())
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

        let services_json = serde_json::to_string(&overview.services)?;
        conn.execute(
            "INSERT INTO servers (
                id, name, region, spec, host, port, username, auth_method,
                key_ref_id, os_name, last_cpu_pct, last_mem_pct, last_disk_pct,
                last_status, mem_used_mb, mem_total_mb, disk_used_gb, disk_total_gb,
                load_1m, uptime_days, services_json, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?22)",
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
                i64::try_from(overview.mem_used_mb).unwrap_or(i64::MAX),
                i64::try_from(overview.mem_total_mb).unwrap_or(i64::MAX),
                i64::try_from(overview.disk_used_gb).unwrap_or(i64::MAX),
                i64::try_from(overview.disk_total_gb).unwrap_or(i64::MAX),
                overview.load_1m as f64,
                i64::from(overview.uptime_days),
                services_json,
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

    pub fn update_server_info(
        &self,
        id: &str,
        name: &str,
        region: &str,
        spec: &str,
        host: &str,
        port: u16,
        username: &str,
    ) -> AppResult<ServerOverview> {
        let trimmed_name = name.trim();
        let trimmed_host = host.trim();
        let trimmed_user = username.trim();
        if trimmed_name.is_empty() || trimmed_host.is_empty() || trimmed_user.is_empty() {
            return Err(AppError::ValidationError {
                field: "name".to_string(),
                reason: "name, host, and username cannot be empty".to_string(),
            });
        }
        if port == 0 {
            return Err(AppError::ValidationError {
                field: "port".to_string(),
                reason: "port must be between 1 and 65535".to_string(),
            });
        }

        let now = Self::now_ts();
        {
            let conn = self.lock_conn()?;
            let affected = conn.execute(
                "UPDATE servers SET
                    name = ?1,
                    region = ?2,
                    spec = ?3,
                    host = ?4,
                    port = ?5,
                    username = ?6,
                    updated_at = ?7
                 WHERE id = ?8",
                params![
                    trimmed_name,
                    region.trim(),
                    spec.trim(),
                    trimmed_host,
                    port,
                    trimmed_user,
                    now,
                    id,
                ],
            )?;
            if affected == 0 {
                return Err(AppError::NotFound {
                    resource: format!("server:{id}"),
                });
            }
        }
        self.get_server(id)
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
        let services_json = serde_json::to_string(&overview.services)?;

        {
            let conn = self.lock_conn()?;
            let affected = conn.execute(
                "UPDATE servers SET
                    os_name = ?1,
                    last_cpu_pct = ?2,
                    last_mem_pct = ?3,
                    last_disk_pct = ?4,
                    last_status = ?5,
                    mem_used_mb = ?6,
                    mem_total_mb = ?7,
                    disk_used_gb = ?8,
                    disk_total_gb = ?9,
                    load_1m = ?10,
                    uptime_days = ?11,
                    services_json = ?12,
                    updated_at = ?13
                 WHERE id = ?14",
                params![
                    overview.os_name,
                    overview.cpu_pct as f64,
                    mem_pct,
                    disk_pct,
                    overview.status,
                    i64::try_from(overview.mem_used_mb).unwrap_or(i64::MAX),
                    i64::try_from(overview.mem_total_mb).unwrap_or(i64::MAX),
                    i64::try_from(overview.disk_used_gb).unwrap_or(i64::MAX),
                    i64::try_from(overview.disk_total_gb).unwrap_or(i64::MAX),
                    overview.load_1m as f64,
                    i64::from(overview.uptime_days),
                    services_json,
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

    pub fn list_known_hosts_for_endpoint(
        &self,
        host: &str,
        port: u16,
    ) -> AppResult<Vec<KnownHostEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT host, port, algorithm, public_key_b64, sha256_fingerprint, first_seen_at, last_verified_at
             FROM known_hosts
             WHERE host = ?1 AND port = ?2
             ORDER BY first_seen_at ASC, algorithm ASC",
        )?;
        let rows = stmt.query_map(params![host, port], |row| {
            Ok(KnownHostEntry {
                host: row.get(0)?,
                port: row.get::<_, u16>(1)?,
                algorithm: row.get(2)?,
                public_key_b64: row.get(3)?,
                sha256_fingerprint: row.get(4)?,
                first_seen_at: row.get(5)?,
                last_verified_at: row.get(6)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    pub fn delete_known_host(&self, host: &str, port: u16, algorithm: &str) -> AppResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM known_hosts WHERE host = ?1 AND port = ?2 AND algorithm = ?3",
            params![host, port, algorithm],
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

    /// Mark stale `pending_approval` plans whose `expires_at <= now_ts` as `cancelled`.
    /// When invoked with startup sentinel (`now_ts >= i64::MAX / 2`), also cleans up
    /// orphaned `running` plans left behind by an abnormal process exit.
    pub fn expire_stale_pending_plans(&self, now_ts: i64) -> AppResult<usize> {
        let cleanup_orphaned_running = now_ts >= i64::MAX / 2;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let candidates: Vec<(String, String)> = {
            let mut stmt =
                tx.prepare("SELECT id, plan_json FROM ai_messages WHERE plan_json IS NOT NULL")?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut updated_count = 0usize;
        for (msg_id, raw_json) in candidates {
            if let Ok(mut plan) = serde_json::from_str::<AiExecutionPlanDto>(&raw_json) {
                let should_cancel = (plan.status == PlanStatus::PendingApproval
                    && plan.expires_at <= now_ts)
                    || (cleanup_orphaned_running && plan.status == PlanStatus::Running);
                if should_cancel {
                    plan.status = PlanStatus::Cancelled;
                    let new_json = serde_json::to_string(&plan)?;
                    tx.execute(
                        "UPDATE ai_messages SET plan_json = ?1 WHERE id = ?2",
                        params![new_json, msg_id],
                    )?;
                    updated_count += 1;
                }
            }
        }
        tx.commit()?;
        Ok(updated_count)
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

    pub fn list_ai_providers(&self) -> AppResult<Vec<AiProviderProfile>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, protocol, base_url, model, updated_at
             FROM ai_providers
             ORDER BY updated_at DESC, name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let proto_str: String = row.get(2)?;
            Ok(AiProviderProfile {
                id: row.get(0)?,
                name: row.get(1)?,
                protocol: AiProtocol::from_db_str(&proto_str).unwrap_or(AiProtocol::OpenAiChat),
                base_url: row.get(3)?,
                model: row.get(4)?,
                has_api_key: false,
                updated_at: row.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(AppError::from)
    }

    pub fn get_ai_provider(&self, id: &str) -> AppResult<Option<AiProviderProfile>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, name, protocol, base_url, model, updated_at
             FROM ai_providers WHERE id = ?1",
            params![id],
            |row| {
                let proto_str: String = row.get(2)?;
                Ok(AiProviderProfile {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    protocol: AiProtocol::from_db_str(&proto_str).unwrap_or(AiProtocol::OpenAiChat),
                    base_url: row.get(3)?,
                    model: row.get(4)?,
                    has_api_key: false,
                    updated_at: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(AppError::from)
    }

    pub fn upsert_ai_provider(&self, profile: &AiProviderProfile) -> AppResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO ai_providers (id, name, protocol, base_url, model, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                protocol = excluded.protocol,
                base_url = excluded.base_url,
                model = excluded.model,
                updated_at = excluded.updated_at",
            params![
                profile.id,
                profile.name,
                profile.protocol.as_db_str(),
                profile.base_url,
                profile.model,
                profile.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn delete_ai_provider(&self, id: &str) -> AppResult<()> {
        let conn = self.lock_conn()?;
        let affected = conn.execute("DELETE FROM ai_providers WHERE id = ?1", params![id])?;
        if affected == 0 {
            return Err(AppError::NotFound {
                resource: format!("ai_provider:{id}"),
            });
        }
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

    #[test]
    fn idempotent_migration_preserves_legacy_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE app_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                theme TEXT NOT NULL DEFAULT 'system',
                routing_mode TEXT NOT NULL DEFAULT 'smart_split',
                active_route_id TEXT,
                ai_model TEXT NOT NULL DEFAULT 'Gemini 2.5 Pro',
                require_approval INTEGER NOT NULL DEFAULT 1,
                readonly_auto INTEGER NOT NULL DEFAULT 1,
                tun_mode INTEGER NOT NULL DEFAULT 1,
                auto_failover INTEGER NOT NULL DEFAULT 1,
                auto_launch INTEGER NOT NULL DEFAULT 1,
                sidecar_width INTEGER NOT NULL DEFAULT 356,
                sync_endpoint TEXT,
                updated_at INTEGER NOT NULL
            );
            INSERT INTO app_settings VALUES (1, 'dark', 'ai_dedicated', 'r1', 'Claude 4', 1, 1, 0, 1, 0, 400, NULL, 1700000000);
            CREATE TABLE servers (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                region TEXT NOT NULL,
                spec TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 22,
                username TEXT NOT NULL DEFAULT 'root',
                auth_method TEXT NOT NULL,
                key_ref_id TEXT,
                os_name TEXT NOT NULL DEFAULT 'Linux',
                last_cpu_pct REAL NOT NULL DEFAULT 0,
                last_mem_pct REAL NOT NULL DEFAULT 0,
                last_disk_pct REAL NOT NULL DEFAULT 0,
                last_status TEXT NOT NULL DEFAULT 'unknown',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            INSERT INTO servers VALUES ('srv-legacy', 'legacy-vps', 'SG', '2C4G', '1.2.3.4', 22, 'ubuntu', 'ssh_agent', NULL, 'Ubuntu 24.04', 12.5, 40.0, 25.0, 'online', 1700000000, 1700000000);"
        ).unwrap();

        let db = Database::init_connection(conn).unwrap();
        let settings = db.get_settings().unwrap();
        assert_eq!(settings.theme, ThemeMode::Dark);
        assert_eq!(settings.language, LanguageMode::System);
        assert_eq!(settings.ai_model, "Claude 4");
        assert!(!settings.keepalive_on_exit);
        assert!(!settings.telemetry_auto_refresh);
        assert_eq!(settings.telemetry_refresh_interval_secs, 60);

        let updated = db
            .update_settings(SettingsPatch {
                keepalive_on_exit: Some(true),
                language: Some(LanguageMode::EnUs),
                telemetry_auto_refresh: Some(true),
                telemetry_refresh_interval_secs: Some(300),
                ..Default::default()
            })
            .unwrap();
        assert!(updated.keepalive_on_exit);
        assert_eq!(updated.language, LanguageMode::EnUs);
        assert!(updated.telemetry_auto_refresh);
        assert_eq!(updated.telemetry_refresh_interval_secs, 300);

        let invalid = db.update_settings(SettingsPatch {
            telemetry_refresh_interval_secs: Some(45),
            ..Default::default()
        });
        assert!(matches!(invalid, Err(AppError::ValidationError { .. })));

        let servers = db.list_servers().unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].id, "srv-legacy");
        assert_eq!(servers[0].name, "legacy-vps");
    }

    #[test]
    fn telemetry_persists_without_cache_and_server_info_updates() {
        let dir = std::env::temp_dir().join(format!("wl-core-test-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("test.db");

        {
            let db = Database::open(&db_path).unwrap();
            let srv = ServerOverview {
                id: "srv-1".to_string(),
                name: "Prod-HK".to_string(),
                region: "HK".to_string(),
                spec: "4C8G".to_string(),
                host: "10.0.0.1".to_string(),
                port: 2222,
                username: "ops".to_string(),
                os_name: "Debian 12".to_string(),
                cpu_pct: 18.5,
                mem_used_mb: 2048,
                mem_total_mb: 8192,
                disk_used_gb: 37,
                disk_total_gb: 120,
                load_1m: 0.42,
                uptime_days: 45,
                status: "online".to_string(),
                services: vec![ManagedServiceStatus {
                    name: "xray".to_string(),
                    listen_port: "443".to_string(),
                    uptime_label: "10d".to_string(),
                    status: "active".to_string(),
                    status_text: "running".to_string(),
                }],
            };
            db.insert_server(&srv, &SshAuthMethod::SshAgent).unwrap();
            db.update_server_telemetry(&srv).unwrap();
        }

        // Reopen fresh Database (empty telemetry_cache) -> must retain real values!
        let db2 = Database::open(&db_path).unwrap();
        let list = db2.list_servers().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].mem_used_mb, 2048);
        assert_eq!(list[0].mem_total_mb, 8192);
        assert_eq!(list[0].disk_used_gb, 37);
        assert_eq!(list[0].disk_total_gb, 120);
        assert!((list[0].load_1m - 0.42).abs() < 0.01);
        assert_eq!(list[0].uptime_days, 45);
        assert_eq!(list[0].services.len(), 1);
        assert_eq!(list[0].services[0].name, "xray");

        let renamed = db2
            .update_server_info("srv-1", "Prod-HK-New", "HK-2", "8C16G", "10.0.0.2", 22, "root")
            .unwrap();
        assert_eq!(renamed.name, "Prod-HK-New");
        assert_eq!(renamed.port, 22);
        assert_eq!(renamed.mem_total_mb, 8192);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn known_hosts_replace_routes_expire_plans_and_custom_rule_work() {
        let db = Database::open_in_memory().unwrap();

        db.upsert_known_host(&KnownHostEntry {
            host: "1.2.3.4".to_string(),
            port: 22,
            algorithm: "ssh-ed25519".to_string(),
            public_key_b64: "AAA".to_string(),
            sha256_fingerprint: "SHA256:aaa".to_string(),
            first_seen_at: 100,
            last_verified_at: 100,
        })
        .unwrap();
        db.upsert_known_host(&KnownHostEntry {
            host: "1.2.3.4".to_string(),
            port: 22,
            algorithm: "ecdsa-sha2-nistp256".to_string(),
            public_key_b64: "BBB".to_string(),
            sha256_fingerprint: "SHA256:bbb".to_string(),
            first_seen_at: 101,
            last_verified_at: 101,
        })
        .unwrap();
        assert_eq!(db.list_known_hosts_for_endpoint("1.2.3.4", 22).unwrap().len(), 2);
        db.delete_known_host("1.2.3.4", 22, "ecdsa-sha2-nistp256").unwrap();
        assert_eq!(db.list_known_hosts_for_endpoint("1.2.3.4", 22).unwrap().len(), 1);

        let sub = SubscriptionRecord {
            info: SubscriptionInfo {
                id: "sub-r".to_string(),
                name: "Sub R".to_string(),
                url_masked: "https://example.com".to_string(),
                preferred_proto: "VLESS".to_string(),
                node_count: 2,
                updated_at: 100,
            },
            url_key_ref: "sub_url:sub-r".to_string(),
            etag: None,
            created_at: 100,
        };
        db.upsert_subscription(&sub).unwrap();
        let make_route = |id: &str, name: &str| RouteRecord {
            route: RouteNode {
                id: id.to_string(),
                name: name.to_string(),
                short_name: name.to_string(),
                source: RouteSource::Subscription,
                subscription_id: Some("sub-r".to_string()),
                server_id: None,
                protocol: "VLESS".to_string(),
                scene: "Custom".to_string(),
                city: "SG".to_string(),
                latency_ms: None,
                has_cf_fallback: false,
                active_path: None,
            },
            proxy_ir_json: "{}".to_string(),
            created_at: 100,
            updated_at: 100,
        };
        db.replace_subscription_routes("sub-r", &[make_route("r1", "N1"), make_route("r2", "N2")])
            .unwrap();
        assert_eq!(db.list_routes().unwrap().len(), 2);

        db.replace_subscription_routes("sub-r", &[make_route("r2", "N2-upd"), make_route("r3", "N3")])
            .unwrap();
        let routes = db.list_routes().unwrap();
        assert_eq!(routes.len(), 2);
        assert!(!routes.iter().any(|r| r.id == "r1"));
        assert!(routes.iter().any(|r| r.id == "r2" && r.name == "N2-upd"));
        assert!(routes.iter().any(|r| r.id == "r3"));

        // Custom rule
        db.insert_custom_rule(&TrafficRuleDto {
            id: "rule-custom-1".to_string(),
            kind: RuleKind::DomainOverride,
            name: "Custom Rule".to_string(),
            description: "desc".to_string(),
            match_pattern: "DOMAIN-SUFFIX,example.org".to_string(),
            policy: TrafficPolicy::Direct,
            enabled: true,
            priority: 15,
            updated_at: 200,
        })
        .unwrap();
        assert!(db.list_rules().unwrap().iter().any(|r| r.id == "rule-custom-1"));

        // Expire stale pending plans
        let expired_plan = AiExecutionPlanDto {
            plan_id: "plan-old".to_string(),
            title: "old".to_string(),
            scope: HostScope::All,
            target_host_names: vec![],
            command: "uptime".to_string(),
            command_sha256: "h1".to_string(),
            risk: RiskLevel::ReadOnly,
            ast_summary: vec![],
            status: PlanStatus::PendingApproval,
            expires_at: 500,
            logs: vec![],
        };
        let active_plan = AiExecutionPlanDto {
            plan_id: "plan-new".to_string(),
            expires_at: 2000,
            ..expired_plan.clone()
        };
        db.append_ai_message(&AiMessageDto {
            id: "msg-old".to_string(),
            session_id: "sess-default".to_string(),
            role: "assistant".to_string(),
            content: "old".to_string(),
            plan: Some(expired_plan),
            created_at: 400,
        })
        .unwrap();
        db.append_ai_message(&AiMessageDto {
            id: "msg-new".to_string(),
            session_id: "sess-default".to_string(),
            role: "assistant".to_string(),
            content: "new".to_string(),
            plan: Some(active_plan.clone()),
            created_at: 900,
        })
        .unwrap();

        let expired_cnt = db.expire_stale_pending_plans(1000).unwrap();
        assert_eq!(expired_cnt, 1);
        let sessions = db.list_ai_sessions().unwrap();
        let msgs = &sessions[0].messages;
        assert_eq!(
            msgs.iter().find(|m| m.id == "msg-old").unwrap().plan.as_ref().unwrap().status,
            PlanStatus::Cancelled
        );
        assert_eq!(
            msgs.iter().find(|m| m.id == "msg-new").unwrap().plan.as_ref().unwrap().status,
            PlanStatus::PendingApproval
        );

        let running_plan = AiExecutionPlanDto {
            plan_id: "plan-run".to_string(),
            status: PlanStatus::Running,
            expires_at: 2000,
            ..active_plan
        };
        db.append_ai_message(&AiMessageDto {
            id: "msg-run".to_string(),
            session_id: "sess-default".to_string(),
            role: "assistant".to_string(),
            content: "running".to_string(),
            plan: Some(running_plan),
            created_at: 950,
        })
        .unwrap();

        // Runtime expiration keeps active running plans untouched.
        assert_eq!(db.expire_stale_pending_plans(1500).unwrap(), 0);
        // Startup sentinel (i64::MAX) cleans up both pending and orphaned running plans.
        assert_eq!(db.expire_stale_pending_plans(i64::MAX).unwrap(), 2);
        let sessions_after = db.list_ai_sessions().unwrap();
        let msgs_after = &sessions_after[0].messages;
        assert_eq!(
            msgs_after.iter().find(|m| m.id == "msg-run").unwrap().plan.as_ref().unwrap().status,
            PlanStatus::Cancelled
        );
    }

    #[test]
    fn delete_rule_allows_custom_and_rejects_builtin_or_missing() {
        let db = Database::open_in_memory().expect("in-memory db must open");
        let builtin_err = db.delete_rule("ru1").unwrap_err();
        assert!(matches!(builtin_err, AppError::ValidationError { .. }));

        let missing_err = db.delete_rule("ru-does-not-exist").unwrap_err();
        assert!(matches!(missing_err, AppError::NotFound { .. }));

        db.insert_custom_rule(&TrafficRuleDto {
            id: "ru-custom-del".to_string(),
            kind: RuleKind::DomainOverride,
            name: "临时规则".to_string(),
            description: String::new(),
            match_pattern: "DOMAIN-SUFFIX,example.org".to_string(),
            policy: TrafficPolicy::Direct,
            enabled: true,
            priority: 8,
            updated_at: 100,
        })
        .unwrap();
        db.delete_rule("ru-custom-del").unwrap();
        assert!(!db.list_rules().unwrap().iter().any(|r| r.id == "ru-custom-del"));
    }
}
