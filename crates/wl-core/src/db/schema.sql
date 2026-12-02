-- Wayline SQLite WAL Schema (11 Core Tables)

-- 1. 全局应用设置（单行强约束 id = 1）
CREATE TABLE IF NOT EXISTS app_settings (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    theme               TEXT NOT NULL DEFAULT 'system' CHECK (theme IN ('light', 'dark', 'system')),
    language            TEXT NOT NULL DEFAULT 'system' CHECK (language IN ('system', 'zh_cn', 'en_us')),
    routing_mode        TEXT NOT NULL DEFAULT 'smart_split' CHECK (routing_mode IN ('smart_split', 'ai_dedicated', 'streaming', 'global_proxy')),
    active_route_id     TEXT,
    ai_model            TEXT NOT NULL DEFAULT 'Gemini 2.5 Pro',
    require_approval    INTEGER NOT NULL DEFAULT 1 CHECK (require_approval IN (0, 1)),
    readonly_auto       INTEGER NOT NULL DEFAULT 1 CHECK (readonly_auto IN (0, 1)),
    tun_mode            INTEGER NOT NULL DEFAULT 1 CHECK (tun_mode IN (0, 1)),
    auto_failover       INTEGER NOT NULL DEFAULT 1 CHECK (auto_failover IN (0, 1)),
    keepalive_on_exit   INTEGER NOT NULL DEFAULT 0 CHECK (keepalive_on_exit IN (0, 1)),
    auto_launch         INTEGER NOT NULL DEFAULT 1 CHECK (auto_launch IN (0, 1)),
    sidecar_width                   INTEGER NOT NULL DEFAULT 356 CHECK (sidecar_width BETWEEN 280 AND 520),
    sync_endpoint                   TEXT,
    telemetry_auto_refresh          INTEGER NOT NULL DEFAULT 0 CHECK (telemetry_auto_refresh IN (0, 1)),
    telemetry_refresh_interval_secs INTEGER NOT NULL DEFAULT 60 CHECK (telemetry_refresh_interval_secs IN (15, 30, 60, 300, 900)),
    updated_at                      INTEGER NOT NULL
);

-- 2. 订阅源表（原始订阅 URL 若含 token，可选择仅存脱敏展示并把完整 URL 放入 Keyring）
CREATE TABLE IF NOT EXISTS subscriptions (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    url_masked          TEXT NOT NULL,
    url_key_ref         TEXT NOT NULL,
    preferred_proto     TEXT NOT NULL DEFAULT 'VLESS Reality',
    node_count          INTEGER NOT NULL DEFAULT 0,
    last_updated_at     INTEGER NOT NULL,
    etag                TEXT,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

-- 3. 云端主机表（注意：绝不存储私钥或密码明文）
CREATE TABLE IF NOT EXISTS servers (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    region              TEXT NOT NULL,
    spec                TEXT NOT NULL,
    host                TEXT NOT NULL,
    port                INTEGER NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
    username            TEXT NOT NULL DEFAULT 'root',
    auth_method         TEXT NOT NULL CHECK (auth_method IN ('managed_ed25519', 'password', 'ssh_agent')),
    key_ref_id          TEXT,
    os_name             TEXT NOT NULL DEFAULT 'Linux',
    last_cpu_pct        REAL NOT NULL DEFAULT 0,
    last_mem_pct        REAL NOT NULL DEFAULT 0,
    last_disk_pct       REAL NOT NULL DEFAULT 0,
    last_status         TEXT NOT NULL DEFAULT 'unknown',
    mem_used_mb         INTEGER NOT NULL DEFAULT 0,
    mem_total_mb        INTEGER NOT NULL DEFAULT 0,
    disk_used_gb        INTEGER NOT NULL DEFAULT 0,
    disk_total_gb       INTEGER NOT NULL DEFAULT 0,
    load_1m             REAL NOT NULL DEFAULT 0,
    uptime_days         INTEGER NOT NULL DEFAULT 0,
    services_json       TEXT NOT NULL DEFAULT '[]',
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

-- 4. 统一线路池（公共加速 + 自建主机导出节点 + 订阅解析节点）
CREATE TABLE IF NOT EXISTS routes (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    short_name          TEXT NOT NULL,
    source              TEXT NOT NULL CHECK (source IN ('public_edge', 'self_hosted', 'subscription')),
    subscription_id     TEXT REFERENCES subscriptions(id) ON DELETE CASCADE,
    server_id           TEXT REFERENCES servers(id) ON DELETE SET NULL,
    protocol            TEXT NOT NULL,
    scene               TEXT NOT NULL DEFAULT '',
    city                TEXT NOT NULL DEFAULT '',
    latency_ms          INTEGER,
    has_cf_fallback     INTEGER NOT NULL DEFAULT 0 CHECK (has_cf_fallback IN (0, 1)),
    proxy_ir_json       TEXT NOT NULL,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_routes_source ON routes(source);
CREATE INDEX IF NOT EXISTS idx_routes_sub ON routes(subscription_id);

-- 5. 分流规则与单域名策略覆写表
CREATE TABLE IF NOT EXISTS rules (
    id                  TEXT PRIMARY KEY,
    kind                TEXT NOT NULL CHECK (kind IN ('builtin_group', 'domain_override', 'process_override')),
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    match_pattern       TEXT NOT NULL,
    policy              TEXT NOT NULL CHECK (policy IN ('proxy', 'direct', 'reject')),
    enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    priority            INTEGER NOT NULL DEFAULT 100,
    updated_at          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rules_enabled_prio ON rules(enabled, priority ASC);

-- 6. SSH Host Key TOFU 信任表（防中间人攻击）
CREATE TABLE IF NOT EXISTS known_hosts (
    host                TEXT NOT NULL,
    port                INTEGER NOT NULL,
    algorithm           TEXT NOT NULL,
    public_key_b64      TEXT NOT NULL,
    sha256_fingerprint  TEXT NOT NULL,
    first_seen_at       INTEGER NOT NULL,
    last_verified_at    INTEGER NOT NULL,
    PRIMARY KEY (host, port, algorithm)
);

-- 7. AI 运维会话表
CREATE TABLE IF NOT EXISTS ai_sessions (
    id                  TEXT PRIMARY KEY,
    title               TEXT NOT NULL,
    default_scope_type  TEXT NOT NULL CHECK (default_scope_type IN ('single', 'all')),
    default_server_id   TEXT REFERENCES servers(id) ON DELETE SET NULL,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

-- 8. AI 消息与关联执行计划快照表
CREATE TABLE IF NOT EXISTS ai_messages (
    id                  TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,
    role                TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'system')),
    content             TEXT NOT NULL,
    plan_id             TEXT,
    plan_json           TEXT,
    created_at          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_messages_session ON ai_messages(session_id, created_at ASC);

-- 9. 不可篡改 AI 运维审计日志（仅允许 INSERT，业务层禁止 UPDATE/DELETE）
CREATE TABLE IF NOT EXISTS audit_logs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id             TEXT NOT NULL,
    session_id          TEXT NOT NULL,
    server_id           TEXT NOT NULL,
    server_name         TEXT NOT NULL,
    model_used          TEXT NOT NULL,
    risk_level          TEXT NOT NULL CHECK (risk_level IN ('readonly', 'mutation', 'forbidden')),
    approval_decision   TEXT NOT NULL CHECK (approval_decision IN ('manual_approved', 'auto_readonly', 'auto_unrestricted', 'cancelled', 'rejected', 'aborted')),
    command_text        TEXT NOT NULL,
    command_sha256      TEXT NOT NULL,
    exit_code           INTEGER,
    output_summary      TEXT,
    duration_ms         INTEGER,
    created_at          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_server ON audit_logs(server_id, created_at DESC);

-- 10. 多端同步设备登记表
CREATE TABLE IF NOT EXISTS sync_devices (
    device_id           TEXT PRIMARY KEY,
    device_name         TEXT NOT NULL,
    platform            TEXT NOT NULL CHECK (platform IN ('macos', 'windows', 'linux', 'android')),
    is_current          INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1)),
    last_sync_at        INTEGER NOT NULL,
    last_revision       INTEGER NOT NULL DEFAULT 0
);

-- 11. 同步软删除墓碑表（防止多端离线删除订阅/主机/规则后被另一端旧快照复活）
CREATE TABLE IF NOT EXISTS sync_tombstones (
    entity_type         TEXT NOT NULL CHECK (entity_type IN ('subscription', 'route', 'rule', 'server')),
    entity_id           TEXT NOT NULL,
    deleted_at          INTEGER NOT NULL,
    PRIMARY KEY (entity_type, entity_id)
);

-- 12. 自定义 AI 模型供应商配置表（API Key 仅保存在系统密钥环）
CREATE TABLE IF NOT EXISTS ai_providers (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    protocol            TEXT NOT NULL,
    base_url            TEXT NOT NULL,
    model               TEXT NOT NULL,
    updated_at          INTEGER NOT NULL
);
