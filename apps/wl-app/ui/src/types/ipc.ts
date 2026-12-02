// =============================================================================
// Wayline Client — Tauri v2 IPC Protocol Contract (1:1 Rust DTO Mirror)
// Source of Truth: wayline_rust_design_spec.md
// =============================================================================

export type OsPlatform = 'macos' | 'windows' | 'linux';
export type ThemeMode = 'light' | 'dark';
export type ThemePreference = 'light' | 'dark' | 'system';
export type LanguagePreference = 'system' | 'zh_cn' | 'en_us';
export type ResolvedLocale = 'zh_cn' | 'en_us';
export type ActiveView = 'routes' | 'servers' | 'traffic' | 'settings';
export type TelemetryRefreshIntervalSec = 15 | 30 | 60 | 300 | 900;

// -----------------------------------------------------------------------------
// 1.1 Unified Error Model (wl-core/src/error.rs)
// -----------------------------------------------------------------------------

export type AppError =
  | { code: 'STORAGE_ERROR'; detail: { message: string } }
  | { code: 'DAEMON_UNAVAILABLE'; detail: { reason: string } }
  | { code: 'KERNEL_ERROR'; detail: { message: string } }
  | { code: 'SUBSCRIPTION_INVALID'; detail: { reason: string } }
  | {
      code: 'SSH_HOST_KEY_MISMATCH';
      detail: { server_id: string; expected_fp: string; actual_fp: string };
    }
  | { code: 'SSH_ERROR'; detail: { message: string } }
  | { code: 'POLICY_FORBIDDEN'; detail: { reason: string } }
  | { code: 'APPROVAL_INVALID'; detail: { plan_id: string } }
  | { code: 'KEYRING_ERROR'; detail: { message: string } }
  | { code: 'AI_PROVIDER_ERROR'; detail: { provider: string; message: string } }
  | { code: 'VALIDATION_ERROR'; detail: { field: string; reason: string } }
  | { code: 'NOT_FOUND'; detail: { resource: string } };

export class AppErrorException extends Error {
  public readonly appError: AppError;

  constructor(appError: AppError) {
    super(formatAppError(appError));
    this.name = 'AppErrorException';
    this.appError = appError;
  }
}

export function isAppError(value: unknown): value is AppError {
  return (
    typeof value === 'object' &&
    value !== null &&
    'code' in value &&
    'detail' in value &&
    typeof (value as { code: unknown }).code === 'string'
  );
}

export function formatAppError(err: AppError): string {
  switch (err.code) {
    case 'STORAGE_ERROR':
      return `数据库操作失败: ${err.detail.message}`;
    case 'DAEMON_UNAVAILABLE':
      return `特权守护进程未连接或无权限: ${err.detail.reason}`;
    case 'KERNEL_ERROR':
      return `mihomo 内核控制异常: ${err.detail.message}`;
    case 'SUBSCRIPTION_INVALID':
      return `订阅解析失败: ${err.detail.reason}`;
    case 'SSH_HOST_KEY_MISMATCH':
      return `SSH 主机密钥指纹变更 (${err.detail.server_id})：预期 ${err.detail.expected_fp}，实际 ${err.detail.actual_fp}`;
    case 'SSH_ERROR':
      return `SSH 会话错误: ${err.detail.message}`;
    case 'POLICY_FORBIDDEN':
      return `命令被安全策略拒绝: ${err.detail.reason}`;
    case 'APPROVAL_INVALID':
      return `审批校验失败（哈希不匹配或已过期）: ${err.detail.plan_id}`;
    case 'KEYRING_ERROR':
      return `凭证访问失败: ${err.detail.message}`;
    case 'AI_PROVIDER_ERROR':
      return `AI 模型调用失败 (${err.detail.provider}): ${err.detail.message}`;
    case 'VALIDATION_ERROR':
      return `参数校验失败 (${err.detail.field}): ${err.detail.reason}`;
    case 'NOT_FOUND':
      return `资源不存在: ${err.detail.resource}`;
  }
}

// -----------------------------------------------------------------------------
// 1.2 A. Network & Routes (net_*)
// -----------------------------------------------------------------------------

export type RoutingMode =
  | 'smart_split'
  | 'ai_dedicated'
  | 'streaming'
  | 'global_proxy';

export type RouteSource = 'public_edge' | 'self_hosted' | 'subscription';

export interface RouteNode {
  id: string;
  name: string;
  short_name: string;
  source: RouteSource;
  subscription_id: string | null;
  server_id: string | null;
  protocol: string;
  scene: string;
  city: string;
  latency_ms: number | null;
  has_cf_fallback: boolean;
  active_path: 'primary' | 'fallback' | null;
}

export interface SubscriptionInfo {
  id: string;
  name: string;
  url_masked: string;
  preferred_proto: string;
  node_count: number;
  updated_at: number;
}

export interface NetworkSnapshot {
  connected: boolean;
  routing_mode: RoutingMode;
  active_route_id: string | null;
  tun_enabled: boolean;
  system_proxy_enabled: boolean;
  auto_failover: boolean;
  routes: RouteNode[];
  subscriptions: SubscriptionInfo[];
}

export type BenchProgressEvent =
  | { event: 'started'; data: { total: number } }
  | {
      event: 'node_result';
      data: {
        route_id: string;
        latency_ms: number | null;
        done: number;
        total: number;
      };
    }
  | { event: 'finished'; data: { elapsed_ms: number } };

// -----------------------------------------------------------------------------
// 1.2 B. Traffic Monitoring & Diagnostics (traffic_*)
// -----------------------------------------------------------------------------

export type TrafficPolicy = 'proxy' | 'direct' | 'reject';

export interface ActiveConnectionItem {
  id: string;
  target_host: string;
  process_name: string;
  exit_node: string;
  protocol: string;
  down_bps: number;
  up_bps: number;
  policy: TrafficPolicy;
}

export interface TrafficFrame {
  timestamp_ms: number;
  down_bps: number;
  up_bps: number;
  active_conn_count: number;
  blocked_today_count: number;
  connections: ActiveConnectionItem[];
}

export type DiagStepEvent =
  | { step: 'doh_check'; ok: boolean; latency_ms: number; summary: string }
  | { step: 'tls13_alpn'; ok: boolean; negotiated: string; summary: string }
  | {
      step: 'exit_ip_purity';
      ok: boolean;
      risk_score: number;
      asn: string;
      summary: string;
    }
  | {
      step: 'web_rtc_leak';
      ok: boolean;
      leaked_ips: string[];
      summary: string;
    }
  | { step: 'completed'; all_passed: boolean };

export type RuleKind = 'builtin_group' | 'domain_override' | 'process_override';

export interface TrafficRuleDto {
  id: string;
  kind: RuleKind;
  name: string;
  description: string;
  match_pattern: string;
  policy: TrafficPolicy;
  enabled: boolean;
  priority: number;
  updated_at: number;
}

// -----------------------------------------------------------------------------
// 1.2 C. Cloud Servers & Interactive SSH (ssh_*)
// -----------------------------------------------------------------------------

export type SshAuthMethod =
  | { managed_ed25519: { key_ref_id: string } }
  | { password: { key_ref_id: string } }
  | 'ssh_agent';

export interface HostKeyChallenge {
  host: string;
  port: number;
  algorithm: string;
  sha256_fingerprint: string;
  is_known: boolean;
  mismatch: boolean;
  previous_fingerprint: string | null;
}

export interface ManagedServiceStatus {
  name: string;
  listen_port: string;
  uptime_label: string;
  status: 'ok' | 'warn' | 'down';
  status_text: string;
}

export interface ServerOverview {
  id: string;
  name: string;
  region: string;
  spec: string;
  host: string;
  port: number;
  username: string;
  os_name: string;
  cpu_pct: number;
  mem_used_mb: number;
  mem_total_mb: number;
  disk_used_gb: number;
  disk_total_gb: number;
  load_1m: number;
  uptime_days: number;
  status: 'ok' | 'warn' | 'offline';
  services: ManagedServiceStatus[];
}

export interface UpdateServerParams {
  server_id: string;
  name: string;
  region: string;
  spec: string;
  host: string;
  port: number;
  username: string;
}

export interface AddTrafficRuleParams {
  name: string;
  description: string;
  match_expr: string;
  policy: TrafficPolicy;
}

export interface TrafficPolicyChangedEvent {
  target_host: string;
  policy: TrafficPolicy;
}

export interface DaemonCoreExitedEvent {
  exit_code: number | null;
  restarting: boolean;
  attempt: number;
}

export interface DaemonFailoverEvent {
  group: string;
  from: string;
  to: string;
}

export interface AddServerParams {
  name: string;
  host: string;
  port: number;
  username: string;
  region: string;
  spec: string;
  auth: SshAuthMethod;
  trusted_fp: string;
  algorithm?: string | null;
  secret_material?: string | null;
}

// -----------------------------------------------------------------------------
// 1.2 D. AI Ops & Strong Approval (ai_*)
// -----------------------------------------------------------------------------

export type HostScope =
  | { type: 'single'; server_id: string }
  | { type: 'all' };

export type RiskLevel = 'read_only' | 'mutation' | 'forbidden';

export type PlanStatus =
  | 'pending_approval'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'rejected';

export interface AiPlanLogEntry {
  host_name: string;
  ts: string;
  level: 'info' | 'ok' | 'warn' | 'err';
  line: string;
}

export interface AiExecutionPlanDto {
  plan_id: string;
  title: string;
  scope: HostScope;
  target_host_names: string[];
  command: string;
  command_sha256: string;
  risk: RiskLevel;
  ast_summary: string[];
  status: PlanStatus;
  expires_at: number;
  logs?: AiPlanLogEntry[];
}

export interface AiErrorInfo {
  reason: string;
  provider?: string;
  is_key_error?: boolean;
  is_ollama_error?: boolean;
  retry_prompt?: string;
  retry_attached_ctx?: string | null;
}

export interface AiMessageDto {
  id: string;
  session_id: string;
  role: 'user' | 'assistant' | 'system';
  content: string;
  plan: AiExecutionPlanDto | null;
  created_at: number;
  error_info?: AiErrorInfo;
}

export interface AiSessionDto {
  id: string;
  title: string;
  default_scope: HostScope;
  messages: AiMessageDto[];
  created_at: number;
  updated_at: number;
}

export type AiStreamEvent =
  | { event: 'text_delta'; data: { message_id: string; delta: string } }
  | {
      event: 'plan_proposed';
      data: { message_id: string; plan: AiExecutionPlanDto };
    }
  | {
      event: 'plan_log';
      data: {
        plan_id: string;
        host_name: string;
        ts: string;
        level: string;
        line: string;
      };
    }
  | {
      event: 'plan_finished';
      data: {
        plan_id: string;
        status: PlanStatus;
        exit_code: number | null;
      };
    }
  | { event: 'error'; data: { message: string } };

export type DeployStepPhase =
  | 'preflight'
  | 'keygen'
  | 'verify'
  | 'activate'
  | 'registered';

export type DeployStepEvent =
  | { event: 'started'; data: { server_id: string; total_steps: number } }
  | {
      event: 'step_progress';
      data: {
        step: number;
        key: string;
        title: string;
        status: string;
        detail: string;
      };
    }
  | { event: 'completed'; data: { route: RouteNode } }
  | { event: 'failed'; data: { step: number; reason: string } };

// -----------------------------------------------------------------------------
// 1.2 E. Settings, Keyring, Multi-Device Sync & Audit Logs (sys_*)
// -----------------------------------------------------------------------------

export type SecretKind =
  | 'ssh_key'
  | 'sub_url'
  | 'ai_key'
  | 'cf_token'
  | 'sync_master_key';

export interface SyncDeviceDto {
  device_id: string;
  device_name: string;
  platform: 'macos' | 'windows' | 'linux' | 'android';
  is_current: boolean;
  last_sync_at: number;
  last_revision: number;
}

export interface SyncStatusDto {
  last_sync_at: number | null;
  revision: number;
  devices: SyncDeviceDto[];
  synced_entities: number;
  enabled?: boolean;
  endpoint?: string | null;
  cipher?: string;
}

export type AiProtocol =
  | 'open_ai_chat'
  | 'open_ai_responses'
  | 'claude'
  | 'gemini'
  | 'ollama';

export interface AiProviderProfile {
  id: string;
  name: string;
  protocol: AiProtocol;
  base_url: string;
  model: string;
  has_api_key: boolean;
  updated_at: number;
}

export interface UpsertAiProviderInput {
  id?: string | null;
  name: string;
  protocol: AiProtocol;
  base_url: string;
  model: string;
  api_key?: string | null;
}

export interface AppSettingsDto {
  theme: ThemePreference;
  language?: LanguagePreference;
  routing_mode: RoutingMode;
  active_route_id: string | null;
  ai_model: string;
  ai_providers?: AiProviderProfile[];
  require_approval: boolean;
  readonly_auto: boolean;
  tun_mode: boolean;
  auto_failover: boolean;
  keepalive_on_exit?: boolean;
  auto_launch: boolean;
  sidecar_width: number;
  sync_endpoint: string | null;
  telemetry_auto_refresh?: boolean;
  telemetry_refresh_interval_secs?: TelemetryRefreshIntervalSec;
  configured_secrets?: Record<string, boolean>;
  sync_status?: SyncStatusDto;
  updated_at: number;
}

export type SettingsPatch = Partial<
  Pick<
    AppSettingsDto,
    | 'theme'
    | 'language'
    | 'routing_mode'
    | 'active_route_id'
    | 'ai_model'
    | 'require_approval'
    | 'readonly_auto'
    | 'tun_mode'
    | 'auto_failover'
    | 'keepalive_on_exit'
    | 'auto_launch'
    | 'sidecar_width'
    | 'sync_endpoint'
    | 'telemetry_auto_refresh'
    | 'telemetry_refresh_interval_secs'
  >
>;

export type ApprovalDecision =
  | 'manual_approved'
  | 'auto_readonly'
  | 'auto_unrestricted'
  | 'cancelled'
  | 'rejected'
  | 'aborted';

export interface AuditLogDto {
  id: number;
  plan_id: string;
  session_id: string;
  server_id: string;
  server_name: string;
  model_used: string;
  risk_level: RiskLevel;
  approval_decision: ApprovalDecision;
  command_text: string;
  command_sha256: string;
  exit_code: number | null;
  output_summary: string | null;
  duration_ms: number | null;
  created_at: number;
}

export interface AuditExportResultDto {
  path: string;
  count: number;
}

export interface DaemonStatusDto {
  installed: boolean;
  running: boolean;
  tun_iface: string | null;
  endpoint: string;
  can_auto_install: boolean;
}

export interface TunPrivilegeStatusDto {
  supported: boolean;
  ready: boolean;
  mode: string;
  needs_elevation: boolean;
  mihomo_path: string | null;
  manual_command: string | null;
  detail: string;
}

export interface TunElevationResultDto {
  status: 'enabled' | 'relaunching' | 'cancelled' | 'needs_manual';
  tun_status: TunPrivilegeStatusDto;
  message: string;
}

// -----------------------------------------------------------------------------
// Channel & UI Metadata Helpers
// -----------------------------------------------------------------------------

export type IpcChannelCallback<T> = (payload: T) => void;
export type UnsubscribeFn = () => void;
