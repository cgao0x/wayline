// =============================================================================
// Wayline Client — Dual-Mode IPC Bridge (Tauri v2 Native <-> In-Memory Sim)
// =============================================================================

import { Channel, invoke } from '@tauri-apps/api/core';
import {
  type ActiveConnectionItem,
  type AddServerParams,
  type AddTrafficRuleParams,
  type AiExecutionPlanDto,
  type AiMessageDto,
  type AiPlanLogEntry,
  type AiSessionDto,
  type AiStreamEvent,
  type AppError,
  AppErrorException,
  type ApprovalDecision,
  type AppSettingsDto,
  type AuditExportResultDto,
  type AuditLogDto,
  type BenchProgressEvent,
  type DaemonStatusDto,
  type DeployStepEvent,
  type DiagStepEvent,
  type HostKeyChallenge,
  type HostScope,
  type IpcChannelCallback,
  isAppError,
  type NetworkSnapshot,
  type RiskLevel,
  type RouteNode,
  type RoutingMode,
  type SecretKind,
  type ServerOverview,
  type SettingsPatch,
  type SshAuthMethod,
  type SubscriptionInfo,
  type SyncStatusDto,
  type TrafficFrame,
  type TrafficPolicy,
  type TrafficRuleDto,
  type TunElevationResultDto,
  type TunPrivilegeStatusDto,
  type UnsubscribeFn,
  type UpdateServerParams,
} from '@/types/ipc';

// -----------------------------------------------------------------------------
// Shared Constants & Helpers
// -----------------------------------------------------------------------------

export const AVAILABLE_MODELS = [
  'Gemini 2.5 Pro',
  'Claude Sonnet',
  'GPT-4o',
  '本地 Ollama',
] as const;

export interface PromptPreset {
  key: 'containers' | 'troubleshoot' | 'inspect';
  label: string;
  desc: string;
  icon: 'shield' | 'activity' | 'server';
  text: string;
}

export const PROMPT_PRESETS: readonly PromptPreset[] = [
  {
    key: 'containers',
    label: '容器与端口巡检',
    desc: '检查运行中的 Docker 容器、监听端口与异常进程状态',
    icon: 'server',
    text: '检查当前主机运行中的 Docker 容器、监听端口与异常进程',
  },
  {
    key: 'troubleshoot',
    label: '排查 502 与证书',
    desc: '校验 Nginx 语法、TLS 证书链与上游超时日志并平滑重载配置',
    icon: 'activity',
    text: '排查目标主机的 Nginx 502 与 TLS 证书链状态，定位异常上游并给出修复方案。',
  },
  {
    key: 'inspect',
    label: '诊断主机资源',
    desc: '采集 CPU、内存、端口监听与容器负载并定位高占用进程',
    icon: 'shield',
    text: '检查目标主机 CPU、内存与容器占用，定位是否存在内存泄漏或高负载进程。',
  },
];

export const SHELL_SNIPPETS: readonly string[] = [
  'uptime',
  'free -h',
  'df -h',
  'ss -tlnp',
  'ip a',
  'ps aux',
  'docker ps',
  'docker stats',
  'nginx -t',
  'journalctl -n 8',
  'help',
];

export const SHELL_COMMANDS: readonly string[] = [
  'uptime',
  'free -h',
  'df -h',
  'ss -tlnp',
  'ip a',
  'ps aux',
  'docker ps',
  'docker stats',
  'nginx -t',
  'journalctl -n 8',
  'systemctl status',
  'cat /etc/xray/config.json',
  'ping 1.1.1.1',
  'curl -I https://cloudflare.com',
  'whoami',
  'pwd',
  'uname -a',
  'ls -la',
  'clear',
  'help',
  'exit',
  'reconnect',
];

export function isTauriRuntime(): boolean {
  return (
    typeof window !== 'undefined' &&
    '__TAURI_INTERNALS__' in window &&
    Boolean((window as unknown as Record<string, unknown>).__TAURI_INTERNALS__)
  );
}

export function encodeBase64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeBase64Utf8(b64: string): string {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

// -----------------------------------------------------------------------------
// Pure-TS SHA-256 (works identically in http://, https://, and Tauri)
// -----------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Bytes(input: string): Uint8Array {
  const data = new TextEncoder().encode(input);
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) {
    outView.setUint32(i * 4, h[i], false);
  }
  return out;
}

export function sha256Hex(input: string): string {
  return Array.from(sha256Bytes(input))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function sha256Fingerprint(host: string, port: number): string {
  const bytes = sha256Bytes(`wayline:ed25519:${host}:${port}`);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return `SHA256:${btoa(binary).replace(/=+$/, '')}`;
}

// -----------------------------------------------------------------------------
// Client-Mirror of Rust tree-sitter-bash AST Risk Classifier
// -----------------------------------------------------------------------------

const FORBIDDEN_PATTERNS: Array<{ re: RegExp; reason: string }> = [
  { re: /\$\([^)]*\)/, reason: '检测到命令替换 $(...)，违反 Fail-Closed 安全策略' },
  { re: /`[^`]+`/, reason: '检测到反引号命令替换 `...`，违反 Fail-Closed 安全策略' },
  { re: /[<>]\([^)]*\)/, reason: '检测到进程替换 <(...) / >(...)，存在未授权重定向风险' },
  { re: /(?:^|[;&|\s])eval\b/i, reason: '禁止使用 eval 动态执行字符串' },
  { re: /\b(?:sh|bash|zsh)\s+-c\b/i, reason: '禁止通过 sh -c / bash -c 嵌套子解释器执行' },
  { re: /\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|perl|ruby|node)\b/i, reason: '禁止将输出通过管道喂给解释器 (| sh / | bash / | python)' },
  { re: /\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+\/(?:\s|$|\*)/i, reason: '检测到高危根目录删除指令 rm -rf /' },
  { re: /\bmkfs(?:\.[a-z0-9]+)?\b/i, reason: '禁止执行文件系统格式化命令 mkfs' },
  { re: /\bdd\b[^\n]*\bof=\/dev\//i, reason: '禁止向块设备 /dev/* 直接写入原始字节 (dd of=/dev/...)' },
  { re: /:\(\)\s*\{\s*:\|\s*:&\s*\}\s*;:/, reason: '检测到 Fork Bomb 模式' },
];

const READONLY_COMMAND_PREFIXES: readonly string[] = [
  'uptime',
  'free',
  'df',
  'ss',
  'ps',
  'uname',
  'whoami',
  'pwd',
  'ls',
  'ip a',
  'ip addr',
  'ip route',
  'nginx -t',
  'systemctl status',
  'systemctl is-active',
  'journalctl',
  'docker ps',
  'docker stats',
  'openssl x509',
  'head',
  'tail',
  'grep',
  'cat /etc/',
  'cat /proc/',
];

export interface AstRiskAnalysis {
  risk: RiskLevel;
  astSummary: string[];
  forbiddenReason?: string;
}

function splitShellSegments(command: string): string[] {
  // Unwrap `for ...; do ssh root@$ip "..."; done` or `ssh root@host "..."` wrappers for AST inspection
  let inner = command.trim();
  const loopMatch = inner.match(/^for\s+\w+\s+in\s+[^;]+;\s*do\s+ssh\s+[^\s"]+\s+"([\s\S]+)";\s*done$/i);
  if (loopMatch) {
    inner = loopMatch[1];
  } else {
    const sshMatch = inner.match(/^ssh\s+[^\s"]+\s+"([\s\S]+)"$/i);
    if (sshMatch) {
      inner = sshMatch[1];
    }
  }
  return inner
    .split(/\s*(?:&&|\|\||;|\|)\s*/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function classifyBashCommandRisk(command: string): AstRiskAnalysis {
  const trimmed = command.trim();
  for (const rule of FORBIDDEN_PATTERNS) {
    if (rule.re.test(trimmed)) {
      return {
        risk: 'forbidden',
        forbiddenReason: rule.reason,
        astSummary: [
          'tree-sitter-bash AST 硬拦截',
          rule.reason,
          '物理阻断: 未生成执行计划',
        ],
      };
    }
  }

  const segments = splitShellSegments(trimmed);
  if (segments.length === 0) {
    return {
      risk: 'mutation',
      astSummary: ['AST 未能证明只读语义，默认降级为 Mutation'],
    };
  }

  const hasRedirection = /(^|[^<>])>{1,2}[^&]|(^|\s)tee\s/i.test(trimmed);
  const hasMutationFlag = /\s(-i|--in-place|--delete|-o\s)/i.test(trimmed);

  const allReadOnly =
    !hasRedirection &&
    !hasMutationFlag &&
    segments.every((seg) => {
      const lower = seg.toLowerCase();
      if (lower.startsWith('openssl x509') && !lower.includes('-noout')) {
        return false;
      }
      if (lower.startsWith('docker stats') && !lower.includes('--no-stream')) {
        return false;
      }
      if (lower.startsWith('journalctl') && !lower.includes('--no-pager')) {
        return false;
      }
      return READONLY_COMMAND_PREFIXES.some(
        (prefix) => lower === prefix || lower.startsWith(`${prefix} `)
      );
    });

  if (allReadOnly) {
    return {
      risk: 'read_only',
      astSummary: [
        `AST 解析: ${segments.length} 个子命令全部命中只读白名单`,
        '重定向检查: 零写重定向 (> / >> / tee)',
        '危险构造: 无命令替换或解释器管道',
      ],
    };
  }

  const mutatingSegs = segments.filter(
    (seg) =>
      !READONLY_COMMAND_PREFIXES.some(
        (p) => seg.toLowerCase() === p || seg.toLowerCase().startsWith(`${p} `)
      )
  );
  return {
    risk: 'mutation',
    astSummary: [
      `AST 解析: 共 ${segments.length} 个子命令，含 ${Math.max(1, mutatingSegs.length)} 个状态变更操作`,
      `变更节点: ${mutatingSegs[0] || segments[0]}`,
      '安全门控: 需 SHA-256 哈希绑定与人工审批',
    ],
  };
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

function nowTimeStr(): string {
  const d = new Date();
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function deepClone<T>(val: T): T {
  return JSON.parse(JSON.stringify(val)) as T;
}

function stripAnsi(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07/g, '');
}

function throwAppError(error: AppError): never {
  throw new AppErrorException(error);
}

function toAppErrorException(err: unknown): AppErrorException {
  if (err instanceof AppErrorException) return err;
  if (isAppError(err)) return new AppErrorException(err);
  if (typeof err === 'string') {
    try {
      const parsed = JSON.parse(err) as unknown;
      if (isAppError(parsed)) return new AppErrorException(parsed);
    } catch {
      // fall through
    }
    return new AppErrorException({ code: 'KERNEL_ERROR', detail: { message: err } });
  }
  if (err instanceof Error) {
    return new AppErrorException({ code: 'KERNEL_ERROR', detail: { message: err.message } });
  }
  return new AppErrorException({ code: 'KERNEL_ERROR', detail: { message: String(err) } });
}

async function invokeTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    throw toAppErrorException(err);
  }
}

// -----------------------------------------------------------------------------
// In-Memory Browser Preview Runtime
// -----------------------------------------------------------------------------

interface PtySessionState {
  sessionId: string;
  serverId: string;
  cols: number;
  rows: number;
  connected: boolean;
  lineBuffer: string;
  history: string[];
  historyIdx: number;
  ringBuffer: string; // 16 KB ANSI-stripped ring buffer
  onBytes: IpcChannelCallback<Uint8Array>;
}

type SimServerOverview = ServerOverview & {
  auth_method?: SshAuthMethod | string;
};

interface SimState {
  connected: boolean;
  routing_mode: RoutingMode;
  active_route_id: string | null;
  tun_enabled: boolean;
  system_proxy_enabled: boolean;
  auto_failover: boolean;
  routes: RouteNode[];
  subscriptions: SubscriptionInfo[];
  servers: SimServerOverview[];
  knownHosts: Record<string, { algorithm: string; fingerprint: string }>;
  rules: TrafficRuleDto[];
  connections: ActiveConnectionItem[];
  blockedToday: number;
  trafficVisible: boolean;
  trafficPaused: boolean;
  lastDownBps: number;
  lastUpBps: number;
  sessions: AiSessionDto[];
  plans: Record<string, { sessionId: string; messageId: string; plan: AiExecutionPlanDto }>;
  abortedPlans: Set<string>;
  auditLogs: AuditLogDto[];
  auditSeq: number;
  planSeq: number;
  ptySeq: number;
  ptys: Record<string, PtySessionState>;
  settings: AppSettingsDto;
}

const MAX_RING_BYTES = 16 * 1024;

function createInitialSimState(): SimState {
  const t = nowSec();
  const initialAuditCmd1 =
    'ssh root@198.51.100.24 "uptime && free -h && ss -tlnp | head -n 8 && docker stats --no-stream"';
  const initialAuditCmd2 =
    'ssh root@192.0.2.91 "nginx -t && openssl x509 -in /etc/ssl/live/fullchain.pem -noout -dates && systemctl reload nginx"';

  return {
    connected: true,
    routing_mode: 'smart_split',
    active_route_id: 'r-tokyo-res',
    tun_enabled: true,
    system_proxy_enabled: false,
    auto_failover: true,
    routes: [
      {
        id: 'r-tokyo-res',
        name: 'Tokyo Residential 01',
        short_name: 'Tokyo',
        source: 'public_edge',
        subscription_id: 'sub1',
        server_id: null,
        protocol: 'VLESS Reality',
        scene: 'OpenAI / Claude',
        city: '东京',
        latency_ms: 38,
        has_cf_fallback: false,
        active_path: 'primary',
      },
      {
        id: 'r-sg-anycast',
        name: 'Singapore Anycast Pro',
        short_name: 'Singapore',
        source: 'public_edge',
        subscription_id: 'sub1',
        server_id: null,
        protocol: 'Hysteria2',
        scene: '终端 / 开发加速',
        city: '新加坡',
        latency_ms: 46,
        has_cf_fallback: false,
        active_path: 'primary',
      },
      {
        id: 'r-tokyo-byos',
        name: 'Tokyo-Edge-01 (托管节点)',
        short_name: 'Tokyo-Edge',
        source: 'self_hosted',
        subscription_id: null,
        server_id: 'srv-tokyo',
        protocol: 'VLESS Reality',
        scene: '主力稳定出口',
        city: '东京',
        latency_ms: 41,
        has_cf_fallback: true,
        active_path: 'primary',
      },
      {
        id: 'r-us-sjc',
        name: 'San Jose Cloud BGP',
        short_name: 'San Jose',
        source: 'public_edge',
        subscription_id: 'sub1',
        server_id: null,
        protocol: 'Trojan TLS',
        scene: '北美研究 / 4K',
        city: '圣何塞',
        latency_ms: 138,
        has_cf_fallback: false,
        active_path: 'primary',
      },
      {
        id: 'r-us-byos',
        name: 'US-West-Oracle (Tunnel)',
        short_name: 'US-West',
        source: 'self_hosted',
        subscription_id: null,
        server_id: 'srv-us',
        protocol: 'Cloudflare Tunnel',
        scene: '固定原生出口',
        city: '圣何塞',
        latency_ms: 144,
        has_cf_fallback: true,
        active_path: 'fallback',
      },
      {
        id: 'r-de-fra',
        name: 'Frankfurt EU-Central',
        short_name: 'Frankfurt',
        source: 'subscription',
        subscription_id: 'sub2',
        server_id: null,
        protocol: 'AnyTLS',
        scene: '欧区服务 / 下载',
        city: '法兰克福',
        latency_ms: 162,
        has_cf_fallback: false,
        active_path: 'primary',
      },
    ],
    subscriptions: [
      {
        id: 'sub1',
        name: 'Global Edge 公共加速池',
        url_masked: 'https://sub.example.net/global-edge?token=***8f2a',
        preferred_proto: 'VLESS Reality',
        node_count: 3,
        updated_at: t - 720,
      },
      {
        id: 'sub2',
        name: '社区镜像订阅',
        url_masked: 'https://sub.example.net/eu-mirror?token=***c410',
        preferred_proto: 'AnyTLS',
        node_count: 1,
        updated_at: t - 7200,
      },
    ],
    servers: [
      {
        id: 'srv-tokyo',
        name: 'Tokyo-Edge-01',
        region: '东京',
        spec: '2 vCPU / 4 GB',
        host: '198.51.100.24',
        port: 22,
        username: 'root',
        os_name: 'Ubuntu 24.04 LTS',
        cpu_pct: 14,
        mem_used_mb: 1229,
        mem_total_mb: 4096,
        disk_used_gb: 14,
        disk_total_gb: 50,
        load_1m: 0.14,
        uptime_days: 19,
        status: 'ok',
        auth_method: 'managed_ed25519',
        services: [
          { name: 'xray-core', listen_port: '443', uptime_label: '19 天', status: 'ok', status_text: '运行中' },
          { name: 'cloudflared', listen_port: '443', uptime_label: '19 天', status: 'ok', status_text: '已连接' },
          { name: 'nginx', listen_port: '80 / 443', uptime_label: '19 天', status: 'ok', status_text: '运行中' },
          { name: 'node_exporter', listen_port: '9100', uptime_label: '19 天', status: 'ok', status_text: '运行中' },
        ],
      },
      {
        id: 'srv-us',
        name: 'US-West-Oracle',
        region: '圣何塞',
        spec: 'ARM 4 vCPU / 24 GB',
        host: '203.0.113.48',
        port: 22,
        username: 'root',
        os_name: 'Ubuntu 24.04 LTS',
        cpu_pct: 22,
        mem_used_mb: 10035,
        mem_total_mb: 24576,
        disk_used_gb: 42,
        disk_total_gb: 120,
        load_1m: 0.19,
        uptime_days: 42,
        status: 'ok',
        auth_method: 'managed_ed25519',
        services: [
          { name: 'cloudflared', listen_port: '443', uptime_label: '42 天', status: 'ok', status_text: '已连接' },
          { name: 'nginx', listen_port: '443', uptime_label: '42 天', status: 'ok', status_text: '运行中' },
          { name: 'postgresql', listen_port: '5432', uptime_label: '42 天', status: 'ok', status_text: '运行中' },
        ],
      },
      {
        id: 'srv-sg',
        name: 'SG-Docker-App',
        region: '新加坡',
        spec: '2 vCPU / 2 GB',
        host: '192.0.2.91',
        port: 22,
        username: 'root',
        os_name: 'Debian 12',
        cpu_pct: 68,
        mem_used_mb: 1536,
        mem_total_mb: 2048,
        disk_used_gb: 25,
        disk_total_gb: 40,
        load_1m: 0.39,
        uptime_days: 11,
        status: 'warn',
        auth_method: 'password',
        services: [
          { name: 'dockerd', listen_port: 'unix', uptime_label: '11 天', status: 'ok', status_text: '运行中' },
          { name: 'api-gateway', listen_port: '8080', uptime_label: '3 天', status: 'warn', status_text: '内存偏高' },
          { name: 'redis-server', listen_port: '6379', uptime_label: '11 天', status: 'ok', status_text: '运行中' },
        ],
      },
    ],
    knownHosts: {
      '198.51.100.24:22': {
        algorithm: 'ssh-ed25519',
        fingerprint: sha256Fingerprint('198.51.100.24', 22),
      },
      '203.0.113.48:22': {
        algorithm: 'ssh-ed25519',
        fingerprint: sha256Fingerprint('203.0.113.48', 22),
      },
      '192.0.2.91:22': {
        algorithm: 'ssh-ed25519',
        fingerprint: sha256Fingerprint('192.0.2.91', 22),
      },
    },
    rules: [
      {
        id: 'ru1',
        kind: 'builtin_group',
        name: 'AI 服务固定高纯净出口',
        description: 'OpenAI、Claude、Gemini 等对话与 API 自动锁定低风控节点',
        match_pattern: 'DOMAIN-SUFFIX,openai.com',
        policy: 'proxy',
        enabled: true,
        priority: 10,
        updated_at: t - 3600,
      },
      {
        id: 'ru2',
        kind: 'builtin_group',
        name: '局域网与国内常用服务直连',
        description: '私有网段与常见国内站点绕过隧道，保持最低延迟',
        match_pattern: 'GEOIP,CN',
        policy: 'direct',
        enabled: true,
        priority: 20,
        updated_at: t - 3600,
      },
      {
        id: 'ru3',
        kind: 'builtin_group',
        name: '恶意域名与遥测追踪拦截',
        description: '在 DNS 解析层拦截已知广告脚本与异常外连请求',
        match_pattern: 'DOMAIN-KEYWORD,tracker',
        policy: 'reject',
        enabled: true,
        priority: 30,
        updated_at: t - 3600,
      },
      {
        id: 'ru4',
        kind: 'builtin_group',
        name: 'GitHub 与容器镜像加速',
        description: '代码拉取与 Docker Pull 流量分流至高带宽节点',
        match_pattern: 'DOMAIN-SUFFIX,github.com',
        policy: 'proxy',
        enabled: true,
        priority: 40,
        updated_at: t - 3600,
      },
      {
        id: 'ru5',
        kind: 'builtin_group',
        name: '主线路异常自动切换备用隧道',
        description: '连续 3 次握手超时时自动切换到 Cloudflare Tunnel 兜底路线',
        match_pattern: 'FALLBACK-GROUP,auto',
        policy: 'proxy',
        enabled: true,
        priority: 50,
        updated_at: t - 3600,
      },
    ],
    connections: [
      {
        id: 'c1',
        target_host: 'api.openai.com',
        process_name: 'Cursor IDE',
        exit_node: 'Tokyo Residential 01',
        protocol: 'TLS 1.3',
        down_bps: 1843200,
        up_bps: 312000,
        policy: 'proxy',
      },
      {
        id: 'c2',
        target_host: 'claude.ai',
        process_name: 'Chrome Browser',
        exit_node: 'Tokyo Residential 01',
        protocol: 'HTTP/3',
        down_bps: 962560,
        up_bps: 148000,
        policy: 'proxy',
      },
      {
        id: 'c3',
        target_host: 'github.com',
        process_name: 'git-remote-https',
        exit_node: 'Singapore Anycast Pro',
        protocol: 'SSH / HTTPS',
        down_bps: 1433600,
        up_bps: 520000,
        policy: 'proxy',
      },
      {
        id: 'c4',
        target_host: 'registry.npmmirror.com',
        process_name: 'pnpm CLI',
        exit_node: '本地直连',
        protocol: 'HTTPS',
        down_bps: 634880,
        up_bps: 94000,
        policy: 'direct',
      },
      {
        id: 'c5',
        target_host: 'telemetry.tracker-example.net',
        process_name: 'Background Agent',
        exit_node: '本地丢弃',
        protocol: 'HTTPS',
        down_bps: 0,
        up_bps: 0,
        policy: 'reject',
      },
    ],
    blockedToday: 142,
    trafficVisible: true,
    trafficPaused: false,
    lastDownBps: 4_874_240,
    lastUpBps: 1_074_000,
    sessions: [
      {
        id: 'sess-default',
        title: '运维控制台会话 #1',
        default_scope: { type: 'single', server_id: 'srv-tokyo' },
        created_at: t - 1800,
        updated_at: t - 1800,
        messages: [
          {
            id: 'm0',
            session_id: 'sess-default',
            role: 'assistant',
            content:
              '已挂载云端主机舰队。当前作用域 <strong>Tokyo-Edge-01</strong>（<code>xray-core</code> 与 <code>cloudflared</code> 正常）。你可以直接下达运维指令，<code>Mutation</code> 变更命令默认需 SHA-256 审批。',
            plan: null,
            created_at: t - 1800,
          },
        ],
      },
    ],
    plans: {},
    abortedPlans: new Set<string>(),
    auditLogs: [
      {
        id: 2,
        plan_id: 'plan-boot-2',
        session_id: 'sess-default',
        server_id: 'srv-sg',
        server_name: 'SG-Docker-App',
        model_used: 'Gemini 2.5 Pro',
        risk_level: 'mutation',
        approval_decision: 'manual_approved',
        command_text: initialAuditCmd2,
        command_sha256: sha256Hex(initialAuditCmd2),
        exit_code: 0,
        output_summary: 'nginx -t OK, certificate valid until 2027-02-19',
        duration_ms: 842,
        created_at: t - 2400,
      },
      {
        id: 1,
        plan_id: 'plan-boot-1',
        session_id: 'sess-default',
        server_id: 'srv-tokyo',
        server_name: 'Tokyo-Edge-01',
        model_used: 'Gemini 2.5 Pro',
        risk_level: 'read_only',
        approval_decision: 'auto_readonly',
        command_text: initialAuditCmd1,
        command_sha256: sha256Hex(initialAuditCmd1),
        exit_code: 0,
        output_summary: 'load 0.14, RAM 1.2/4.0 GB, xray-core active',
        duration_ms: 518,
        created_at: t - 3900,
      },
    ],
    auditSeq: 2,
    planSeq: 1,
    ptySeq: 1,
    ptys: {},
    settings: {
      theme: 'light',
      language: 'system',
      routing_mode: 'smart_split',
      active_route_id: 'r-tokyo-res',
      ai_model: 'Gemini 2.5 Pro',
      require_approval: true,
      readonly_auto: true,
      tun_mode: true,
      auto_failover: true,
      keepalive_on_exit: false,
      auto_launch: true,
      sidecar_width: 356,
      sync_endpoint: 'https://sync.wayline.internal/v1',
      telemetry_auto_refresh: false,
      telemetry_refresh_interval_secs: 60,
      configured_secrets: {
        'ai_key:gemini': true,
      },
      sync_status: {
        last_sync_at: t - 120,
        revision: 48,
        synced_entities: 14,
        enabled: true,
        endpoint: 'https://sync.wayline.internal/v1',
        cipher: 'Argon2id + XChaCha20-Poly1305',
        devices: [
          {
            device_id: 'dev-mbp',
            device_name: 'MacBook Pro (macOS Sequoia)',
            platform: 'macos',
            is_current: true,
            last_sync_at: t - 120,
            last_revision: 48,
          },
          {
            device_id: 'dev-win',
            device_name: 'Workstation (Windows 11)',
            platform: 'windows',
            is_current: false,
            last_sync_at: t - 240,
            last_revision: 48,
          },
          {
            device_id: 'dev-ubuntu',
            device_name: 'Devbox (Ubuntu 24.04)',
            platform: 'linux',
            is_current: false,
            last_sync_at: t - 1080,
            last_revision: 47,
          },
          {
            device_id: 'dev-pixel',
            device_name: 'Pixel 9 (Android 15)',
            platform: 'android',
            is_current: false,
            last_sync_at: t - 3600,
            last_revision: 46,
          },
        ],
      },
      updated_at: t,
    },
  };
}

let sim: SimState = createInitialSimState();

function buildNetworkSnapshot(): NetworkSnapshot {
  return deepClone({
    connected: sim.connected,
    routing_mode: sim.routing_mode,
    active_route_id: sim.active_route_id,
    tun_enabled: sim.tun_enabled,
    system_proxy_enabled: sim.system_proxy_enabled,
    auto_failover: sim.auto_failover,
    routes: sim.routes,
    subscriptions: sim.subscriptions,
  });
}

function appendAuditLog(entry: Omit<AuditLogDto, 'id' | 'created_at'>): void {
  sim.auditSeq += 1;
  sim.auditLogs.unshift({
    id: sim.auditSeq,
    created_at: nowSec(),
    ...entry,
  });
}

function healServerInSim(srv: ServerOverview): void {
  if (srv.id === 'srv-sg' && (srv.status === 'warn' || srv.cpu_pct > 55)) {
    srv.cpu_pct = 26;
    srv.mem_used_mb = 983;
    srv.load_1m = 0.21;
    srv.status = 'ok';
  } else if (srv.status === 'warn') {
    srv.cpu_pct = Math.min(srv.cpu_pct, 28);
    srv.mem_used_mb = Math.min(srv.mem_used_mb, Math.round(srv.mem_total_mb * 0.5));
    srv.status = 'ok';
  }
  srv.services.forEach((svc) => {
    if (svc.status === 'warn' || svc.name === 'api-gateway') {
      svc.status = 'ok';
      svc.status_text = '运行中';
    }
  });
}

function deployDualPathRouteForServer(srv: ServerOverview): RouteNode {
  const newId = `r-deployed-${srv.id}`;
  const existing = sim.routes.find((r) => r.id === newId);
  if (existing) {
    existing.has_cf_fallback = true;
    existing.active_path = 'primary';
    return existing;
  }
  const route: RouteNode = {
    id: newId,
    name: `${srv.name} (Tunnel 双路)`,
    short_name: srv.name,
    source: 'self_hosted',
    subscription_id: null,
    server_id: srv.id,
    protocol: 'Reality + CF Tunnel',
    scene: 'AI 部署防封双路',
    city: srv.region,
    latency_ms: srv.region === '东京' ? 34 : srv.region === '新加坡' ? 49 : 136,
    has_cf_fallback: true,
    active_path: 'primary',
  };
  sim.routes.unshift(route);
  return route;
}

// -----------------------------------------------------------------------------
// PTY Simulation Engine (@xterm/xterm Byte Stream + 16 KB Ring Buffer)
// -----------------------------------------------------------------------------

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[90m',
  green: '\x1b[32m',
  brightGreen: '\x1b[92m',
  cyan: '\x1b[36m',
  blue: '\x1b[94m',
  yellow: '\x1b[33m',
  red: '\x1b[91m',
};

function ptyPrompt(srv: ServerOverview): string {
  return `${ANSI.brightGreen}${srv.username}@${srv.name}${ANSI.reset}:${ANSI.blue}~${ANSI.reset}# `;
}

function appendRingBuffer(pty: PtySessionState, ansiText: string): void {
  const clean = stripAnsi(ansiText).replace(/\r\n/g, '\n').replace(/\r/g, '');
  if (!clean) return;
  pty.ringBuffer += clean;
  if (pty.ringBuffer.length > MAX_RING_BYTES) {
    pty.ringBuffer = pty.ringBuffer.slice(pty.ringBuffer.length - MAX_RING_BYTES);
  }
}

function emitPty(pty: PtySessionState, text: string): void {
  appendRingBuffer(pty, text);
  pty.onBytes(new TextEncoder().encode(text));
}

function formatGi(mb: number): string {
  return `${(mb / 1024).toFixed(1)}Gi`;
}

function simAuthLabel(srv: SimServerOverview): string {
  const auth = srv.auth_method;
  if (!auth) return 'SSH';
  if (auth === 'password' || (typeof auth === 'object' && 'password' in auth)) {
    return 'password';
  }
  if (auth === 'ssh_agent') return 'ssh-agent';
  return 'Ed25519 key';
}

function executePtyCommand(pty: PtySessionState, srv: SimServerOverview, rawCmd: string): void {
  const cmd = rawCmd.trim();
  if (!cmd) {
    emitPty(pty, ptyPrompt(srv));
    return;
  }

  const lower = cmd.toLowerCase();

  if (!pty.connected) {
    if (lower === 'reconnect' || lower === 'ssh') {
      pty.connected = true;
      emitPty(
        pty,
        `${ANSI.cyan}Reconnected to ${srv.name} (${srv.host}:${srv.port}) via ${simAuthLabel(srv)}${ANSI.reset}\r\n`
      );
      emitPty(pty, ptyPrompt(srv));
      return;
    }
    emitPty(
      pty,
      `${ANSI.red}SSH session closed. Type "reconnect" or click 重连.${ANSI.reset}\r\n> `
    );
    return;
  }

  if (pty.history[pty.history.length - 1] !== cmd) {
    pty.history.push(cmd);
  }
  pty.historyIdx = pty.history.length;

  if (lower === 'clear') {
    pty.ringBuffer = '';
    pty.onBytes(new TextEncoder().encode('\x1b[2J\x1b[H'));
    emitPty(pty, ptyPrompt(srv));
    return;
  }

  if (lower === 'exit' || lower === 'logout') {
    pty.connected = false;
    emitPty(
      pty,
      `${ANSI.dim}Connection to ${srv.host} closed.${ANSI.reset}\r\n[wayline:ssh-closed]\r\n> `
    );
    return;
  }

  const lines: string[] = [];

  if (lower === 'help') {
    lines.push(`${ANSI.cyan}Wayline 交互式 SSH 终端（支持 Tab 补全、↑↓ 历史、Ctrl+C、Ctrl+L）:${ANSI.reset}`);
    lines.push(`${ANSI.dim}  系统负载   uptime | uname -a | whoami | pwd | ls -la | ps aux${ANSI.reset}`);
    lines.push(`${ANSI.dim}  资源磁盘   free -h | df -h | systemctl status${ANSI.reset}`);
    lines.push(`${ANSI.dim}  网络进程   ip a | ss -tlnp | nginx -t | journalctl -n 8${ANSI.reset}`);
    lines.push(`${ANSI.dim}  容器配置   docker ps | docker stats | cat /etc/xray/config.json${ANSI.reset}`);
    lines.push(`${ANSI.dim}  网络连通   ping <host> | curl -I <url> | clear | exit | reconnect${ANSI.reset}`);
  } else if (lower === 'whoami') {
    lines.push(srv.username);
  } else if (lower === 'pwd') {
    lines.push(`/${srv.username}`);
  } else if (lower.startsWith('uname')) {
    const arch = srv.spec.includes('ARM') ? 'aarch64' : 'x86_64';
    lines.push(`Linux ${srv.name} 6.8.0-45-generic #45 SMP PREEMPT_DYNAMIC ${arch} GNU/Linux`);
  } else if (lower === 'ls' || lower === 'ls -la' || lower === 'll') {
    lines.push(`${ANSI.dim}drwxr-xr-x  4 root root 4096 Nov 25 18:04 .${ANSI.reset}`);
    lines.push(`-rw-r--r--  1 root root 1842 Nov 21 09:12 docker-compose.yml`);
    lines.push(`-rw-------  1 root root 1290 Nov 25 14:30 xray-config.json`);
    lines.push(`${ANSI.green}-rwxr-xr-x  1 root root  640 Nov 18 20:05 healthcheck.sh${ANSI.reset}`);
  } else if (lower === 'uptime') {
    const l1 = srv.load_1m.toFixed(2);
    const l5 = (srv.load_1m + 0.04).toFixed(2);
    const l15 = Math.max(0.05, srv.load_1m - 0.02).toFixed(2);
    const color = srv.cpu_pct > 60 ? ANSI.yellow : '';
    lines.push(
      `${color} ${nowTimeStr()} up ${srv.uptime_days} days,  4:22,  1 user,  load average: ${l1}, ${l5}, ${l15} (CPU ${srv.cpu_pct}%)${ANSI.reset}`
    );
  } else if (lower.startsWith('free')) {
    const memPct = Math.round((srv.mem_used_mb / Math.max(1, srv.mem_total_mb)) * 100);
    const isWarn = memPct > 70;
    const availMb = Math.max(128, srv.mem_total_mb - srv.mem_used_mb);
    const freeMb = Math.round(availMb * 0.45);
    const buffMb = Math.round(availMb * 0.55);
    lines.push(`${ANSI.dim}               total        used        free      shared  buff/cache   available${ANSI.reset}`);
    lines.push(
      `${isWarn ? ANSI.yellow : ''}Mem:        ${formatGi(srv.mem_total_mb).padEnd(10)}  ${formatGi(srv.mem_used_mb).padEnd(10)}  ${formatGi(freeMb).padEnd(10)}  24Mi      ${formatGi(buffMb).padEnd(10)}  ${formatGi(availMb)}${isWarn ? ' (tight)' : ''}${ANSI.reset}`
    );
    lines.push(`${ANSI.dim}Swap:       2.0Gi       0.0Bi       2.0Gi${ANSI.reset}`);
  } else if (lower.startsWith('df')) {
    const availGb = Math.max(1, srv.disk_total_gb - srv.disk_used_gb);
    const pct = Math.round((srv.disk_used_gb / Math.max(1, srv.disk_total_gb)) * 100);
    lines.push(`${ANSI.dim}Filesystem      Size     Used     Avail    Use% Mounted on${ANSI.reset}`);
    lines.push(
      `${pct > 60 ? ANSI.yellow : ''}/dev/vda1       ${`${srv.disk_total_gb} GB`.padEnd(8)} ${`${srv.disk_used_gb} GB`.padEnd(8)} ${`${availGb} GB`.padEnd(8)} ${`${pct}%`.padEnd(4)} /${ANSI.reset}`
    );
  } else if (lower.startsWith('ip a') || lower === 'ip addr' || lower === 'ifconfig') {
    const nic = srv.spec.includes('ARM') ? 'enp0s6' : 'eth0';
    const bcast = srv.host.replace(/\.\d+$/, '.255');
    lines.push(`${ANSI.dim}1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN${ANSI.reset}`);
    lines.push(`    inet 127.0.0.1/8 scope host lo`);
    lines.push(`${ANSI.cyan}2: ${nic}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP${ANSI.reset}`);
    lines.push(`    inet ${srv.host}/24 brd ${bcast} scope global ${nic}`);
    lines.push(`${ANSI.dim}3: tun0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1420 state UP${ANSI.reset}`);
    lines.push(`    inet 10.66.0.1/24 scope global tun0`);
  } else if (lower.startsWith('ps aux') || lower === 'ps') {
    lines.push(`${ANSI.dim}USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND${ANSI.reset}`);
    lines.push(`root         1  0.1  0.3 169240 13200 ?        Ss   up${srv.uptime_days}d  0:14 /sbin/init`);
    lines.push(`root       814  0.0  0.2  15420  8910 ?        Ss   up${srv.uptime_days}d  0:02 sshd: /usr/sbin/sshd -D`);
    srv.services.forEach((s, idx) => {
      const pid = String(1420 + idx * 137).padStart(5);
      const cpuStr = (s.status === 'warn' ? '56.2' : (0.6 + idx * 0.4).toFixed(1)).padStart(4);
      const memStr = (s.status === 'warn' ? '74.0' : (2.1 + idx * 0.8).toFixed(1)).padStart(4);
      const color = s.status === 'warn' ? ANSI.yellow : '';
      lines.push(
        `${color}root     ${pid} ${cpuStr} ${memStr} 412800 94210 ?        Ssl  up${srv.uptime_days}d  1:42 /usr/local/bin/${s.name}${ANSI.reset}`
      );
    });
  } else if (lower.startsWith('ss')) {
    lines.push(`${ANSI.dim}State    Recv-Q   Send-Q   Local Address:Port       Process${ANSI.reset}`);
    lines.push(`LISTEN   0        128      0.0.0.0:22               users:(("sshd",pid=814,fd=3))`);
    srv.services.forEach((s, idx) => {
      const addr = s.listen_port.includes('unix')
        ? `unix:/run/${s.name}.sock`
        : `0.0.0.0:${s.listen_port.split('/')[0].trim()}`;
      const color = s.status === 'warn' ? ANSI.yellow : '';
      lines.push(
        `${color}LISTEN   0        511      ${addr.padEnd(25)}users:(("${s.name}",pid=${1420 + idx * 137},fd=7))${ANSI.reset}`
      );
    });
  } else if (lower.startsWith('systemctl')) {
    srv.services.forEach((s, idx) => {
      const color = s.status === 'warn' ? ANSI.yellow : ANSI.cyan;
      lines.push(
        `${color}${s.name}.service - ${s.status_text} (pid ${1420 + idx * 137}, uptime ${s.uptime_label})${ANSI.reset}`
      );
    });
  } else if (lower.startsWith('docker ps')) {
    const isWarnHost = srv.id === 'srv-sg' && srv.status === 'warn';
    lines.push(`${ANSI.dim}CONTAINER ID   IMAGE                      STATUS          PORTS                  NAMES${ANSI.reset}`);
    lines.push(
      `${isWarnHost ? ANSI.yellow : ''}a84c2e19f0b1   ghcr.io/wayline/gw:1.4   Up ${srv.id === 'srv-sg' ? '3 days' : `${srv.uptime_days} days`}       0.0.0.0:8080->8080     ${isWarnHost ? 'api-gateway (WARN)' : srv.id === 'srv-sg' ? 'api-gateway (healthy)' : 'edge-proxy'}${ANSI.reset}`
    );
    lines.push(`f39d01a4c820   redis:7.4-alpine           Up ${srv.uptime_days} days      127.0.0.1:6379->6379   redis-cache`);
  } else if (lower.startsWith('docker stats')) {
    const isWarnHost = srv.id === 'srv-sg' && srv.status === 'warn';
    lines.push(`${ANSI.dim}NAME            CPU %     MEM USAGE / LIMIT     MEM %     NET I/O${ANSI.reset}`);
    if (isWarnHost) {
      lines.push(`${ANSI.yellow}api-gateway     56.24%    1.48GiB / 2.00GiB     74.00%    842MB / 1.12GB${ANSI.reset}`);
      lines.push(`redis-cache     4.10%     112MiB / 2.00GiB      5.60%     94MB / 88MB`);
    } else if (srv.id === 'srv-sg') {
      lines.push(`${ANSI.cyan}api-gateway     14.80%    820MiB / 2.00GiB      41.00%    912MB / 1.24GB${ANSI.reset}`);
      lines.push(`redis-cache     3.20%     104MiB / 2.00GiB      5.20%     98MB / 91MB`);
    } else {
      lines.push(`edge-proxy      2.35%     96MiB / 4.00GiB       2.40%     1.9GB / 2.4GB`);
      lines.push(`cloudflared     0.62%     34MiB / 4.00GiB       0.85%     410MB / 390MB`);
    }
  } else if (lower.startsWith('nginx')) {
    lines.push(`nginx: the configuration file /etc/nginx/nginx.conf syntax is ok`);
    lines.push(`${ANSI.green}nginx: configuration file /etc/nginx/nginx.conf test is successful${ANSI.reset}`);
  } else if (lower.startsWith('journalctl')) {
    const isWarnHost = srv.id === 'srv-sg' && srv.status === 'warn';
    if (isWarnHost) {
      lines.push(`${ANSI.dim}Nov 25 18:11:02 ${srv.name} api-gateway[1557]: POST /v1/infer 200 184ms${ANSI.reset}`);
      lines.push(`${ANSI.yellow}Nov 25 18:12:44 ${srv.name} api-gateway[1557]: WARN worker rss 1.48GiB near 1.5GiB limit, GC pause 418ms${ANSI.reset}`);
      lines.push(`${ANSI.red}Nov 25 18:13:19 ${srv.name} nginx[1490]: upstream timed out (110: Connection timed out) while reading response header${ANSI.reset}`);
      lines.push(`${ANSI.cyan}Nov 25 18:13:55 ${srv.name} systemd[1]: api-gateway.service memory.current above 74%${ANSI.reset}`);
    } else {
      lines.push(`${ANSI.dim}Nov 25 18:09:11 ${srv.name} xray[1420]: reality handshake verified RTT=34ms${ANSI.reset}`);
      lines.push(`${ANSI.dim}Nov 25 18:11:48 ${srv.name} cloudflared[1557]: Registered tunnel connection connIndex=0${ANSI.reset}`);
      lines.push(`${ANSI.cyan}Nov 25 18:13:20 ${srv.name} nginx[1490]: HTTP/2 TLS 1.3 healthcheck 200 OK${ANSI.reset}`);
    }
  } else if (lower.includes('/etc/xray/config.json') || lower.includes('xray-config')) {
    lines.push(`${ANSI.dim}{${ANSI.reset}`);
    lines.push(`  "inbounds": [{ "port": 443, "protocol": "vless", "streamSettings": { "network": "tcp", "security": "reality" } }],`);
    lines.push(`  "fallback": { "dest": "127.0.0.1:8443", "tunnel": "cloudflared-active" }`);
    lines.push(`${ANSI.dim}}${ANSI.reset}`);
  } else if (lower.startsWith('ping')) {
    const target = cmd.split(/\s+/)[1] || '1.1.1.1';
    lines.push(`PING ${target} (${target}) 56(84) bytes of data.`);
    lines.push(`64 bytes from ${target}: icmp_seq=1 ttl=57 time=1.38 ms`);
    lines.push(`64 bytes from ${target}: icmp_seq=2 ttl=57 time=1.41 ms`);
    lines.push(`${ANSI.cyan}--- ${target} ping statistics: 2 packets transmitted, 2 received, 0% packet loss ---${ANSI.reset}`);
  } else if (lower.startsWith('curl')) {
    lines.push(`${ANSI.cyan}HTTP/2 200${ANSI.reset}`);
    lines.push(`${ANSI.dim}content-type: text/html; charset=utf-8${ANSI.reset}`);
    lines.push(`${ANSI.dim}server: cloudflare${ANSI.reset}`);
  } else {
    const bin = cmd.split(/\s+/)[0];
    lines.push(`${ANSI.red}bash: ${bin}: command not found (输入 help 查看支持的排查命令)${ANSI.reset}`);
  }

  emitPty(pty, `${lines.join('\r\n')}\r\n`);
  emitPty(pty, ptyPrompt(srv));
}

function redrawPromptLine(pty: PtySessionState, srv: ServerOverview, nextBuf: string): void {
  pty.lineBuffer = nextBuf;
  const prefix = pty.connected ? ptyPrompt(srv) : '> ';
  pty.onBytes(new TextEncoder().encode(`\r\x1b[K${prefix}${nextBuf}`));
}

// -----------------------------------------------------------------------------
// AI Plan Execution Simulation (Supports Single & @全部主机 Canary Rollout)
// -----------------------------------------------------------------------------

function inferPresetKind(
  prompt: string
): 'deploy' | 'troubleshoot' | 'inspect' | 'custom' {
  const lower = prompt.toLowerCase();
  if (lower.includes('部署') || lower.includes('双路') || lower.includes('tunnel')) return 'deploy';
  if (lower.includes('502') || lower.includes('证书') || lower.includes('nginx') || lower.includes('日志')) {
    return 'troubleshoot';
  }
  if (
    lower.includes('资源') ||
    lower.includes('内存') ||
    lower.includes('cpu') ||
    lower.includes('巡检') ||
    lower.includes('docker') ||
    lower.includes('df -h') ||
    lower.includes('uptime') ||
    lower.includes('诊断')
  ) {
    return 'inspect';
  }
  return 'custom';
}

function buildPlanLogs(
  kind: 'deploy' | 'troubleshoot' | 'inspect' | 'custom',
  scope: HostScope,
  targets: ServerOverview[]
): AiPlanLogEntry[] {
  const logs: AiPlanLogEntry[] = [];
  if (scope.type === 'all') {
    logs.push({
      host_name: 'Canary-Orchestrator',
      ts: nowTimeStr(),
      level: 'info',
      line: `Canary 阶段启动：优先向第 1 台主机 ${targets[0]?.name ?? ''} 下发校验`,
    });

    targets.forEach((srv, idx) => {
      const prefix = idx === 0 ? '[Canary #1]' : `[Batch #${idx + 1}]`;
      if (kind === 'deploy') {
        const rtt = srv.region === '东京' ? 34 : srv.region === '新加坡' ? 49 : 139;
        logs.push({
          host_name: srv.name,
          ts: nowTimeStr(),
          level: idx === 0 ? 'info' : 'ok',
          line: `${prefix} ${srv.name} (${srv.host}) -> Reality + CF Tunnel 握手通过 (RTT ${rtt} ms)`,
        });
      } else if (kind === 'troubleshoot') {
        logs.push({
          host_name: srv.name,
          ts: nowTimeStr(),
          level: 'ok',
          line: `${prefix} ${srv.name} -> nginx -t OK，证书有效，upstream 已平滑 reload`,
        });
      } else if (kind === 'inspect') {
        logs.push({
          host_name: srv.name,
          ts: nowTimeStr(),
          level: srv.status === 'warn' ? 'warn' : 'info',
          line: `${prefix} ${srv.name} -> load ${srv.load_1m.toFixed(2)}, CPU ${srv.cpu_pct}%, RAM ${(srv.mem_used_mb / 1024).toFixed(1)}/${(srv.mem_total_mb / 1024).toFixed(1)} GB, Disk ${srv.disk_used_gb}/${srv.disk_total_gb} GB`,
        });
      } else {
        logs.push({
          host_name: srv.name,
          ts: nowTimeStr(),
          level: 'ok',
          line: `${prefix} ${srv.name} (${srv.host}) -> 核心守护进程 active (running)`,
        });
      }
      if (idx === 0 && targets.length > 1) {
        logs.push({
          host_name: 'Canary-Orchestrator',
          ts: nowTimeStr(),
          level: 'info',
          line: `Canary exit_code=0，放行其余 ${targets.length - 1} 台主机并发执行 (Semaphore=5)`,
        });
      }
    });

    logs.push({
      host_name: 'Canary-Orchestrator',
      ts: nowTimeStr(),
      level: 'ok',
      line:
        kind === 'deploy'
          ? `全部 ${targets.length} 台主机双路节点已激活并写入「网络与线路」`
          : kind === 'troubleshoot'
            ? `全部 ${targets.length} 台主机排查与上游修复完成，HTTP/2 探测 200 OK`
            : `全部 ${targets.length} 台主机巡检完成，舰队基线已更新`,
    });
    return logs;
  }

  const host = targets[0];
  if (!host) return logs;
  if (kind === 'deploy') {
    const rtt = host.region === '东京' ? 34 : host.region === '新加坡' ? 49 : 139;
    return [
      { host_name: host.name, ts: nowTimeStr(), level: 'info', line: `建立 Ed25519 SSH 会话 ${host.username}@${host.host}:${host.port}` },
      { host_name: host.name, ts: nowTimeStr(), level: 'info', line: '生成 Reality X25519 密钥对并签发 Tunnel 凭证...' },
      { host_name: host.name, ts: nowTimeStr(), level: 'info', line: `xray-core 与 cloudflared 双路握手通过 (RTT ${rtt} ms)` },
      { host_name: host.name, ts: nowTimeStr(), level: 'ok', line: '节点已激活并同步加入客户端「网络与线路」列表' },
    ];
  }
  if (kind === 'troubleshoot') {
    return [
      { host_name: host.name, ts: nowTimeStr(), level: 'info', line: 'nginx: configuration file /etc/nginx/nginx.conf test is successful' },
      { host_name: host.name, ts: nowTimeStr(), level: 'info', line: 'TLS 证书有效期至 2027-02-19，OCSP 装订状态正常' },
      { host_name: host.name, ts: nowTimeStr(), level: 'warn', line: '检测到 1 处 upstream keepalive 超时，已平滑 reload upstream' },
      { host_name: host.name, ts: nowTimeStr(), level: 'ok', line: 'HTTPS/2 探测返回 200 OK (耗时 42 ms)' },
    ];
  }
  if (kind === 'inspect') {
    return [
      { host_name: host.name, ts: nowTimeStr(), level: 'info', line: `已采集 ${host.name} 遥测 (load ${host.load_1m.toFixed(2)}, uptime ${host.uptime_days}d)` },
      { host_name: host.name, ts: nowTimeStr(), level: 'info', line: `内存 ${(host.mem_used_mb / 1024).toFixed(1)}/${(host.mem_total_mb / 1024).toFixed(1)} GB，磁盘 ${host.disk_used_gb}/${host.disk_total_gb} GB` },
      {
        host_name: host.name,
        ts: nowTimeStr(),
        level: host.status === 'warn' ? 'warn' : 'info',
        line:
          host.id === 'srv-sg' && host.status === 'warn'
            ? '检测到 api-gateway 内存缓存堆积，已触发工作进程回收与连接池收敛'
            : '端口 443 / 22 连接队列正常，无异常 SYN 堆积',
      },
      { host_name: host.name, ts: nowTimeStr(), level: 'ok', line: `巡检完成，${host.name} 运行状态健康` },
    ];
  }
  const diskPct = Math.round((host.disk_used_gb / Math.max(1, host.disk_total_gb)) * 100);
  return [
    { host_name: host.name, ts: nowTimeStr(), level: 'info', line: `已连接 ${host.name} (${host.host}:${host.port}) 核验守护进程` },
    { host_name: host.name, ts: nowTimeStr(), level: 'info', line: 'xray-core / nginx / cloudflared 状态均为 active (running)' },
    { host_name: host.name, ts: nowTimeStr(), level: 'info', line: `根分区磁盘使用率 ${diskPct}% (${host.disk_used_gb}/${host.disk_total_gb} GB)` },
    { host_name: host.name, ts: nowTimeStr(), level: 'ok', line: '只读核验完成，环境指标正常' },
  ];
}

function executePlanInSim(
  plan: AiExecutionPlanDto,
  kind: 'deploy' | 'troubleshoot' | 'inspect' | 'custom',
  decision: ApprovalDecision,
  modelUsed: string,
  sessionId: string,
  onEvent: IpcChannelCallback<AiStreamEvent>
): void {
  const targets =
    plan.scope.type === 'all'
      ? sim.servers
      : sim.servers.filter((s) => s.id === (plan.scope as { type: 'single'; server_id: string }).server_id);
  const effectiveTargets = targets.length > 0 ? targets : sim.servers.slice(0, 1);

  plan.status = 'running';
  plan.logs = [];
  const steps = buildPlanLogs(kind, plan.scope, effectiveTargets);
  const startMs = Date.now();

  steps.forEach((entry, idx) => {
    setTimeout(() => {
      if (sim.abortedPlans.has(plan.plan_id) || plan.status === 'cancelled') {
        return;
      }
      const tsEntry: AiPlanLogEntry = { ...entry, ts: nowTimeStr() };
      plan.logs = [...(plan.logs ?? []), tsEntry];
      onEvent({
        event: 'plan_log',
        data: {
          plan_id: plan.plan_id,
          host_name: tsEntry.host_name,
          ts: tsEntry.ts,
          level: tsEntry.level,
          line: tsEntry.line,
        },
      });

      if (idx === steps.length - 1) {
        if (kind === 'deploy') {
          let firstRoute: RouteNode | null = null;
          effectiveTargets.forEach((srv, i) => {
            const r = deployDualPathRouteForServer(srv);
            if (i === 0) firstRoute = r;
          });
          if (firstRoute) {
            sim.active_route_id = (firstRoute as RouteNode).id;
            sim.settings.active_route_id = (firstRoute as RouteNode).id;
          }
          sim.connected = true;
        } else if (kind === 'troubleshoot' || kind === 'inspect') {
          effectiveTargets.forEach((srv) => {
            if (srv.id === 'srv-sg' || srv.status === 'warn') {
              healServerInSim(srv);
            }
          });
        }

        plan.status = 'completed';
        const durationMs = Math.max(120, Date.now() - startMs);
        appendAuditLog({
          plan_id: plan.plan_id,
          session_id: sessionId,
          server_id: plan.scope.type === 'all' ? 'all' : effectiveTargets[0]?.id ?? 'unknown',
          server_name: plan.scope.type === 'all' ? `全部主机 (${effectiveTargets.length})` : effectiveTargets[0]?.name ?? 'Unknown',
          model_used: modelUsed,
          risk_level: plan.risk,
          approval_decision: decision,
          command_text: plan.command,
          command_sha256: plan.command_sha256,
          exit_code: 0,
          output_summary: tsEntry.line,
          duration_ms: durationMs,
        });

        onEvent({
          event: 'plan_finished',
          data: {
            plan_id: plan.plan_id,
            status: 'completed',
            exit_code: 0,
          },
        });
      }
    }, (idx + 1) * 240);
  });
}

// -----------------------------------------------------------------------------
// Exported IPC Commands (Dual-Mode)
// -----------------------------------------------------------------------------

// A. Network & Routes (net_*)

export async function net_get_snapshot(): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return invokeTauri<NetworkSnapshot>('net_get_snapshot');
  }
  return buildNetworkSnapshot();
}

export async function net_set_system_proxy(enabled: boolean): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return invokeTauri<NetworkSnapshot>('net_set_system_proxy', { enabled });
  }
  sim.system_proxy_enabled = enabled;
  if (enabled) sim.connected = true;
  else if (!sim.tun_enabled) sim.connected = false;
  return buildNetworkSnapshot();
}

export async function net_set_tun_enabled(enabled: boolean): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return invokeTauri<NetworkSnapshot>('net_set_tun_enabled', { enabled });
  }
  sim.tun_enabled = enabled;
  sim.settings.tun_mode = enabled;
  if (enabled) sim.connected = true;
  else if (!sim.system_proxy_enabled) sim.connected = false;
  return buildNetworkSnapshot();
}

export async function net_set_connected(connected: boolean): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return invokeTauri<NetworkSnapshot>('net_set_connected', { connected });
  }
  sim.connected = connected;
  if (connected && !sim.tun_enabled) sim.system_proxy_enabled = true;
  if (!connected) sim.system_proxy_enabled = false;
  if (connected && !sim.active_route_id && sim.routes.length > 0) {
    sim.active_route_id = sim.routes[0].id;
    sim.settings.active_route_id = sim.active_route_id;
  }
  return buildNetworkSnapshot();
}

export async function net_select_route(routeId: string): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return invokeTauri<NetworkSnapshot>('net_select_route', { routeId });
  }
  const found = sim.routes.find((r) => r.id === routeId);
  if (!found) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `route:${routeId}` } });
  }
  sim.active_route_id = routeId;
  sim.settings.active_route_id = routeId;
  sim.connected = true;
  sim.connections.forEach((c) => {
    if (c.policy === 'proxy') c.exit_node = found.name;
  });
  return buildNetworkSnapshot();
}

export async function net_set_routing_mode(mode: RoutingMode): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return invokeTauri<NetworkSnapshot>('net_set_routing_mode', { mode });
  }
  sim.routing_mode = mode;
  sim.settings.routing_mode = mode;
  return buildNetworkSnapshot();
}

export async function net_benchmark_routes(
  routeIds: string[] | null,
  onEvent: IpcChannelCallback<BenchProgressEvent>
): Promise<void> {
  if (isTauriRuntime()) {
    const ch = new Channel<BenchProgressEvent>();
    ch.onmessage = onEvent;
    return invokeTauri<void>('net_benchmark_routes', { routeIds, onEvent: ch });
  }

  const targets =
    routeIds && routeIds.length > 0
      ? sim.routes.filter((r) => routeIds.includes(r.id))
      : sim.routes;
  const total = targets.length;
  const startedAt = Date.now();
  onEvent({ event: 'started', data: { total } });

  await new Promise<void>((resolve) => {
    if (total === 0) {
      onEvent({ event: 'finished', data: { elapsed_ms: 0 } });
      resolve();
      return;
    }
    let done = 0;
    targets.forEach((route, idx) => {
      setTimeout(() => {
        const base = route.latency_ms ?? 85;
        const delta = Math.round((Math.random() - 0.45) * 14);
        const nextLatency = Math.max(18, base + delta);
        route.latency_ms = nextLatency;
        done += 1;
        onEvent({
          event: 'node_result',
          data: { route_id: route.id, latency_ms: nextLatency, done, total },
        });
        if (done === total) {
          onEvent({
            event: 'finished',
            data: { elapsed_ms: Math.max(80, Date.now() - startedAt) },
          });
          resolve();
        }
      }, 110 + idx * 95);
    });
  });
}

function guessCityFromLabel(label: string): string {
  const lower = label.toLowerCase();
  if (lower.includes('tokyo') || lower.includes('jp') || label.includes('日本') || label.includes('东京')) return '东京';
  if (lower.includes('osaka') || label.includes('大阪')) return '大阪';
  if (lower.includes('singapore') || lower.includes('sg') || label.includes('新加坡')) return '新加坡';
  if (lower.includes('hong kong') || lower.includes('hk') || label.includes('香港')) return '香港';
  if (lower.includes('taipei') || lower.includes('tw') || label.includes('台湾') || label.includes('台北')) return '台北';
  if (lower.includes('us') || lower.includes('san jose') || lower.includes('la') || label.includes('美国')) return '美国';
  if (lower.includes('de') || lower.includes('frankfurt') || label.includes('德国')) return '法兰克福';
  return '全球';
}

function parseNodeUriForPreview(uri: string, fallbackIdx: number): { name: string; protocol: string; city: string } | null {
  const line = uri.trim();
  const lower = line.toLowerCase();
  const hashIdx = line.indexOf('#');
  let rawFragment = '';
  if (hashIdx >= 0) {
    try {
      rawFragment = decodeURIComponent(line.slice(hashIdx + 1).trim());
    } catch {
      rawFragment = line.slice(hashIdx + 1).trim();
    }
  }

  if (lower.startsWith('vless://')) {
    const protocol = lower.includes('security=reality') ? 'VLESS Reality' : 'VLESS';
    const name = rawFragment || `VLESS 节点 #${fallbackIdx}`;
    return { name, protocol, city: guessCityFromLabel(name) };
  }
  if (lower.startsWith('vmess://')) {
    let name = rawFragment;
    if (!name && !line.includes('@')) {
      try {
        const b64 = line.slice(8, hashIdx >= 0 ? hashIdx : undefined).trim();
        const json = JSON.parse(decodeBase64Utf8(b64)) as { ps?: string; add?: string };
        name = json.ps?.trim() || json.add?.trim() || '';
      } catch {
        // ignore invalid base64
      }
    }
    const finalName = name || `VMess 节点 #${fallbackIdx}`;
    return { name: finalName, protocol: 'VMess', city: guessCityFromLabel(finalName) };
  }
  if (lower.startsWith('trojan://')) {
    const name = rawFragment || `Trojan 节点 #${fallbackIdx}`;
    return { name, protocol: 'Trojan TLS', city: guessCityFromLabel(name) };
  }
  if (lower.startsWith('ss://')) {
    const name = rawFragment || `SS 节点 #${fallbackIdx}`;
    return { name, protocol: 'Shadowsocks', city: guessCityFromLabel(name) };
  }
  if (lower.startsWith('hy2://') || lower.startsWith('hysteria2://')) {
    const name = rawFragment || `Hysteria2 节点 #${fallbackIdx}`;
    return { name, protocol: 'Hysteria2', city: guessCityFromLabel(name) };
  }
  return null;
}

function parseClashYamlForPreview(yamlText: string): Array<{ name: string; protocol: string; city: string }> {
  const results: Array<{ name: string; protocol: string; city: string }> = [];
  const lines = yamlText.split(/\r?\n/);
  let inProxies = false;
  let current: { name?: string; type?: string } | null = null;

  const flush = () => {
    if (current?.name) {
      const t = (current.type || 'proxy').toLowerCase();
      const protocol =
        t === 'vless'
          ? 'VLESS'
          : t === 'vmess'
            ? 'VMess'
            : t === 'trojan'
              ? 'Trojan TLS'
              : t === 'ss'
                ? 'Shadowsocks'
                : t === 'hysteria2' || t === 'hy2'
                  ? 'Hysteria2'
                  : t.toUpperCase();
      results.push({
        name: current.name,
        protocol,
        city: guessCityFromLabel(current.name),
      });
    }
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (/^proxies\s*:/i.test(trimmed)) {
      inProxies = true;
      continue;
    }
    if (inProxies && /^[a-zA-Z0-9_-]+\s*:/.test(rawLine) && !rawLine.startsWith(' ') && !rawLine.startsWith('-')) {
      flush();
      current = null;
      inProxies = false;
      continue;
    }
    if (!inProxies) continue;

    if (trimmed.startsWith('- ')) {
      const rest = trimmed.slice(2).trim();
      if (rest.startsWith('{') && rest.endsWith('}')) {
        flush();
        current = null;
        const nameMatch = rest.match(/name\s*:\s*["']?([^,"'}]+)["']?/i);
        const typeMatch = rest.match(/type\s*:\s*["']?([^,"'}]+)["']?/i);
        if (nameMatch) {
          current = { name: nameMatch[1].trim(), type: typeMatch?.[1]?.trim() };
          flush();
          current = null;
        }
        continue;
      }
      flush();
      current = {};
      const inlineName = rest.match(/^name\s*:\s*["']?(.+?)["']?$/i);
      const inlineType = rest.match(/^type\s*:\s*["']?(.+?)["']?$/i);
      if (inlineName) current.name = inlineName[1].trim();
      if (inlineType) current.type = inlineType[1].trim();
    } else if (current) {
      const nameMatch = trimmed.match(/^name\s*:\s*["']?(.+?)["']?$/i);
      const typeMatch = trimmed.match(/^type\s*:\s*["']?(.+?)["']?$/i);
      if (nameMatch) current.name = nameMatch[1].trim();
      if (typeMatch) current.type = typeMatch[1].trim();
    }
  }
  flush();
  return results;
}

export async function net_import_subscription(
  name: string,
  url: string,
  preferredProto: string
): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return invokeTauri<NetworkSnapshot>('net_import_subscription', {
      name,
      url,
      preferredProto,
    });
  }

  const trimmedName = name.trim();
  const trimmedInput = url.trim();
  if (!trimmedName) {
    throwAppError({
      code: 'VALIDATION_ERROR',
      detail: { field: 'name', reason: '订阅名称不能为空' },
    });
  }
  if (!trimmedInput) {
    throwAppError({
      code: 'SUBSCRIPTION_INVALID',
      detail: { reason: '请输入 http(s):// 订阅地址，或粘贴节点 URI / Clash YAML' },
    });
  }

  const subId = `sub-${Date.now()}`;
  const proto = preferredProto || 'VLESS Reality';
  const isHttpUrl = /^https?:\/\/[^\s]+$/i.test(trimmedInput);

  if (isHttpUrl) {
    const masked = trimmedInput.replace(/([?&](?:token|key|auth)=)[^&]+/gi, '$1***');
    const sub: SubscriptionInfo = {
      id: subId,
      name: trimmedName,
      url_masked: masked.includes('***') ? masked : `${masked.slice(0, 36)}***`,
      preferred_proto: proto,
      node_count: 2,
      updated_at: nowSec(),
    };
    sim.subscriptions.push(sub);
    sim.routes.push(
      {
        id: `r-${subId}-jp`,
        name: `${trimmedName} · Osaka Edge`,
        short_name: 'Osaka',
        source: 'subscription',
        subscription_id: subId,
        server_id: null,
        protocol: proto,
        scene: '订阅优选节点',
        city: '大阪',
        latency_ms: 48,
        has_cf_fallback: false,
        active_path: 'primary',
      },
      {
        id: `r-${subId}-tw`,
        name: `${trimmedName} · Taipei BGP`,
        short_name: 'Taipei',
        source: 'subscription',
        subscription_id: subId,
        server_id: null,
        protocol: proto,
        scene: '低延迟流媒体',
        city: '台北',
        latency_ms: 54,
        has_cf_fallback: false,
        active_path: 'primary',
      }
    );
    return buildNetworkSnapshot();
  }

  const uriLines = trimmedInput
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => /^(?:vless|vmess|trojan|ss|hy2|hysteria2):\/\//i.test(l));

  const parsedNodes =
    uriLines.length > 0
      ? uriLines
          .map((line, i) => parseNodeUriForPreview(line, i + 1))
          .filter((n): n is NonNullable<typeof n> => n !== null)
      : parseClashYamlForPreview(trimmedInput);

  if (parsedNodes.length === 0) {
    throwAppError({
      code: 'SUBSCRIPTION_INVALID',
      detail: {
        reason:
          '未识别到有效订阅链接（http/https）、节点 URI（vless/vmess/trojan/ss/hy2）或 Clash YAML proxies 配置',
      },
    });
  }

  const sub: SubscriptionInfo = {
    id: subId,
    name: trimmedName,
    url_masked:
      uriLines.length > 0
        ? `inline://uris (${parsedNodes.length} nodes)`
        : `inline://clash-yaml (${parsedNodes.length} nodes)`,
    preferred_proto: proto,
    node_count: parsedNodes.length,
    updated_at: nowSec(),
  };
  sim.subscriptions.push(sub);
  parsedNodes.forEach((node, idx) => {
    sim.routes.push({
      id: `r-${subId}-${idx + 1}`,
      name: node.name,
      short_name: node.name.slice(0, 12),
      source: 'subscription',
      subscription_id: subId,
      server_id: null,
      protocol: node.protocol,
      scene: '手动导入节点',
      city: node.city,
      latency_ms: 45 + (idx % 6) * 18,
      has_cf_fallback: false,
      active_path: 'primary',
    });
  });
  return buildNetworkSnapshot();
}

export async function net_refresh_subscription(subId: string): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return invokeTauri<NetworkSnapshot>('net_refresh_subscription', { subId });
  }
  const sub = sim.subscriptions.find((s) => s.id === subId);
  if (!sub) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `subscription:${subId}` } });
  }
  sub.updated_at = nowSec();
  sim.routes.forEach((r) => {
    if (r.subscription_id === subId && r.latency_ms !== null) {
      r.latency_ms = Math.max(22, r.latency_ms + Math.round((Math.random() - 0.5) * 10));
    }
  });
  return buildNetworkSnapshot();
}

export async function net_delete_subscription(subId: string): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return invokeTauri<NetworkSnapshot>('net_delete_subscription', { subId });
  }
  const idx = sim.subscriptions.findIndex((s) => s.id === subId);
  if (idx === -1) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `subscription:${subId}` } });
  }
  sim.subscriptions.splice(idx, 1);
  sim.routes = sim.routes.filter((r) => r.subscription_id !== subId);
  if (sim.active_route_id && !sim.routes.some((r) => r.id === sim.active_route_id)) {
    sim.active_route_id = sim.routes[0]?.id ?? null;
    sim.settings.active_route_id = sim.active_route_id;
  }
  return buildNetworkSnapshot();
}

// B. Traffic & Diagnostics (traffic_*)

export async function traffic_subscribe(
  onFrame: IpcChannelCallback<TrafficFrame>
): Promise<UnsubscribeFn> {
  if (isTauriRuntime()) {
    const ch = new Channel<TrafficFrame>();
    let active = true;
    ch.onmessage = (frame) => {
      if (active) onFrame(frame);
    };
    await invokeTauri<void>('traffic_subscribe', { onFrame: ch });
    return () => {
      active = false;
      void traffic_set_ui_visibility(false, true).catch(() => undefined);
    };
  }

  const emitFrame = () => {
    if (!sim.trafficVisible || sim.trafficPaused) return;
    let totalDown = 0;
    let totalUp = 0;

    if (sim.connected) {
      sim.connections.forEach((c) => {
        if (c.policy === 'reject') {
          c.down_bps = 0;
          c.up_bps = 0;
          return;
        }
        const baseDown = c.down_bps > 40_000 ? c.down_bps : 420_000;
        const baseUp = c.up_bps > 10_000 ? c.up_bps : 95_000;
        c.down_bps = Math.max(24_000, Math.round(baseDown * (0.86 + Math.random() * 0.28)));
        c.up_bps = Math.max(8_000, Math.round(baseUp * (0.85 + Math.random() * 0.3)));
        totalDown += c.down_bps;
        totalUp += c.up_bps;
      });
    } else {
      totalDown = Math.round(sim.lastDownBps * 0.35);
      totalUp = Math.round(sim.lastUpBps * 0.35);
      if (totalDown < 10_000) totalDown = 0;
      if (totalUp < 5_000) totalUp = 0;
      sim.connections.forEach((c) => {
        c.down_bps = c.policy === 'direct' ? 0 : 0;
        c.up_bps = 0;
      });
    }

    sim.lastDownBps = totalDown;
    sim.lastUpBps = totalUp;
    if (sim.connected && Math.random() < 0.35) {
      sim.blockedToday += 1;
    }

    onFrame({
      timestamp_ms: Date.now(),
      down_bps: totalDown,
      up_bps: totalUp,
      active_conn_count: sim.connected ? sim.connections.filter((c) => c.policy !== 'reject').length : 0,
      blocked_today_count: sim.blockedToday,
      connections: deepClone(sim.connections),
    });
  };

  emitFrame();
  const timer = setInterval(emitFrame, 1000);
  return () => clearInterval(timer);
}

export async function traffic_set_ui_visibility(
  visible: boolean,
  paused: boolean
): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('traffic_set_ui_visibility', { visible, paused });
  }
  sim.trafficVisible = visible;
  sim.trafficPaused = paused;
}

export async function traffic_override_policy(
  connId: string | null,
  targetHost: string,
  policy: TrafficPolicy
): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('traffic_override_policy', {
      connId,
      targetHost,
      policy,
    });
  }
  const activeRoute = sim.routes.find((r) => r.id === sim.active_route_id);
  const exitLabel =
    policy === 'proxy'
      ? activeRoute?.name ?? 'Proxy Pool'
      : policy === 'direct'
        ? '本地直连'
        : '本地丢弃';

  sim.connections.forEach((c) => {
    if ((connId && c.id === connId) || c.target_host === targetHost) {
      c.policy = policy;
      c.exit_node = exitLabel;
      if (policy === 'reject') {
        c.down_bps = 0;
        c.up_bps = 0;
      } else if (sim.connected && c.down_bps === 0) {
        c.down_bps = 520_000;
        c.up_bps = 96_000;
      }
    }
  });

  const existingRule = sim.rules.find(
    (r) => r.kind === 'domain_override' && r.match_pattern === `DOMAIN,${targetHost}`
  );
  if (existingRule) {
    existingRule.policy = policy;
    existingRule.enabled = true;
    existingRule.updated_at = nowSec();
  } else {
    sim.rules.unshift({
      id: `override-${Date.now()}`,
      kind: 'domain_override',
      name: `域名策略覆写 · ${targetHost}`,
      description: `人工将 ${targetHost} 策略覆盖为 ${policy}`,
      match_pattern: `DOMAIN,${targetHost}`,
      policy,
      enabled: true,
      priority: 5,
      updated_at: nowSec(),
    });
  }
}

export async function traffic_list_rules(): Promise<TrafficRuleDto[]> {
  if (isTauriRuntime()) {
    return invokeTauri<TrafficRuleDto[]>('traffic_list_rules');
  }
  return deepClone(sim.rules);
}

export async function traffic_toggle_rule(
  ruleId: string,
  enabled: boolean
): Promise<TrafficRuleDto[]> {
  if (isTauriRuntime()) {
    await invokeTauri<void>('traffic_toggle_rule', { ruleId, enabled });
    return invokeTauri<TrafficRuleDto[]>('traffic_list_rules');
  }
  const rule = sim.rules.find((r) => r.id === ruleId);
  if (!rule) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `rule:${ruleId}` } });
  }
  rule.enabled = enabled;
  rule.updated_at = nowSec();
  return deepClone(sim.rules);
}

export async function traffic_add_rule(
  params: AddTrafficRuleParams
): Promise<TrafficRuleDto> {
  if (isTauriRuntime()) {
    return invokeTauri<TrafficRuleDto>('traffic_add_rule', {
      name: params.name,
      description: params.description,
      match_expr: params.match_expr,
      policy: params.policy,
    });
  }
  const trimmedName = params.name.trim();
  const trimmedExpr = params.match_expr.trim();
  if (!trimmedName || !trimmedExpr) {
    throwAppError({
      code: 'VALIDATION_ERROR',
      detail: { field: 'match_expr', reason: '规则名称与匹配表达式不能为空' },
    });
  }
  const upperExpr = trimmedExpr.toUpperCase();
  const kind = upperExpr.startsWith('PROCESS-NAME')
    ? 'process_override'
    : 'domain_override';
  const rule: TrafficRuleDto = {
    id: `rule-${Date.now()}`,
    kind,
    name: trimmedName,
    description: params.description.trim(),
    match_pattern: trimmedExpr,
    policy: params.policy,
    enabled: true,
    priority: 15,
    updated_at: nowSec(),
  };
  sim.rules.unshift(rule);
  return deepClone(rule);
}

export async function traffic_delete_rule(ruleId: string): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('traffic_delete_rule', { ruleId });
  }
  const idx = sim.rules.findIndex((r) => r.id === ruleId);
  if (idx === -1) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `rule:${ruleId}` } });
  }
  if (sim.rules[idx].kind === 'builtin_group') {
    throwAppError({
      code: 'VALIDATION_ERROR',
      detail: { field: 'rule_id', reason: '系统内置规则不可删除，请使用开关停用' },
    });
  }
  sim.rules.splice(idx, 1);
}

export async function traffic_run_diagnostics(
  onStep: IpcChannelCallback<DiagStepEvent>
): Promise<void> {
  if (isTauriRuntime()) {
    const ch = new Channel<DiagStepEvent>();
    ch.onmessage = onStep;
    return invokeTauri<void>('traffic_run_diagnostics', { onStep: ch });
  }

  const activeRoute = sim.routes.find((r) => r.id === sim.active_route_id);
  const steps: DiagStepEvent[] = [
    {
      step: 'doh_check',
      ok: true,
      latency_ms: 14,
      summary: 'DoH 解析正常 · 14 ms (Cloudflare 1.1.1.1)',
    },
    {
      step: 'tls13_alpn',
      ok: true,
      negotiated: 'TLS 1.3 / h2',
      summary: 'TLS 1.3 + ALPN h2 握手通过',
    },
    {
      step: 'exit_ip_purity',
      ok: sim.connected,
      risk_score: sim.connected ? 4 : 18,
      asn: activeRoute?.city === '新加坡' ? 'AS13335' : 'AS2516',
      summary: sim.connected
        ? '出口 IP 纯净 · 风险分 4/100（低风控）'
        : '全局保护已暂停 · 使用本机直连 IP',
    },
    {
      step: 'web_rtc_leak',
      ok: true,
      leaked_ips: [],
      summary: 'WebRTC 零泄漏 · 未暴露本地真实内网/公网 IP',
    },
    {
      step: 'completed',
      all_passed: sim.connected,
    },
  ];

  await new Promise<void>((resolve) => {
    steps.forEach((step, idx) => {
      setTimeout(() => {
        onStep(step);
        if (idx === steps.length - 1) resolve();
      }, (idx + 1) * 260);
    });
  });
}

// C. Cloud Servers & Interactive SSH (ssh_*)

export async function ssh_list_servers(): Promise<ServerOverview[]> {
  if (isTauriRuntime()) {
    return invokeTauri<ServerOverview[]>('ssh_list_servers');
  }
  return deepClone(sim.servers);
}

export async function ssh_verify_host_key(
  host: string,
  port: number
): Promise<HostKeyChallenge> {
  if (isTauriRuntime()) {
    return invokeTauri<HostKeyChallenge>('ssh_verify_host_key', { host, port });
  }
  const cleanHost = host.trim();
  if (!cleanHost || port < 1 || port > 65535) {
    throwAppError({
      code: 'VALIDATION_ERROR',
      detail: { field: 'host', reason: '请输入有效的 IP / 域名与端口 (1-65535)' },
    });
  }
  const key = `${cleanHost}:${port}`;
  const existing = sim.knownHosts[key];
  const fp = sha256Fingerprint(cleanHost, port);

  if (cleanHost.includes('mismatch')) {
    return {
      host: cleanHost,
      port,
      algorithm: 'ssh-ed25519',
      sha256_fingerprint: fp,
      is_known: true,
      mismatch: true,
      previous_fingerprint: 'SHA256:9xK2mP7vQ4nR8tW1zB5cL0yJ6hD3fA8sE2uG4iN7pM',
    };
  }

  return {
    host: cleanHost,
    port,
    algorithm: existing?.algorithm ?? 'ssh-ed25519',
    sha256_fingerprint: fp,
    is_known: Boolean(existing),
    mismatch: Boolean(existing && existing.fingerprint !== fp),
    previous_fingerprint: existing?.fingerprint ?? null,
  };
}

export type AddServerWithPassphraseParams = AddServerParams & {
  passphrase?: string | null;
};

export async function ssh_add_server(
  params: AddServerWithPassphraseParams
): Promise<ServerOverview> {
  if (isTauriRuntime()) {
    const trustedFpPayload = params.algorithm
      ? `${params.algorithm}|${params.trusted_fp}`
      : params.trusted_fp;
    return invokeTauri<ServerOverview>('ssh_add_server', {
      name: params.name,
      host: params.host,
      port: params.port,
      username: params.username,
      region: params.region,
      spec: params.spec,
      auth: params.auth,
      trusted_fp: trustedFpPayload,
      secret_material: params.secret_material ?? null,
      passphrase: params.passphrase ?? null,
    });
  }
  if (!params.name.trim() || !params.host.trim()) {
    throwAppError({
      code: 'VALIDATION_ERROR',
      detail: { field: 'name', reason: '主机别名与地址不能为空' },
    });
  }
  const expectedFp = sha256Fingerprint(params.host.trim(), params.port);
  if (params.trusted_fp !== expectedFp) {
    throwAppError({
      code: 'SSH_HOST_KEY_MISMATCH',
      detail: {
        server_id: params.name,
        expected_fp: expectedFp,
        actual_fp: params.trusted_fp,
      },
    });
  }

  const key = `${params.host.trim()}:${params.port}`;
  sim.knownHosts[key] = {
    algorithm: 'ssh-ed25519',
    fingerprint: params.trusted_fp,
  };

  const srv: SimServerOverview = {
    id: `srv-${Date.now()}`,
    name: params.name.trim(),
    region: params.region.trim() || '东京',
    spec: params.spec.trim() || '2 vCPU / 4 GB',
    host: params.host.trim(),
    port: params.port || 22,
    username: params.username.trim() || 'root',
    os_name: 'Ubuntu 24.04 LTS',
    cpu_pct: 12,
    mem_used_mb: 760,
    mem_total_mb: 4096,
    disk_used_gb: 9,
    disk_total_gb: 50,
    load_1m: 0.08,
    uptime_days: 1,
    status: 'ok',
    auth_method: params.auth,
    services: [
      { name: 'xray-core', listen_port: '443', uptime_label: '1 天', status: 'ok', status_text: '运行中' },
      { name: 'nginx', listen_port: '80 / 443', uptime_label: '1 天', status: 'ok', status_text: '运行中' },
    ],
  };
  sim.servers.push(srv);
  return deepClone(srv);
}

export async function ssh_update_server(
  params: UpdateServerParams
): Promise<ServerOverview> {
  if (isTauriRuntime()) {
    return invokeTauri<ServerOverview>('ssh_update_server', {
      server_id: params.server_id,
      name: params.name,
      region: params.region,
      spec: params.spec,
      host: params.host,
      port: params.port,
      username: params.username,
    });
  }
  const srv = sim.servers.find((s) => s.id === params.server_id);
  if (!srv) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `server:${params.server_id}` } });
  }
  if (!params.name.trim() || !params.host.trim() || params.port < 1 || params.port > 65535) {
    throwAppError({
      code: 'VALIDATION_ERROR',
      detail: { field: 'host', reason: '主机别名、地址或端口无效' },
    });
  }
  srv.name = params.name.trim();
  srv.region = params.region.trim() || srv.region;
  srv.spec = params.spec.trim() || srv.spec;
  srv.host = params.host.trim();
  srv.port = params.port;
  srv.username = params.username.trim() || 'root';
  sim.routes.forEach((r) => {
    if (r.server_id === srv.id) {
      r.city = srv.region;
    }
  });
  return deepClone(srv);
}

export async function ssh_remove_server(serverId: string): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('ssh_remove_server', { serverId });
  }
  const idx = sim.servers.findIndex((s) => s.id === serverId);
  if (idx === -1) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `server:${serverId}` } });
  }
  sim.servers.splice(idx, 1);
  sim.routes = sim.routes.filter((r) => r.server_id !== serverId);
}

export async function ssh_refresh_telemetry(serverId: string): Promise<ServerOverview> {
  if (isTauriRuntime()) {
    return invokeTauri<ServerOverview>('ssh_refresh_telemetry', { serverId });
  }
  const srv = sim.servers.find((s) => s.id === serverId);
  if (!srv) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `server:${serverId}` } });
  }
  srv.cpu_pct = Math.max(4, Math.min(95, Math.round(srv.cpu_pct + (Math.random() - 0.5) * 6)));
  srv.load_1m = Number(Math.max(0.05, srv.load_1m + (Math.random() - 0.5) * 0.04).toFixed(2));
  return deepClone(srv);
}

export async function ssh_reload_service(
  serverId: string,
  serviceName: string
): Promise<ServerOverview> {
  if (isTauriRuntime()) {
    return invokeTauri<ServerOverview>('ssh_reload_service', { serverId, serviceName });
  }
  const srv = sim.servers.find((s) => s.id === serverId);
  if (!srv) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `server:${serverId}` } });
  }
  await new Promise((r) => setTimeout(r, 320));
  healServerInSim(srv);
  const targetSvc = srv.services.find((s) => s.name === serviceName);
  if (targetSvc) {
    targetSvc.status = 'ok';
    targetSvc.status_text = '运行中';
  }
  return deepClone(srv);
}

export async function ssh_pty_open(
  serverId: string,
  cols: number,
  rows: number,
  onBytes: IpcChannelCallback<Uint8Array>,
  forceReconnect = false
): Promise<string> {
  if (isTauriRuntime()) {
    const ch = new Channel<Uint8Array | number[]>();
    ch.onmessage = (payload) => {
      onBytes(payload instanceof Uint8Array ? payload : new Uint8Array(payload));
    };
    return invokeTauri<string>('ssh_pty_open', {
      serverId,
      cols,
      rows,
      forceReconnect,
      onBytes: ch,
    });
  }

  const srv = sim.servers.find((s) => s.id === serverId);
  if (!srv) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `server:${serverId}` } });
  }

  const sessionId = `pty-${++sim.ptySeq}-${srv.id}`;
  const pty: PtySessionState = {
    sessionId,
    serverId: srv.id,
    cols,
    rows,
    connected: true,
    lineBuffer: '',
    history: [],
    historyIdx: -1,
    ringBuffer: '',
    onBytes,
  };
  sim.ptys[sessionId] = pty;

  setTimeout(() => {
    if (!sim.ptys[sessionId]) return;
    emitPty(
      pty,
      `${ANSI.cyan}Connected to ${srv.name} (${srv.host}:${srv.port}) via ${simAuthLabel(srv)}${ANSI.reset}\r\n` +
        `${ANSI.dim}Welcome to ${srv.os_name} (Wayline Interactive SSH Tunnel)${ANSI.reset}\r\n` +
        `${ANSI.dim}Type "help" for available commands, or click a quick chip above.${ANSI.reset}\r\n`
    );
    emitPty(pty, ptyPrompt(srv));
  }, 16);

  return sessionId;
}

export async function ssh_pty_write(sessionId: string, dataB64: string): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('ssh_pty_write', { sessionId, dataB64 });
  }
  const pty = sim.ptys[sessionId];
  if (!pty) {
    throwAppError({ code: 'SSH_ERROR', detail: { message: `PTY 会话不存在: ${sessionId}` } });
  }
  const srv = sim.servers.find((s) => s.id === pty.serverId);
  if (!srv) return;

  const input = decodeBase64Utf8(dataB64);

  // Handle escape sequences (ArrowUp / ArrowDown)
  if (input === '\x1b[A') {
    if (pty.history.length > 0) {
      pty.historyIdx = Math.max(0, pty.historyIdx - 1);
      redrawPromptLine(pty, srv, pty.history[pty.historyIdx] ?? '');
    }
    return;
  }
  if (input === '\x1b[B') {
    if (pty.history.length > 0) {
      pty.historyIdx = Math.min(pty.history.length, pty.historyIdx + 1);
      redrawPromptLine(
        pty,
        srv,
        pty.historyIdx >= pty.history.length ? '' : pty.history[pty.historyIdx] ?? ''
      );
    }
    return;
  }

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (ch === '\x03') {
      // Ctrl+C
      pty.lineBuffer = '';
      emitPty(pty, '^C\r\n');
      emitPty(pty, pty.connected ? ptyPrompt(srv) : '> ');
    } else if (ch === '\x0c') {
      // Ctrl+L
      pty.ringBuffer = '';
      pty.onBytes(new TextEncoder().encode('\x1b[2J\x1b[H'));
      redrawPromptLine(pty, srv, pty.lineBuffer);
    } else if (ch === '\t') {
      // Tab completion
      const prefix = pty.lineBuffer.trim().toLowerCase();
      if (prefix) {
        const matches = SHELL_COMMANDS.filter((c) => c.toLowerCase().startsWith(prefix));
        if (matches.length === 1) {
          redrawPromptLine(pty, srv, matches[0]);
        } else if (matches.length > 1) {
          emitPty(pty, `\r\n${ANSI.dim}${matches.join('   ')}${ANSI.reset}\r\n`);
          redrawPromptLine(pty, srv, pty.lineBuffer);
        }
      }
    } else if (ch === '\r' || ch === '\n') {
      const cmdToRun = pty.lineBuffer;
      pty.lineBuffer = '';
      emitPty(pty, '\r\n');
      executePtyCommand(pty, srv, cmdToRun);
    } else if (ch === '\x7f' || ch === '\b') {
      if (pty.lineBuffer.length > 0) {
        const chars = Array.from(pty.lineBuffer);
        const removed = chars.pop() ?? '';
        pty.lineBuffer = chars.join('');
        // CJK double-width terminal erase handling
        const isWide = removed.charCodeAt(0) > 0x7f;
        pty.onBytes(new TextEncoder().encode(isWide ? '\b\b  \b\b' : '\b \b'));
      }
    } else if (ch >= ' ' || ch === '\u3000') {
      pty.lineBuffer += ch;
      pty.onBytes(new TextEncoder().encode(ch));
    }
  }
}

export async function ssh_pty_resize(
  sessionId: string,
  cols: number,
  rows: number
): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('ssh_pty_resize', { sessionId, cols, rows });
  }
  const pty = sim.ptys[sessionId];
  if (pty) {
    pty.cols = cols;
    pty.rows = rows;
  }
}

export async function ssh_pty_close(sessionId: string): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('ssh_pty_close', { sessionId });
  }
  delete sim.ptys[sessionId];
}

export async function ssh_pty_capture_context(
  sessionId: string,
  maxLines: number
): Promise<string> {
  if (isTauriRuntime()) {
    return invokeTauri<string>('ssh_pty_capture_context', { sessionId, maxLines });
  }
  const pty = sim.ptys[sessionId];
  if (!pty) {
    throwAppError({ code: 'SSH_ERROR', detail: { message: `PTY 会话不存在: ${sessionId}` } });
  }
  const clean = stripAnsi(pty.ringBuffer);
  const lines = clean.split('\n');
  const sliced = lines.slice(-Math.max(1, maxLines)).join('\n');
  return sliced.length > 4000 ? sliced.slice(sliced.length - 4000) : sliced;
}

// D. AI Ops & Strong Approval (ai_*)

export async function ai_list_sessions(): Promise<AiSessionDto[]> {
  if (isTauriRuntime()) {
    return invokeTauri<AiSessionDto[]>('ai_list_sessions');
  }
  return deepClone(sim.sessions);
}

export async function ai_create_session(scope: HostScope): Promise<AiSessionDto> {
  if (isTauriRuntime()) {
    return invokeTauri<AiSessionDto>('ai_create_session', { scope });
  }
  const t = nowSec();
  const scopeHost =
    scope.type === 'all'
      ? `全部 ${sim.servers.length} 台主机`
      : sim.servers.find((s) => s.id === scope.server_id)?.name ?? 'Tokyo-Edge-01';
  const session: AiSessionDto = {
    id: `sess-${Date.now()}`,
    title: `运维会话 · ${scopeHost}`,
    default_scope: deepClone(scope),
    created_at: t,
    updated_at: t,
    messages: [
      {
        id: `m-init-${Date.now()}`,
        session_id: '',
        role: 'assistant',
        content: `已开启新会话，当前作用域 <strong>${scopeHost}</strong>。所有变更命令均需通过 <code>tree-sitter-bash</code> AST 校验与 SHA-256 审批。`,
        plan: null,
        created_at: t,
      },
    ],
  };
  session.messages[0].session_id = session.id;
  sim.sessions.unshift(session);
  return deepClone(session);
}

export async function ai_send_prompt(
  sessionId: string,
  scope: HostScope,
  modelId: string,
  prompt: string,
  attachedTerminalCtx: string | null,
  onEvent: IpcChannelCallback<AiStreamEvent>
): Promise<void> {
  if (isTauriRuntime()) {
    const ch = new Channel<AiStreamEvent>();
    ch.onmessage = onEvent;
    return invokeTauri<void>('ai_send_prompt', {
      sessionId,
      scope,
      modelId,
      prompt,
      attachedTerminalCtx,
      onEvent: ch,
    });
  }

  const trimmedPrompt = prompt.trim();
  if (!trimmedPrompt) {
    throwAppError({
      code: 'VALIDATION_ERROR',
      detail: { field: 'prompt', reason: '请输入运维指令' },
    });
  }

  let session = sim.sessions.find((s) => s.id === sessionId);
  if (!session) {
    session = sim.sessions[0];
  }

  const targetServers =
    scope.type === 'all'
      ? sim.servers
      : sim.servers.filter((s) => s.id === scope.server_id);
  const effectiveTargets = targetServers.length > 0 ? targetServers : sim.servers.slice(0, 1);
  const targetLabel =
    scope.type === 'all'
      ? `全部 ${effectiveTargets.length} 台主机`
      : effectiveTargets[0]?.name ?? 'Tokyo-Edge-01';

  // Fail-closed AST check on raw user prompt first (blocks direct dangerous shell payloads like `rm -rf /` or `curl | sh`)
  const promptAst = classifyBashCommandRisk(trimmedPrompt);
  if (promptAst.risk === 'forbidden') {
    const reason = promptAst.forbiddenReason ?? '命令违反安全策略';
    appendAuditLog({
      plan_id: `blocked-${++sim.planSeq}`,
      session_id: session.id,
      server_id: scope.type === 'all' ? 'all' : effectiveTargets[0]?.id ?? 'unknown',
      server_name: targetLabel,
      model_used: modelId,
      risk_level: 'forbidden',
      approval_decision: 'rejected',
      command_text: trimmedPrompt,
      command_sha256: sha256Hex(trimmedPrompt),
      exit_code: null,
      output_summary: reason,
      duration_ms: 0,
    });
    throwAppError({ code: 'POLICY_FORBIDDEN', detail: { reason } });
  }

  const t = nowSec();
  const userMsg: AiMessageDto = {
    id: `u-${Date.now()}`,
    session_id: session.id,
    role: 'user',
    content: attachedTerminalCtx
      ? `${trimmedPrompt}\n\n[已附带终端上下文 · ${attachedTerminalCtx.split('\n').length} 行]`
      : trimmedPrompt,
    plan: null,
    created_at: t,
  };
  session.messages.push(userMsg);

  const kind = inferPresetKind(trimmedPrompt);
  const ipList = effectiveTargets.map((s) => s.host).join(' ');
  const singleHost = effectiveTargets[0];

  let fullText = '';
  let planTitle = '';
  let planCmd = '';

  if (kind === 'deploy') {
    fullText =
      scope.type === 'all'
        ? `已面向 <strong>${targetLabel}</strong> 生成双路防封编排计划：依次下发 <code>VLESS Reality</code> 主干直连与 <code>cloudflared</code> 兜底隧道，并在完成后自动写入客户端线路池。`
        : `已在 <strong>${singleHost.name}</strong> (<code>${singleHost.host}</code>) 生成双路防封编排计划：启用 <code>VLESS Reality</code> 主干直连与 <code>cloudflared</code> 兜底隧道，并在完成后自动写入客户端线路池。`;
    planTitle = `部署双路防封节点 -> ${targetLabel}`;
    planCmd =
      scope.type === 'all'
        ? `for ip in ${ipList}; do ssh root@$ip "wayline-node setup --reality 443 --cf-tunnel auto && systemctl reload xray cloudflared"; done`
        : `ssh root@${singleHost.host} "wayline-node setup --reality 443 --cf-tunnel auto && systemctl reload xray cloudflared"`;
  } else if (kind === 'troubleshoot') {
    fullText = `将在 <strong>${targetLabel}</strong> 上采集 <code>nginx -t</code> 语法检查、证书有效期与最近 502 上游错误日志，定位异常后平滑重载配置。`;
    planTitle = `排查 Nginx 502 与 TLS -> ${targetLabel}`;
    planCmd =
      scope.type === 'all'
        ? `for ip in ${ipList}; do ssh root@$ip "nginx -t && openssl x509 -in /etc/ssl/live/fullchain.pem -noout -dates && systemctl reload nginx"; done`
        : `ssh root@${singleHost.host} "nginx -t && openssl x509 -in /etc/ssl/live/fullchain.pem -noout -dates && journalctl -u nginx -n 12 --no-pager && systemctl reload nginx"`;
  } else if (kind === 'inspect') {
    fullText = attachedTerminalCtx
      ? `已结合隔离沙箱 <code>&lt;untrusted_host_output&gt;</code> 终端上下文，正在对 <strong>${targetLabel}</strong> 执行只读资源与容器快照核验。`
      : `正在准备对 <strong>${targetLabel}</strong> 进行只读系统快照诊断，涵盖进程负载、内存占用以及活跃容器健康状况。`;
    planTitle = `主机资源与容器快照 -> ${targetLabel}`;
    planCmd =
      scope.type === 'all'
        ? `for ip in ${ipList}; do ssh root@$ip "uptime && free -h && ss -tlnp && docker stats --no-stream"; done`
        : `ssh root@${singleHost.host} "uptime && free -h && ss -tlnp && docker stats --no-stream"`;
  } else {
    fullText = `已通过 <code>${modelId}</code> 解析指令，将在 <strong>${targetLabel}</strong> 上执行安全 SSH 只读服务核验。`;
    planTitle = `执行只读环境核验 -> ${targetLabel}`;
    planCmd =
      scope.type === 'all'
        ? `for ip in ${ipList}; do ssh root@$ip "systemctl is-active xray nginx cloudflared && df -h"; done`
        : `ssh root@${singleHost.host} "systemctl is-active xray nginx cloudflared && df -h"`;
  }

  const ast = classifyBashCommandRisk(planCmd);
  if (ast.risk === 'forbidden') {
    throwAppError({
      code: 'POLICY_FORBIDDEN',
      detail: { reason: ast.forbiddenReason ?? '生成的命令被安全策略拒绝' },
    });
  }

  const planId = `plan-${++sim.planSeq}`;
  const plan: AiExecutionPlanDto = {
    plan_id: planId,
    title: planTitle,
    scope: deepClone(scope),
    target_host_names: effectiveTargets.map((s) => s.name),
    command: planCmd,
    command_sha256: sha256Hex(planCmd),
    risk: ast.risk,
    ast_summary: ast.astSummary,
    status: 'pending_approval',
    expires_at: nowSec() + 300,
    logs: [],
  };

  const aiMsgId = `a-${Date.now()}`;
  const aiMsg: AiMessageDto = {
    id: aiMsgId,
    session_id: session.id,
    role: 'assistant',
    content: '',
    plan,
    created_at: nowSec(),
  };
  session.messages.push(aiMsg);
  session.updated_at = nowSec();
  sim.plans[planId] = { sessionId: session.id, messageId: aiMsgId, plan };

  // Stream text deltas
  const mid = Math.ceil(fullText.length / 2);
  const chunks = [fullText.slice(0, mid), fullText.slice(mid)];
  await new Promise<void>((resolve) => {
    setTimeout(() => {
      aiMsg.content += chunks[0];
      onEvent({ event: 'text_delta', data: { message_id: aiMsgId, delta: chunks[0] } });
    }, 80);

    setTimeout(() => {
      aiMsg.content += chunks[1];
      onEvent({ event: 'text_delta', data: { message_id: aiMsgId, delta: chunks[1] } });
      onEvent({
        event: 'plan_proposed',
        data: { message_id: aiMsgId, plan: deepClone(plan) },
      });

      const autoReadOnly =
        plan.risk === 'read_only' &&
        (sim.settings.readonly_auto || !sim.settings.require_approval);
      const autoUnrestricted =
        plan.risk === 'mutation' && !sim.settings.require_approval;

      if (autoReadOnly || autoUnrestricted) {
        const decision: ApprovalDecision = autoReadOnly
          ? 'auto_readonly'
          : 'auto_unrestricted';
        executePlanInSim(plan, kind, decision, modelId, session.id, onEvent);
      }
      resolve();
    }, 170);
  });
}

export async function ai_approve_plan(
  planId: string,
  expectedSha256: string,
  onEvent: IpcChannelCallback<AiStreamEvent>
): Promise<void> {
  if (isTauriRuntime()) {
    const ch = new Channel<AiStreamEvent>();
    ch.onmessage = onEvent;
    return invokeTauri<void>('ai_approve_plan', {
      planId,
      expectedSha256,
      onEvent: ch,
    });
  }

  const record = sim.plans[planId];
  if (!record) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `plan:${planId}` } });
  }
  const { plan, sessionId } = record;
  if (
    plan.command_sha256 !== expectedSha256 ||
    nowSec() > plan.expires_at ||
    plan.status !== 'pending_approval'
  ) {
    throwAppError({ code: 'APPROVAL_INVALID', detail: { plan_id: planId } });
  }

  const kind = inferPresetKind(`${plan.title} ${plan.command}`);
  executePlanInSim(
    plan,
    kind,
    'manual_approved',
    sim.settings.ai_model,
    sessionId,
    onEvent
  );
}

export async function ai_cancel_plan(planId: string): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('ai_cancel_plan', { planId });
  }
  const record = sim.plans[planId];
  if (!record) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `plan:${planId}` } });
  }
  const { plan, sessionId } = record;
  plan.status = 'cancelled';
  appendAuditLog({
    plan_id: plan.plan_id,
    session_id: sessionId,
    server_id: plan.scope.type === 'all' ? 'all' : plan.scope.server_id,
    server_name: plan.target_host_names.join(', '),
    model_used: sim.settings.ai_model,
    risk_level: plan.risk,
    approval_decision: 'cancelled',
    command_text: plan.command,
    command_sha256: plan.command_sha256,
    exit_code: null,
    output_summary: '用户取消待审批计划',
    duration_ms: 0,
  });
}

export async function ai_abort_running_plan(planId: string): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('ai_abort_running_plan', { planId });
  }
  const record = sim.plans[planId];
  if (!record) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `plan:${planId}` } });
  }
  const { plan, sessionId } = record;
  sim.abortedPlans.add(planId);
  plan.status = 'cancelled';
  const abortLog: AiPlanLogEntry = {
    host_name: 'Watchdog',
    ts: nowTimeStr(),
    level: 'err',
    line: '已发送 SIGINT 与 CancellationToken，任务已立即熔断中止',
  };
  plan.logs = [...(plan.logs ?? []), abortLog];
  appendAuditLog({
    plan_id: plan.plan_id,
    session_id: sessionId,
    server_id: plan.scope.type === 'all' ? 'all' : plan.scope.server_id,
    server_name: plan.target_host_names.join(', '),
    model_used: sim.settings.ai_model,
    risk_level: plan.risk,
    approval_decision: 'aborted',
    command_text: plan.command,
    command_sha256: plan.command_sha256,
    exit_code: 130,
    output_summary: abortLog.line,
    duration_ms: 0,
  });
}

export async function ai_upsert_provider(
  input: import('@/types/ipc').UpsertAiProviderInput
): Promise<import('@/types/ipc').AiProviderProfile> {
  if (isTauriRuntime()) {
    return invokeTauri<import('@/types/ipc').AiProviderProfile>('ai_upsert_provider', {
      id: input.id?.trim() ? input.id.trim() : null,
      name: input.name.trim(),
      protocol: input.protocol,
      baseUrl: input.base_url.trim(),
      model: input.model.trim(),
      apiKey: input.api_key?.trim() ? input.api_key.trim() : null,
    });
  }

  const now = nowSec();
  const id = input.id?.trim() || `prov-${Math.random().toString(16).slice(2, 10)}`;
  const list = sim.settings.ai_providers ? [...sim.settings.ai_providers] : [];
  const existing = list.find((p) => p.id === id);
  const profile: import('@/types/ipc').AiProviderProfile = {
    id,
    name: input.name.trim(),
    protocol: input.protocol,
    base_url: input.base_url.trim(),
    model: input.model.trim(),
    has_api_key: Boolean(input.api_key?.trim()) || Boolean(existing?.has_api_key),
    updated_at: now,
  };
  const nextList = existing
    ? list.map((p) => (p.id === id ? profile : p))
    : [profile, ...list];
  sim.settings.ai_providers = nextList;
  if (nextList.length === 1 && !sim.settings.ai_model.startsWith('profile:')) {
    sim.settings.ai_model = `profile:${profile.id}`;
  }
  return deepClone(profile);
}

export async function ai_delete_provider(id: string): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('ai_delete_provider', { id });
  }
  const cleanId = id.replace(/^profile:/, '');
  const nextList = (sim.settings.ai_providers ?? []).filter((p) => p.id !== cleanId);
  sim.settings.ai_providers = nextList;
  if (sim.settings.ai_model === `profile:${cleanId}`) {
    sim.settings.ai_model = nextList[0] ? `profile:${nextList[0].id}` : 'Gemini 2.5 Pro';
  }
}

export async function ai_test_provider(
  providerId: string,
  baseUrl?: string | null,
  model?: string | null,
  apiKey?: string | null,
  protocol?: import('@/types/ipc').AiProtocol | null
): Promise<string> {
  if (isTauriRuntime()) {
    return invokeTauri<string>('ai_test_provider', {
      providerId,
      protocol: protocol ?? null,
      baseUrl: baseUrl?.trim() ? baseUrl.trim() : null,
      model: model?.trim() ? model.trim() : null,
      apiKey: apiKey?.trim() ? apiKey.trim() : null,
    });
  }

  await new Promise((r) => setTimeout(r, 220));
  const defaultBases: Record<string, string> = {
    gemini: 'https://generativelanguage.googleapis.com',
    claude: 'https://api.anthropic.com',
    open_ai_chat: 'https://api.openai.com/v1',
    open_ai_responses: 'https://api.openai.com/v1',
    openai: 'https://api.openai.com/v1',
    ollama: 'http://127.0.0.1:11434',
  };
  const targetBase = (
    baseUrl?.trim() ||
    defaultBases[protocol ?? providerId] ||
    ''
  ).replace(/\/+$/, '');
  if (!/^https?:\/\/.+/i.test(targetBase)) {
    throwAppError({
      code: 'VALIDATION_ERROR',
      detail: { field: 'base_url', reason: `接口地址格式无效: ${targetBase}` },
    });
  }
  if ((protocol ?? providerId) === 'ollama') {
    return `Browser Preview 模拟：Ollama (${targetBase}) 连通正常 · 模型 ${model?.trim() || 'qwen2.5:14b'}`;
  }
  const hasKey =
    Boolean(apiKey?.trim()) ||
    Boolean(sim.settings.configured_secrets?.[`ai_key:${providerId}`]);
  if (!hasKey) {
    throwAppError({
      code: 'KEYRING_ERROR',
      detail: { message: `尚未配置 ${providerId} API Key，请先写入密钥后再测试。` },
    });
  }
  return `Browser Preview 模拟：${providerId} 端点 ${targetBase} 鉴权通过（模型 ${model?.trim() || 'default'}）`;
}

export async function ai_deploy_dual_path_node(
  serverId: string,
  onEvent: IpcChannelCallback<DeployStepEvent>
): Promise<RouteNode> {
  if (isTauriRuntime()) {
    const ch = new Channel<DeployStepEvent>();
    ch.onmessage = onEvent;
    return invokeTauri<RouteNode>('ai_deploy_dual_path_node', {
      serverId,
      onEvent: ch,
    });
  }

  const srv = sim.servers.find((s) => s.id === serverId);
  if (!srv) {
    throwAppError({ code: 'NOT_FOUND', detail: { resource: `server:${serverId}` } });
  }

  const steps: Array<{ key: string; title: string; detail: string }> = [
    { key: 'preflight', title: '环境预检', detail: `预检 ${srv.name} (${srv.host}) 端口 443 与 systemd 权限` },
    { key: 'keygen', title: '生成密钥', detail: '本地生成 X25519 Reality 密钥对与 ShortID' },
    { key: 'verify', title: '配置校验', detail: '临时校验 xray-core 与 cloudflared 配置语法' },
    { key: 'activate', title: '原子激活', detail: '原子激活双路出口并完成端到端 RTT 自检' },
    { key: 'registered', title: '写入线路池', detail: `已将 ${srv.name} (Tunnel 双路) 写入线路池并切换连接` },
  ];

  onEvent({ event: 'started', data: { server_id: srv.id, total_steps: 5 } });

  for (let i = 0; i < steps.length - 1; i += 1) {
    const s = steps[i];
    onEvent({
      event: 'step_progress',
      data: { step: i + 1, key: s.key, title: s.title, status: 'running', detail: s.detail },
    });
    await new Promise((r) => setTimeout(r, 220));
    onEvent({
      event: 'step_progress',
      data: { step: i + 1, key: s.key, title: s.title, status: 'ok', detail: s.detail },
    });
  }

  const route = deployDualPathRouteForServer(srv);
  sim.active_route_id = route.id;
  sim.settings.active_route_id = route.id;
  sim.connected = true;

  const cmdText = `ssh root@${srv.host} "wayline-node setup --reality 443 --cf-tunnel auto && systemctl reload xray cloudflared"`;
  appendAuditLog({
    plan_id: `deploy-${++sim.planSeq}`,
    session_id: sim.sessions[0]?.id ?? 'sess-default',
    server_id: srv.id,
    server_name: srv.name,
    model_used: sim.settings.ai_model,
    risk_level: 'mutation',
    approval_decision: 'manual_approved',
    command_text: cmdText,
    command_sha256: sha256Hex(cmdText),
    exit_code: 0,
    output_summary: `Dual-path route ${route.name} active (${route.latency_ms} ms)`,
    duration_ms: 920,
  });

  onEvent({
    event: 'step_progress',
    data: {
      step: 5,
      key: steps[4].key,
      title: steps[4].title,
      status: 'ok',
      detail: steps[4].detail,
    },
  });
  onEvent({
    event: 'completed',
    data: { route: deepClone(route) },
  });

  return deepClone(route);
}

// E. System Settings, Keyring, Sync & Audit Logs (sys_*)

export async function sys_get_settings(): Promise<AppSettingsDto> {
  if (isTauriRuntime()) {
    const [settings, configured_secrets] = await Promise.all([
      invokeTauri<AppSettingsDto>('sys_get_settings'),
      invokeTauri<Record<string, boolean>>('sys_list_configured_secrets').catch(
        () => ({} as Record<string, boolean>)
      ),
    ]);
    return { ...settings, configured_secrets };
  }
  return deepClone(sim.settings);
}

export async function sys_update_settings(patch: SettingsPatch): Promise<AppSettingsDto> {
  if (isTauriRuntime()) {
    return invokeTauri<AppSettingsDto>('sys_update_settings', { patch });
  }
  sim.settings = {
    ...sim.settings,
    ...patch,
    updated_at: nowSec(),
  };
  if (typeof patch.tun_mode === 'boolean') sim.tun_enabled = patch.tun_mode;
  if (typeof patch.auto_failover === 'boolean') sim.auto_failover = patch.auto_failover;
  if (patch.routing_mode) sim.routing_mode = patch.routing_mode;
  if (patch.active_route_id !== undefined) sim.active_route_id = patch.active_route_id;
  return deepClone(sim.settings);
}

export async function sys_set_secret(
  kind: SecretKind,
  id: string,
  plaintextSecret: string
): Promise<string> {
  if (isTauriRuntime()) {
    return invokeTauri<string>('sys_set_secret', {
      kind,
      id,
      plaintextSecret,
    });
  }
  if (!plaintextSecret.trim()) {
    throwAppError({
      code: 'VALIDATION_ERROR',
      detail: { field: 'plaintext_secret', reason: '凭证内容不能为空' },
    });
  }
  const secretKey = `${kind}:${id}`;
  if (!sim.settings.configured_secrets) {
    sim.settings.configured_secrets = {};
  }
  sim.settings.configured_secrets[secretKey] = true;
  const refHash = sha256Hex(`${secretKey}:${nowSec()}`).slice(0, 8);
  return `kr_${kind}_${refHash}`;
}

export async function sys_trigger_sync(): Promise<SyncStatusDto> {
  if (isTauriRuntime()) {
    return invokeTauri<SyncStatusDto>('sys_trigger_sync');
  }
  await new Promise((r) => setTimeout(r, 260));
  const t = nowSec();
  if (!sim.settings.sync_status) {
    sim.settings.sync_status = {
      last_sync_at: t,
      revision: 1,
      synced_entities: 14,
      enabled: true,
      endpoint: sim.settings.sync_endpoint,
      cipher: 'Argon2id + XChaCha20-Poly1305',
      devices: [],
    };
  }
  sim.settings.sync_status.revision += 1;
  sim.settings.sync_status.last_sync_at = t;
  sim.settings.sync_status.devices.forEach((d) => {
    if (d.is_current) {
      d.last_sync_at = t;
      d.last_revision = sim.settings.sync_status!.revision;
    }
  });
  return deepClone(sim.settings.sync_status);
}

export async function sys_get_audit_logs(
  limit: number,
  offset: number
): Promise<AuditLogDto[]> {
  if (isTauriRuntime()) {
    return invokeTauri<AuditLogDto[]>('sys_get_audit_logs', { limit, offset });
  }
  const safeOffset = Math.max(0, offset);
  const safeLimit = Math.max(1, limit);
  return deepClone(sim.auditLogs.slice(safeOffset, safeOffset + safeLimit));
}

export async function sys_export_audit_logs(): Promise<AuditExportResultDto> {
  if (isTauriRuntime()) {
    return invokeTauri<AuditExportResultDto>('sys_export_audit_logs');
  }
  const logs = deepClone(sim.auditLogs.slice(0, 500));
  const filename = `wayline-audit-logs-${new Date().toISOString().replace(/[:.]/g, '-')}.json`;
  if (typeof document !== 'undefined') {
    try {
      const payload = JSON.stringify(
        { exported_at: new Date().toISOString(), count: logs.length, logs },
        null,
        2
      );
      const blob = new Blob([payload], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = filename;
      anchor.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch {
      // ignore DOM download failures in headless simulation
    }
  }
  return { path: filename, count: logs.length };
}

let simDaemonRunning = false;

export async function sys_get_daemon_status(): Promise<DaemonStatusDto> {
  if (isTauriRuntime()) {
    return invokeTauri<DaemonStatusDto>('sys_get_daemon_status');
  }
  return {
    installed: simDaemonRunning,
    running: simDaemonRunning,
    tun_iface: simDaemonRunning ? 'wl-tun0' : null,
    endpoint: '/run/wayline/daemon.sock',
    can_auto_install: true,
  };
}

export async function sys_install_daemon(): Promise<DaemonStatusDto> {
  if (isTauriRuntime()) {
    return invokeTauri<DaemonStatusDto>('sys_install_daemon');
  }
  simDaemonRunning = true;
  return {
    installed: true,
    running: true,
    tun_iface: 'wl-tun0',
    endpoint: '/run/wayline/daemon.sock',
    can_auto_install: true,
  };
}

export async function sys_reset_demo(): Promise<void> {
  if (isTauriRuntime()) {
    return invokeTauri<void>('sys_reset_demo');
  }
  simDaemonRunning = false;
  sim = createInitialSimState();
}

export async function sys_get_tun_status(): Promise<TunPrivilegeStatusDto> {
  if (isTauriRuntime()) {
    return invokeTauri<TunPrivilegeStatusDto>('sys_get_tun_status');
  }
  return {
    supported: true,
    ready: true,
    mode: 'elevated_app',
    needs_elevation: false,
    mihomo_path: null,
    manual_command: null,
    detail: '浏览器演示模式',
  };
}

export async function sys_enable_tun_with_elevation(): Promise<TunElevationResultDto> {
  if (isTauriRuntime()) {
    return invokeTauri<TunElevationResultDto>('sys_enable_tun_with_elevation');
  }
  sim.settings.tun_mode = true;
  sim.tun_enabled = true;
  sim.system_proxy_enabled = false;
  return {
    status: 'enabled',
    tun_status: await sys_get_tun_status(),
    message: '已开启 TUN 虚拟网卡接管模式',
  };
}

export const bridge = {
  isTauriRuntime,
  net_get_snapshot,
  net_set_connected,
  net_set_system_proxy,
  net_set_tun_enabled,
  net_select_route,
  net_set_routing_mode,
  net_benchmark_routes,
  net_import_subscription,
  net_refresh_subscription,
  net_delete_subscription,
  traffic_subscribe,
  traffic_set_ui_visibility,
  traffic_override_policy,
  traffic_list_rules,
  traffic_toggle_rule,
  traffic_add_rule,
  traffic_delete_rule,
  traffic_run_diagnostics,
  ssh_list_servers,
  ssh_verify_host_key,
  ssh_add_server,
  ssh_update_server,
  ssh_remove_server,
  ssh_refresh_telemetry,
  ssh_reload_service,
  ssh_pty_open,
  ssh_pty_write,
  ssh_pty_resize,
  ssh_pty_close,
  ssh_pty_capture_context,
  ai_list_sessions,
  ai_create_session,
  ai_send_prompt,
  ai_approve_plan,
  ai_cancel_plan,
  ai_abort_running_plan,
  ai_upsert_provider,
  ai_delete_provider,
  ai_test_provider,
  ai_deploy_dual_path_node,
  sys_get_settings,
  sys_update_settings,
  sys_get_tun_status,
  sys_enable_tun_with_elevation,
  sys_set_secret,
  sys_trigger_sync,
  sys_get_audit_logs,
  sys_export_audit_logs,
  sys_get_daemon_status,
  sys_install_daemon,
  sys_reset_demo,
};
