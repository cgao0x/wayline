// =============================================================================
// OpenTruth Client — Zustand Application Store
// =============================================================================

import { create } from 'zustand';
import { bridge, isTauriRuntime } from '@/api/bridge';
import {
  type ActiveView,
  type AddServerParams,
  type AiExecutionPlanDto,
  type AiPlanLogEntry,
  type AiSessionDto,
  type AiStreamEvent,
  AppErrorException,
  type AppSettingsDto,
  type AuditLogDto,
  type DeployStepEvent,
  type DiagStepEvent,
  formatAppError,
  type HostKeyChallenge,
  type HostScope,
  type NetworkSnapshot,
  type OsPlatform,
  type RouteNode,
  type RouteSource,
  type RoutingMode,
  type SecretKind,
  type ServerOverview,
  type SettingsPatch,
  type SyncStatusDto,
  type ThemeMode,
  type TrafficFrame,
  type TrafficPolicy,
  type TrafficRuleDto,
  type UnsubscribeFn,
} from '@/types/ipc';

export type ToastTone = 'ok' | 'warn' | 'err' | 'info';

export interface ToastItem {
  id: string;
  text: string;
  tone: ToastTone;
}

export interface TrafficHistory {
  downMbps: number[];
  upMbps: number[];
}

export type ModalKind = 'importSub' | 'addServer' | null;

const INITIAL_DOWN_MBPS = [
  3.2, 3.8, 4.1, 3.9, 4.4, 5.1, 4.9, 5.4, 4.7, 4.3, 4.8, 5.2,
  5.6, 5.0, 4.5, 4.9, 5.3, 4.7, 4.4, 4.8, 5.1, 4.6, 4.9, 4.8,
];
const INITIAL_UP_MBPS = [
  0.8, 0.9, 1.1, 1.0, 1.2, 1.4, 1.3, 1.5, 1.1, 1.0, 1.2, 1.3,
  1.4, 1.2, 1.1, 1.2, 1.3, 1.1, 1.0, 1.2, 1.3, 1.1, 1.2, 1.2,
];

function extractErrorMessage(err: unknown): string {
  if (err instanceof AppErrorException) {
    return formatAppError(err.appError);
  }
  if (err instanceof Error) {
    return err.message;
  }
  return String(err);
}

function detectInitialOs(): OsPlatform {
  if (typeof navigator === 'undefined') return 'macos';
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes('win')) return 'windows';
  if (ua.includes('linux')) return 'linux';
  return 'macos';
}

function applyStreamEventToSessions(
  sessions: AiSessionDto[],
  targetSessionId: string,
  evt: AiStreamEvent
): AiSessionDto[] {
  return sessions.map((sess) => {
    if (
      sess.id !== targetSessionId &&
      evt.event !== 'plan_log' &&
      evt.event !== 'plan_finished'
    ) {
      return sess;
    }

    if (evt.event === 'text_delta') {
      const idx = sess.messages.findIndex((m) => m.id === evt.data.message_id);
      if (idx === -1) {
        return {
          ...sess,
          messages: [
            ...sess.messages,
            {
              id: evt.data.message_id,
              session_id: sess.id,
              role: 'assistant',
              content: evt.data.delta,
              plan: null,
              created_at: Math.floor(Date.now() / 1000),
            },
          ],
        };
      }
      const nextMsgs = sess.messages.map((m) =>
        m.id === evt.data.message_id
          ? { ...m, content: m.content + evt.data.delta }
          : m
      );
      return { ...sess, messages: nextMsgs };
    }

    if (evt.event === 'plan_proposed') {
      const exists = sess.messages.some((m) => m.id === evt.data.message_id);
      const nextMsgs = exists
        ? sess.messages.map((m) =>
            m.id === evt.data.message_id ? { ...m, plan: evt.data.plan } : m
          )
        : [
            ...sess.messages,
            {
              id: evt.data.message_id,
              session_id: sess.id,
              role: 'assistant' as const,
              content: '',
              plan: evt.data.plan,
              created_at: Math.floor(Date.now() / 1000),
            },
          ];
      return { ...sess, messages: nextMsgs };
    }

    if (evt.event === 'plan_log') {
      let touched = false;
      const nextMsgs = sess.messages.map((m) => {
        if (!m.plan || m.plan.plan_id !== evt.data.plan_id) return m;
        touched = true;
        const level =
          evt.data.level === 'ok' ||
          evt.data.level === 'warn' ||
          evt.data.level === 'err'
            ? evt.data.level
            : 'info';
        const nextLog: AiPlanLogEntry = {
          host_name: evt.data.host_name,
          ts: evt.data.ts,
          level,
          line: evt.data.line,
        };
        const updatedPlan: AiExecutionPlanDto = {
          ...m.plan,
          status: 'running',
          logs: [...(m.plan.logs ?? []), nextLog],
        };
        return { ...m, plan: updatedPlan };
      });
      return touched ? { ...sess, messages: nextMsgs } : sess;
    }

    if (evt.event === 'plan_finished') {
      let touched = false;
      const nextMsgs = sess.messages.map((m) => {
        if (!m.plan || m.plan.plan_id !== evt.data.plan_id) return m;
        touched = true;
        return {
          ...m,
          plan: {
            ...m.plan,
            status: evt.data.status,
          },
        };
      });
      return touched ? { ...sess, messages: nextMsgs } : sess;
    }

    return sess;
  });
}

export interface AppStoreState {
  // Shell & UI Preferences
  os: OsPlatform;
  theme: ThemeMode;
  stageExpanded: boolean;
  activeView: ActiveView;
  aiOpen: boolean;
  commandPaletteOpen: boolean;
  activeModal: ModalKind;
  toasts: ToastItem[];
  initialized: boolean;

  // Network & Routes
  network: NetworkSnapshot | null;
  routeFilter: 'all' | RouteSource;
  benchRunning: boolean;
  benchProgress: { done: number; total: number } | null;

  // Servers & SSH
  servers: ServerOverview[];
  selectedServerId: string;
  serverSubTab: 'services' | 'shell';
  reloadingHostId: string | null;
  activePtySessionId: string | null;

  // Traffic & Diagnostics
  trafficFrame: TrafficFrame | null;
  trafficHistory: TrafficHistory;
  trafficPaused: boolean;
  trafficTab: 'connections' | 'rules';
  connQuery: string;
  connPolicyFilter: 'all' | TrafficPolicy;
  rules: TrafficRuleDto[];
  diagOpen: boolean;
  diagState: 'idle' | 'running' | 'done';
  diagSteps: DiagStepEvent[];

  // AI Sidecar
  aiSessions: AiSessionDto[];
  activeSessionId: string;
  aiScope: HostScope;
  aiDraftPrompt: string;
  aiAttachedTerminalCtx: string | null;
  aiStreaming: boolean;
  deployProgress: DeployStepEvent | null;

  // Settings & Audit
  settings: AppSettingsDto | null;
  auditLogs: AuditLogDto[];
  syncing: boolean;

  // Actions — UI
  setOs: (os: OsPlatform) => void;
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
  toggleStageExpanded: () => void;
  setActiveView: (view: ActiveView) => void;
  setAiOpen: (open: boolean) => void;
  toggleAiOpen: () => void;
  setCommandPaletteOpen: (open: boolean) => void;
  openModal: (modal: ModalKind) => void;
  closeModal: () => void;
  pushToast: (text: string, tone?: ToastTone) => void;
  dismissToast: (id: string) => void;

  // Actions — Bootstrap
  bootstrap: () => Promise<void>;

  // Actions — Network
  loadNetwork: () => Promise<void>;
  setConnected: (connected: boolean) => Promise<void>;
  selectRoute: (routeId: string) => Promise<void>;
  setRoutingMode: (mode: RoutingMode) => Promise<void>;
  setRouteFilter: (filter: 'all' | RouteSource) => void;
  benchmarkRoutes: (routeIds?: string[] | null) => Promise<void>;
  importSubscription: (
    name: string,
    url: string,
    preferredProto: string
  ) => Promise<void>;
  refreshSubscription: (subId: string) => Promise<void>;
  deleteSubscription: (subId: string) => Promise<void>;

  // Actions — Servers & SSH
  loadServers: () => Promise<void>;
  setSelectedServerId: (id: string) => void;
  setServerSubTab: (tab: 'services' | 'shell') => void;
  setActivePtySessionId: (id: string | null) => void;
  verifyHostKey: (host: string, port: number) => Promise<HostKeyChallenge>;
  addServer: (params: AddServerParams) => Promise<ServerOverview>;
  removeServer: (serverId: string) => Promise<void>;
  refreshServerTelemetry: (serverId: string) => Promise<void>;
  reloadServerService: (serverId: string, serviceName: string) => Promise<void>;

  // Actions — Traffic & Diagnostics
  startTrafficSubscription: () => Promise<UnsubscribeFn>;
  toggleTrafficPaused: () => Promise<void>;
  setTrafficTab: (tab: 'connections' | 'rules') => void;
  setConnQuery: (query: string) => void;
  setConnPolicyFilter: (filter: 'all' | TrafficPolicy) => void;
  overrideConnectionPolicy: (
    connId: string | null,
    targetHost: string,
    policy: TrafficPolicy
  ) => Promise<void>;
  loadRules: () => Promise<void>;
  toggleRule: (ruleId: string, enabled: boolean) => Promise<void>;
  setDiagOpen: (open: boolean) => void;
  runDiagnostics: () => Promise<void>;

  // Actions — AI
  loadAiSessions: () => Promise<void>;
  createNewAiSession: () => Promise<void>;
  setAiScope: (scope: HostScope) => void;
  setAiDraftPrompt: (text: string) => void;
  setAiAttachedTerminalCtx: (ctx: string | null) => void;
  sendAiPrompt: (prompt: string, attachedCtx?: string | null) => Promise<void>;
  approveAiPlan: (planId: string, expectedSha256: string) => Promise<void>;
  cancelAiPlan: (planId: string) => Promise<void>;
  abortRunningAiPlan: (planId: string) => Promise<void>;
  deployDualPathNode: (serverId: string) => Promise<RouteNode>;

  // Actions — Settings & Audit
  loadSettings: () => Promise<void>;
  updateSettings: (patch: SettingsPatch) => Promise<void>;
  saveSecret: (
    kind: SecretKind,
    id: string,
    plaintextSecret: string
  ) => Promise<string>;
  triggerSync: () => Promise<SyncStatusDto>;
  loadAuditLogs: (limit?: number, offset?: number) => Promise<void>;
  resetDemo: () => Promise<void>;
}

export const useAppStore = create<AppStoreState>((set, get) => ({
  os: detectInitialOs(),
  theme: 'light',
  stageExpanded: false,
  activeView: 'routes',
  aiOpen: true,
  commandPaletteOpen: false,
  activeModal: null,
  toasts: [],
  initialized: false,

  network: null,
  routeFilter: 'all',
  benchRunning: false,
  benchProgress: null,

  servers: [],
  selectedServerId: isTauriRuntime() ? '' : 'srv-tokyo',
  serverSubTab: 'services',
  reloadingHostId: null,
  activePtySessionId: null,

  trafficFrame: null,
  trafficHistory: {
    downMbps: isTauriRuntime() ? Array(24).fill(0) : [...INITIAL_DOWN_MBPS],
    upMbps: isTauriRuntime() ? Array(24).fill(0) : [...INITIAL_UP_MBPS],
  },
  trafficPaused: false,
  trafficTab: 'connections',
  connQuery: '',
  connPolicyFilter: 'all',
  rules: [],
  diagOpen: false,
  diagState: 'idle',
  diagSteps: [],

  aiSessions: [],
  activeSessionId: 'sess-default',
  aiScope: isTauriRuntime() ? { type: 'all' } : { type: 'single', server_id: 'srv-tokyo' },
  aiDraftPrompt: '',
  aiAttachedTerminalCtx: null,
  aiStreaming: false,
  deployProgress: null,

  settings: null,
  auditLogs: [],
  syncing: false,

  // ---------------------------------------------------------------------------
  // UI Actions
  // ---------------------------------------------------------------------------

  setOs: (os) => set({ os }),

  setTheme: (theme) => {
    set({ theme });
    void bridge.sys_update_settings({ theme }).then((settings) => set({ settings })).catch(() => undefined);
  },

  toggleTheme: () => {
    const next: ThemeMode = get().theme === 'dark' ? 'light' : 'dark';
    get().setTheme(next);
  },

  toggleStageExpanded: () => set((s) => ({ stageExpanded: !s.stageExpanded })),

  setActiveView: (activeView) => set({ activeView }),

  setAiOpen: (aiOpen) => set({ aiOpen }),

  toggleAiOpen: () => set((s) => ({ aiOpen: !s.aiOpen })),

  setCommandPaletteOpen: (commandPaletteOpen) => set({ commandPaletteOpen }),

  openModal: (activeModal) => set({ activeModal }),

  closeModal: () => set({ activeModal: null }),

  pushToast: (text, tone = 'info') => {
    const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    set((s) => ({
      toasts: [...s.toasts.slice(-3), { id, text, tone }],
    }));
    setTimeout(() => {
      get().dismissToast(id);
    }, 2800);
  },

  dismissToast: (id) =>
    set((s) => ({
      toasts: s.toasts.filter((t) => t.id !== id),
    })),

  // ---------------------------------------------------------------------------
  // Bootstrap
  // ---------------------------------------------------------------------------

  bootstrap: async () => {
    try {
      const [network, servers, rules, sessions, settings, auditLogs] =
        await Promise.all([
          bridge.net_get_snapshot(),
          bridge.ssh_list_servers(),
          bridge.traffic_list_rules(),
          bridge.ai_list_sessions(),
          bridge.sys_get_settings(),
          bridge.sys_get_audit_logs(50, 0),
        ]);

      const resolvedTheme: ThemeMode =
        settings.theme === 'dark'
          ? 'dark'
          : settings.theme === 'light'
            ? 'light'
            : typeof window !== 'undefined' &&
                window.matchMedia?.('(prefers-color-scheme: dark)').matches
              ? 'dark'
              : 'light';

      set({
        network,
        servers,
        selectedServerId: servers[0]?.id ?? '',
        rules,
        aiSessions: sessions,
        activeSessionId: sessions[0]?.id ?? 'sess-default',
        aiScope:
          sessions[0]?.default_scope ??
          (servers[0]
            ? { type: 'single', server_id: servers[0].id }
            : { type: 'all' }),
        settings,
        theme: resolvedTheme,
        auditLogs,
        initialized: true,
      });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  // ---------------------------------------------------------------------------
  // Network & Routes Actions
  // ---------------------------------------------------------------------------

  loadNetwork: async () => {
    try {
      const network = await bridge.net_get_snapshot();
      set({ network });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  setConnected: async (connected) => {
    try {
      const network = await bridge.net_set_connected(connected);
      set({ network });
      get().pushToast(
        connected ? '全局加密隧道已启动' : '已断开全局代理保护',
        connected ? 'ok' : 'warn'
      );
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  selectRoute: async (routeId) => {
    try {
      const network = await bridge.net_select_route(routeId);
      set({ network });
      const active = network.routes.find((r) => r.id === routeId);
      if (active) {
        get().pushToast(`已切换出口至 ${active.name}`, 'ok');
      }
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  setRoutingMode: async (mode) => {
    try {
      const network = await bridge.net_set_routing_mode(mode);
      set({ network });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  setRouteFilter: (routeFilter) => set({ routeFilter }),

  benchmarkRoutes: async (routeIds = null) => {
    if (get().benchRunning) return;
    set({ benchRunning: true, benchProgress: { done: 0, total: 0 } });
    try {
      await bridge.net_benchmark_routes(routeIds, (evt) => {
        if (evt.event === 'started') {
          set({ benchProgress: { done: 0, total: evt.data.total } });
        } else if (evt.event === 'node_result') {
          set((s) => {
            if (!s.network) return { benchProgress: { done: evt.data.done, total: evt.data.total } };
            return {
              benchProgress: { done: evt.data.done, total: evt.data.total },
              network: {
                ...s.network,
                routes: s.network.routes.map((r) =>
                  r.id === evt.data.route_id
                    ? { ...r, latency_ms: evt.data.latency_ms }
                    : r
                ),
              },
            };
          });
        } else if (evt.event === 'finished') {
          set({ benchRunning: false, benchProgress: null });
          get().pushToast(`测速完成 (${evt.data.elapsed_ms} ms)`, 'ok');
        }
      });
    } catch (err) {
      set({ benchRunning: false, benchProgress: null });
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  importSubscription: async (name, url, preferredProto) => {
    try {
      const network = await bridge.net_import_subscription(name, url, preferredProto);
      set({ network });
      get().pushToast(`已导入订阅「${name}」`, 'ok');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  refreshSubscription: async (subId) => {
    try {
      const network = await bridge.net_refresh_subscription(subId);
      set({ network });
      get().pushToast('订阅节点列表已刷新', 'ok');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  deleteSubscription: async (subId) => {
    try {
      const network = await bridge.net_delete_subscription(subId);
      set({ network });
      get().pushToast('订阅及其派生节点已移除', 'info');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  // ---------------------------------------------------------------------------
  // Servers & SSH Actions
  // ---------------------------------------------------------------------------

  loadServers: async () => {
    try {
      const servers = await bridge.ssh_list_servers();
      set((s) => ({
        servers,
        selectedServerId: servers.some((srv) => srv.id === s.selectedServerId)
          ? s.selectedServerId
          : servers[0]?.id ?? '',
      }));
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  setSelectedServerId: (selectedServerId) => set({ selectedServerId }),

  setServerSubTab: (serverSubTab) => set({ serverSubTab }),

  setActivePtySessionId: (activePtySessionId) => set({ activePtySessionId }),

  verifyHostKey: async (host, port) => {
    try {
      return await bridge.ssh_verify_host_key(host, port);
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  addServer: async (params) => {
    try {
      const srv = await bridge.ssh_add_server(params);
      set((s) => ({
        servers: [...s.servers, srv],
        selectedServerId: srv.id,
      }));
      get().pushToast(`已纳管主机 ${srv.name} (${srv.host})`, 'ok');
      return srv;
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  removeServer: async (serverId) => {
    try {
      await bridge.ssh_remove_server(serverId);
      await Promise.all([get().loadServers(), get().loadNetwork()]);
      get().pushToast('已移除云端主机并清理关联凭据', 'info');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  refreshServerTelemetry: async (serverId) => {
    try {
      const updated = await bridge.ssh_refresh_telemetry(serverId);
      set((s) => ({
        servers: s.servers.map((srv) => (srv.id === serverId ? updated : srv)),
      }));
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  reloadServerService: async (serverId, serviceName) => {
    set({ reloadingHostId: serverId });
    try {
      const updated = await bridge.ssh_reload_service(serverId, serviceName);
      set((s) => ({
        reloadingHostId: null,
        servers: s.servers.map((srv) => (srv.id === serverId ? updated : srv)),
      }));
      get().pushToast(`已完成 ${updated.name} (${serviceName}) 安全重载`, 'ok');
    } catch (err) {
      set({ reloadingHostId: null });
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  // ---------------------------------------------------------------------------
  // Traffic & Diagnostics Actions
  // ---------------------------------------------------------------------------

  startTrafficSubscription: async () => {
    const unsub = await bridge.traffic_subscribe((frame) => {
      const downMbps = Number(((frame.down_bps * 8) / 1_000_000).toFixed(2));
      const upMbps = Number(((frame.up_bps * 8) / 1_000_000).toFixed(2));
      set((s) => ({
        trafficFrame: frame,
        trafficHistory: {
          downMbps: [...s.trafficHistory.downMbps.slice(1), downMbps],
          upMbps: [...s.trafficHistory.upMbps.slice(1), upMbps],
        },
      }));
    });
    return unsub;
  },

  toggleTrafficPaused: async () => {
    const nextPaused = !get().trafficPaused;
    set({ trafficPaused: nextPaused });
    try {
      await bridge.traffic_set_ui_visibility(true, nextPaused);
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  setTrafficTab: (trafficTab) => set({ trafficTab }),

  setConnQuery: (connQuery) => set({ connQuery }),

  setConnPolicyFilter: (connPolicyFilter) => set({ connPolicyFilter }),

  overrideConnectionPolicy: async (connId, targetHost, policy) => {
    try {
      await bridge.traffic_override_policy(connId, targetHost, policy);
      const rules = await bridge.traffic_list_rules();
      set((s) => ({
        rules,
        trafficFrame: s.trafficFrame
          ? {
              ...s.trafficFrame,
              connections: s.trafficFrame.connections.map((c) =>
                (connId && c.id === connId) || c.target_host === targetHost
                  ? { ...c, policy }
                  : c
              ),
            }
          : null,
      }));
      get().pushToast(`已更新 ${targetHost} 分流策略为 ${policy.toUpperCase()}`, 'ok');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  loadRules: async () => {
    try {
      const rules = await bridge.traffic_list_rules();
      set({ rules });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  toggleRule: async (ruleId, enabled) => {
    try {
      const rules = await bridge.traffic_toggle_rule(ruleId, enabled);
      set({ rules });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  setDiagOpen: (diagOpen) => set({ diagOpen }),

  runDiagnostics: async () => {
    if (get().diagState === 'running') return;
    set({ diagOpen: true, diagState: 'running', diagSteps: [] });
    try {
      await bridge.traffic_run_diagnostics((evt) => {
        if (evt.step === 'completed') {
          set({ diagState: 'done' });
          get().pushToast(
            evt.all_passed ? '四维网络体检全部通过' : '网络体检完成（存在告警项）',
            evt.all_passed ? 'ok' : 'warn'
          );
        } else {
          set((s) => ({ diagSteps: [...s.diagSteps, evt] }));
        }
      });
    } catch (err) {
      set({ diagState: 'done' });
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  // ---------------------------------------------------------------------------
  // AI Sidecar Actions
  // ---------------------------------------------------------------------------

  loadAiSessions: async () => {
    try {
      const aiSessions = await bridge.ai_list_sessions();
      set({
        aiSessions,
        activeSessionId: aiSessions[0]?.id ?? get().activeSessionId,
      });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  createNewAiSession: async () => {
    try {
      const sess = await bridge.ai_create_session(get().aiScope);
      set((s) => ({
        aiSessions: [sess, ...s.aiSessions],
        activeSessionId: sess.id,
      }));
      get().pushToast('已开启新的 AI 运维会话', 'info');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  setAiScope: (aiScope) => set({ aiScope }),

  setAiDraftPrompt: (aiDraftPrompt) => set({ aiDraftPrompt }),

  setAiAttachedTerminalCtx: (aiAttachedTerminalCtx) =>
    set({ aiAttachedTerminalCtx }),

  sendAiPrompt: async (prompt, attachedCtx = null) => {
    const trimmed = prompt.trim();
    if (!trimmed) return;
    const { activeSessionId, aiScope, settings } = get();
    const modelId = settings?.ai_model ?? 'Gemini 2.5 Pro';

    const userPreviewId = `u-preview-${Date.now()}`;
    const ctxToUse = attachedCtx ?? get().aiAttachedTerminalCtx;

    // Optimistically append user message while backend streams
    set((s) => ({
      aiStreaming: true,
      aiDraftPrompt: '',
      aiAttachedTerminalCtx: null,
      aiSessions: s.aiSessions.map((sess) =>
        sess.id === activeSessionId
          ? {
              ...sess,
              messages: [
                ...sess.messages,
                {
                  id: userPreviewId,
                  session_id: sess.id,
                  role: 'user',
                  content: ctxToUse
                    ? `${trimmed}\n\n[已附带终端上下文 · ${ctxToUse.split('\n').length} 行]`
                    : trimmed,
                  plan: null,
                  created_at: Math.floor(Date.now() / 1000),
                },
              ],
            }
          : sess
      ),
    }));

    const handleStreamEvent = (evt: AiStreamEvent) => {
      if (evt.event === 'error') {
        get().pushToast(evt.data.message, 'err');
        return;
      }
      set((s) => ({
        aiSessions: applyStreamEventToSessions(s.aiSessions, activeSessionId, evt),
      }));
      if (evt.event === 'plan_finished') {
        void Promise.all([
          get().loadNetwork(),
          get().loadServers(),
          get().loadAuditLogs(),
        ]);
      }
    };

    try {
      await bridge.ai_send_prompt(
        activeSessionId,
        aiScope,
        modelId,
        trimmed,
        ctxToUse,
        handleStreamEvent
      );
      set({ aiStreaming: false });
    } catch (err) {
      set({ aiStreaming: false });
      const msg = extractErrorMessage(err);
      get().pushToast(msg, 'err');
      // Refresh audit logs because POLICY_FORBIDDEN writes an audit record
      void get().loadAuditLogs();
    }
  },

  approveAiPlan: async (planId, expectedSha256) => {
    const { activeSessionId } = get();
    try {
      await bridge.ai_approve_plan(planId, expectedSha256, (evt) => {
        if (evt.event === 'error') {
          get().pushToast(evt.data.message, 'err');
          return;
        }
        set((s) => ({
          aiSessions: applyStreamEventToSessions(
            s.aiSessions,
            activeSessionId,
            evt
          ),
        }));
        if (evt.event === 'plan_finished') {
          void Promise.all([
            get().loadNetwork(),
            get().loadServers(),
            get().loadAuditLogs(),
          ]);
          get().pushToast('计划已批准并执行完成', 'ok');
        }
      });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  cancelAiPlan: async (planId) => {
    try {
      await bridge.ai_cancel_plan(planId);
      set((s) => ({
        aiSessions: s.aiSessions.map((sess) => ({
          ...sess,
          messages: sess.messages.map((m) =>
            m.plan?.plan_id === planId
              ? { ...m, plan: { ...m.plan, status: 'cancelled' } }
              : m
          ),
        })),
      }));
      void get().loadAuditLogs();
      get().pushToast('已取消执行计划', 'info');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  abortRunningAiPlan: async (planId) => {
    try {
      await bridge.ai_abort_running_plan(planId);
      set((s) => ({
        aiSessions: s.aiSessions.map((sess) => ({
          ...sess,
          messages: sess.messages.map((m) =>
            m.plan?.plan_id === planId
              ? {
                  ...m,
                  plan: {
                    ...m.plan,
                    status: 'cancelled',
                    logs: [
                      ...(m.plan.logs ?? []),
                      {
                        host_name: 'Watchdog',
                        ts: new Date().toTimeString().slice(0, 8),
                        level: 'err',
                        line: '已发送 SIGINT 与 CancellationToken，任务已熔断中止',
                      },
                    ],
                  },
                }
              : m
          ),
        })),
      }));
      void get().loadAuditLogs();
      get().pushToast('已熔断中止正在执行的任务', 'warn');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  deployDualPathNode: async (serverId) => {
    set({ deployProgress: null });
    try {
      const route = await bridge.ai_deploy_dual_path_node(serverId, (evt) => {
        set({ deployProgress: evt });
      });
      await Promise.all([get().loadNetwork(), get().loadAuditLogs()]);
      get().pushToast(`双路节点 ${route.name} 部署并连接成功`, 'ok');
      return route;
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  // ---------------------------------------------------------------------------
  // Settings, Keyring, Sync & Audit Actions
  // ---------------------------------------------------------------------------

  loadSettings: async () => {
    try {
      const settings = await bridge.sys_get_settings();
      set({ settings });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  updateSettings: async (patch) => {
    try {
      const settings = await bridge.sys_update_settings(patch);
      set({ settings });
      if (typeof patch.tun_mode === 'boolean' || typeof patch.auto_failover === 'boolean') {
        void get().loadNetwork();
      }
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  saveSecret: async (kind, id, plaintextSecret) => {
    try {
      const refId = await bridge.sys_set_secret(kind, id, plaintextSecret);
      await get().loadSettings();
      get().pushToast(`凭证已加密写入系统钥匙串 (${refId})`, 'ok');
      return refId;
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  triggerSync: async () => {
    set({ syncing: true });
    try {
      const syncStatus = await bridge.sys_trigger_sync();
      set((s) => ({
        syncing: false,
        settings: s.settings ? { ...s.settings, sync_status: syncStatus } : s.settings,
      }));
      get().pushToast(`端到端同步完成 (rev.${syncStatus.revision})`, 'ok');
      return syncStatus;
    } catch (err) {
      set({ syncing: false });
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  loadAuditLogs: async (limit = 50, offset = 0) => {
    try {
      const auditLogs = await bridge.sys_get_audit_logs(limit, offset);
      set({ auditLogs });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  resetDemo: async () => {
    try {
      await bridge.sys_reset_demo();
      set({
        trafficHistory: {
          downMbps: isTauriRuntime() ? Array(24).fill(0) : [...INITIAL_DOWN_MBPS],
          upMbps: isTauriRuntime() ? Array(24).fill(0) : [...INITIAL_UP_MBPS],
        },
        trafficPaused: false,
        diagOpen: false,
        diagState: 'idle',
        diagSteps: [],
        connQuery: '',
        connPolicyFilter: 'all',
        routeFilter: 'all',
        aiDraftPrompt: '',
        aiAttachedTerminalCtx: null,
        deployProgress: null,
      });
      await get().bootstrap();
      get().pushToast('已重置全部演示状态与审计基线', 'info');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },
}));
