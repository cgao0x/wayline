// =============================================================================
// Wayline Client — Zustand Application Store
// =============================================================================

import { create } from 'zustand';
import { listen } from '@tauri-apps/api/event';

const SIDEBAR_COLLAPSED_STORAGE_KEY = 'wayline:sidebar_collapsed_v1';

function loadSidebarCollapsed(): boolean {
  if (typeof localStorage === 'undefined') return false;
  try {
    return localStorage.getItem(SIDEBAR_COLLAPSED_STORAGE_KEY) === 'true';
  } catch {
    return false;
  }
}

function saveSidebarCollapsed(collapsed: boolean): void {
  if (typeof localStorage === 'undefined') return;
  try {
    localStorage.setItem(SIDEBAR_COLLAPSED_STORAGE_KEY, collapsed ? 'true' : 'false');
  } catch {
    // ignore storage errors
  }
}
import {
  type AddServerWithPassphraseParams,
  bridge,
  isTauriRuntime,
} from '@/api/bridge';
import {
  type ActiveView,
  type AddTrafficRuleParams,
  type AiErrorInfo,
  type AiExecutionPlanDto,
  type AiMessageDto,
  type AiPlanLogEntry,
  type AiSessionDto,
  type AiStreamEvent,
  AppErrorException,
  type AppSettingsDto,
  type AuditLogDto,
  type DaemonCoreExitedEvent,
  type DaemonFailoverEvent,
  type DeployStepEvent,
  type DiagStepEvent,
  formatAppError,
  type HostKeyChallenge,
  type HostScope,
  type TunPrivilegeStatusDto,
  type LanguagePreference,
  type NetworkSnapshot,
  type OsPlatform,
  type ResolvedLocale,
  type RouteNode,
  type RouteSource,
  type RoutingMode,
  type SecretKind,
  type ServerOverview,
  type SettingsPatch,
  type SyncStatusDto,
  type ThemeMode,
  type ThemePreference,
  type TrafficFrame,
  type TrafficPolicy,
  type TrafficPolicyChangedEvent,
  type TrafficRuleDto,
  type UnsubscribeFn,
  type UpdateServerParams,
} from '@/types/ipc';
import {
  loadCachedLanguagePreference,
  resolveLanguagePreference,
  saveCachedLanguagePreference,
  translate,
} from '@/i18n';

const DELETED_SESSIONS_KEY = 'wayline:deleted_ai_sessions';
let telemetryAutoRefreshInFlight = false;

function loadDeletedSessionIds(): Set<string> {
  if (typeof localStorage === 'undefined') return new Set();
  try {
    const raw = localStorage.getItem(DELETED_SESSIONS_KEY);
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? new Set(parsed.map(String)) : new Set();
  } catch {
    return new Set();
  }
}

function saveDeletedSessionIds(ids: Set<string>): void {
  if (typeof localStorage === 'undefined') return;
  try {
    localStorage.setItem(DELETED_SESSIONS_KEY, JSON.stringify(Array.from(ids)));
  } catch {
    // ignore storage quota errors
  }
}

export function resolveThemePreference(pref: ThemePreference): ThemeMode {
  if (pref === 'dark') return 'dark';
  if (pref === 'light') return 'light';
  if (
    typeof window !== 'undefined' &&
    window.matchMedia?.('(prefers-color-scheme: dark)').matches
  ) {
    return 'dark';
  }
  return 'light';
}

function pruneTimedOutIds(
  prev: Record<string, boolean>,
  network: NetworkSnapshot
): Record<string, boolean> {
  const byId = new Map(network.routes.map((r) => [r.id, r]));
  let changed = false;
  const next: Record<string, boolean> = {};
  for (const [id, flag] of Object.entries(prev)) {
    if (!flag) continue;
    const route = byId.get(id);
    if (route && route.latency_ms === null) {
      next[id] = true;
    } else {
      changed = true;
    }
  }
  return changed ? next : prev;
}

function mergeSettingsPreservingMeta(
  prev: AppSettingsDto | null,
  next: AppSettingsDto
): AppSettingsDto {
  return {
    ...next,
    configured_secrets:
      next.configured_secrets ?? prev?.configured_secrets,
    sync_status: next.sync_status ?? prev?.sync_status,
  };
}

function upsertServer(
  servers: ServerOverview[],
  next: ServerOverview
): ServerOverview[] {
  const seen = new Set<string>();
  const out: ServerOverview[] = [];
  let replaced = false;
  for (const srv of servers) {
    if (seen.has(srv.id)) continue;
    seen.add(srv.id);
    if (srv.id === next.id) {
      out.push(next);
      replaced = true;
    } else {
      out.push(srv);
    }
  }
  if (!replaced) {
    out.push(next);
  }
  return out;
}

function buildAiErrorMessage(
  sessionId: string,
  reason: string,
  retryPrompt: string,
  retryAttachedCtx: string | null
): AiMessageDto {
  const lower = reason.toLowerCase();
  const isOllama =
    lower.includes('ollama') ||
    lower.includes('11434') ||
    lower.includes('connection refused');
  const isKey =
    !isOllama &&
    (lower.includes('api key') ||
      lower.includes('密钥') ||
      lower.includes('401') ||
      lower.includes('unauthorized') ||
      lower.includes('ai_provider_error') ||
      lower.includes('ai 模型调用失败'));

  const errorInfo: AiErrorInfo = {
    reason,
    is_key_error: isKey,
    is_ollama_error: isOllama,
    retry_prompt: retryPrompt,
    retry_attached_ctx: retryAttachedCtx,
  };

  return {
    id: `err-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    session_id: sessionId,
    role: 'system',
    content: reason,
    plan: null,
    created_at: Math.floor(Date.now() / 1000),
    error_info: errorInfo,
  };
}

export type ToastTone = 'ok' | 'warn' | 'err' | 'info';
export type ToastScope = 'main' | 'ai';

export interface ToastItem {
  id: string;
  text: string;
  tone: ToastTone;
  scope: ToastScope;
}

export interface TrafficHistory {
  downMbps: number[];
  upMbps: number[];
}

export type ModalKind = 'importSub' | 'addServer' | 'editServer' | 'deleteServer' | null;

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
  themePreference: ThemePreference;
  theme: ThemeMode;
  languagePreference: LanguagePreference;
  locale: ResolvedLocale;
  stageExpanded: boolean;
  sidebarCollapsed: boolean;
  activeView: ActiveView;
  aiOpen: boolean;
  commandPaletteOpen: boolean;
  activeModal: ModalKind;
  editingServer: ServerOverview | null;
  deletingServer: ServerOverview | null;
  toasts: ToastItem[];
  initialized: boolean;

  // Network & Routes
  network: NetworkSnapshot | null;
  routeFilter: 'all' | RouteSource;
  benchRunning: boolean;
  benchProgress: { done: number; total: number } | null;
  benchTimedOutIds: Record<string, boolean>;
  benchPendingIds: Record<string, boolean>;
  proxySwitching: boolean;

  // Servers & SSH
  servers: ServerOverview[];
  selectedServerId: string;
  serverSubTab: 'services' | 'shell';
  reloadingServiceKey: string | null;
  refreshingServerId: string | null;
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
  tunStatus: TunPrivilegeStatusDto | null;
  tunElevating: boolean;
  tunManualCommand: string | null;
  auditLogs: AuditLogDto[];
  syncing: boolean;

  // Actions — UI
  setOs: (os: OsPlatform) => void;
  setThemePreference: (pref: ThemePreference) => void;
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
  syncSystemTheme: () => void;
  setLanguagePreference: (pref: LanguagePreference) => void;
  syncSystemLanguage: () => void;
  toggleStageExpanded: () => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
  toggleSidebarCollapsed: () => void;
  setActiveView: (view: ActiveView) => void;
  setAiOpen: (open: boolean) => void;
  toggleAiOpen: () => void;
  setCommandPaletteOpen: (open: boolean) => void;
  openModal: (modal: ModalKind) => void;
  openEditServerModal: (srv: ServerOverview) => void;
  openDeleteServerModal: (srv: ServerOverview) => void;
  closeModal: () => void;
  pushToast: (text: string, tone?: ToastTone, scope?: ToastScope) => void;
  dismissToast: (id: string) => void;

  // Actions — Bootstrap & Event Listeners
  bootstrap: () => Promise<void>;
  initEventListeners: () => Promise<UnsubscribeFn>;

  // Actions — Network
  loadNetwork: () => Promise<void>;
  setConnected: (connected: boolean) => Promise<void>;
  setSystemProxyMode: (enabled: boolean) => Promise<void>;
  setTunQuickMode: (enabled: boolean) => Promise<void>;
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
  addServer: (params: AddServerWithPassphraseParams) => Promise<ServerOverview>;
  updateServer: (params: UpdateServerParams) => Promise<ServerOverview>;
  removeServer: (serverId: string) => Promise<void>;
  refreshServerTelemetry: (serverId: string) => Promise<void>;
  refreshAllServersTelemetrySilent: () => Promise<void>;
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
  addTrafficRule: (params: AddTrafficRuleParams) => Promise<TrafficRuleDto>;
  deleteRule: (ruleId: string) => Promise<void>;
  setDiagOpen: (open: boolean) => void;
  runDiagnostics: () => Promise<void>;

  // Actions — AI
  loadAiSessions: () => Promise<void>;
  createNewAiSession: () => Promise<void>;
  selectAiSession: (sessionId: string) => void;
  deleteAiSession: (sessionId: string) => Promise<void>;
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
  updateSettings: (patch: SettingsPatch) => Promise<boolean>;
  loadTunStatus: () => Promise<void>;
  toggleTunMode: (enabled: boolean) => Promise<void>;
  saveSecret: (
    kind: SecretKind,
    id: string,
    plaintextSecret: string
  ) => Promise<string>;
  upsertAiProvider: (
    input: import('@/types/ipc').UpsertAiProviderInput
  ) => Promise<import('@/types/ipc').AiProviderProfile>;
  deleteAiProvider: (id: string) => Promise<void>;
  triggerSync: () => Promise<SyncStatusDto>;
  loadAuditLogs: (limit?: number, offset?: number) => Promise<void>;
  resetDemo: () => Promise<void>;
}

export const useAppStore = create<AppStoreState>((set, get) => {
  const initialLangPref = loadCachedLanguagePreference();
  return {
  os: detectInitialOs(),
  themePreference: 'system',
  theme: 'light',
  languagePreference: initialLangPref,
  locale: resolveLanguagePreference(initialLangPref),
  stageExpanded: false,
  sidebarCollapsed: loadSidebarCollapsed(),
  activeView: 'routes',
  aiOpen: false,
  commandPaletteOpen: false,
  activeModal: null,
  editingServer: null,
  deletingServer: null,
  toasts: [],
  initialized: false,

  network: null,
  routeFilter: 'all',
  benchRunning: false,
  benchProgress: null,
  benchTimedOutIds: {},
  benchPendingIds: {},
  proxySwitching: false,

  servers: [],
  selectedServerId: isTauriRuntime() ? '' : 'srv-tokyo',
  serverSubTab: 'services',
  reloadingServiceKey: null,
  refreshingServerId: null,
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
  tunStatus: null,
  tunElevating: false,
  tunManualCommand: null,
  auditLogs: [],
  syncing: false,

  // ---------------------------------------------------------------------------
  // UI Actions
  // ---------------------------------------------------------------------------

  setOs: (os) => set({ os }),

  setThemePreference: (pref) => {
    const resolved = resolveThemePreference(pref);
    set((s) => ({
      themePreference: pref,
      theme: resolved,
      settings: s.settings ? { ...s.settings, theme: pref } : s.settings,
    }));
    void bridge
      .sys_update_settings({ theme: pref })
      .then((updated) =>
        set((s) => ({
          settings: mergeSettingsPreservingMeta(s.settings, updated),
        }))
      )
      .catch(() => undefined);
  },

  setTheme: (theme) => {
    get().setThemePreference(theme);
  },

  toggleTheme: () => {
    const next: ThemeMode = get().theme === 'dark' ? 'light' : 'dark';
    get().setThemePreference(next);
  },

  syncSystemTheme: () => {
    if (get().themePreference === 'system') {
      set({ theme: resolveThemePreference('system') });
    }
  },

  setLanguagePreference: (pref) => {
    const resolved = resolveLanguagePreference(pref);
    saveCachedLanguagePreference(pref);
    set((s) => ({
      languagePreference: pref,
      locale: resolved,
      settings: s.settings ? { ...s.settings, language: pref } : s.settings,
    }));
    const label = translate(resolved, `settings.lang.${pref}`);
    get().pushToast(
      translate(resolved, 'settings.langUpdatedToast', { label }),
      'ok'
    );
    void bridge
      .sys_update_settings({ language: pref })
      .then((updated) =>
        set((s) => ({
          settings: mergeSettingsPreservingMeta(s.settings, updated),
        }))
      )
      .catch(() => undefined);
  },

  syncSystemLanguage: () => {
    if (get().languagePreference === 'system') {
      set({ locale: resolveLanguagePreference('system') });
    }
  },

  toggleStageExpanded: () => set((s) => ({ stageExpanded: !s.stageExpanded })),

  setSidebarCollapsed: (sidebarCollapsed) => {
    saveSidebarCollapsed(sidebarCollapsed);
    set({ sidebarCollapsed });
  },

  toggleSidebarCollapsed: () => {
    const next = !get().sidebarCollapsed;
    saveSidebarCollapsed(next);
    set({ sidebarCollapsed: next });
  },

  setActiveView: (activeView) => set({ activeView }),

  setAiOpen: (aiOpen) => set({ aiOpen }),

  toggleAiOpen: () => set((s) => ({ aiOpen: !s.aiOpen })),

  setCommandPaletteOpen: (commandPaletteOpen) => set({ commandPaletteOpen }),

  openModal: (activeModal) => set({ activeModal }),

  openEditServerModal: (srv) =>
    set({ editingServer: srv, activeModal: 'editServer' }),

  openDeleteServerModal: (srv) =>
    set({ deletingServer: srv, activeModal: 'deleteServer' }),

  closeModal: () =>
    set({ activeModal: null, editingServer: null, deletingServer: null }),

  pushToast: (text, tone = 'info', scope = 'main') => {
    const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const effectiveScope: ToastScope = scope === 'ai' && get().aiOpen ? 'ai' : 'main';
    set((s) => {
      const otherScope = s.toasts.filter((item) => item.scope !== effectiveScope);
      const sameScope = s.toasts.filter((item) => item.scope === effectiveScope).slice(-1);
      return {
        toasts: [...otherScope, ...sameScope, { id, text, tone, scope: effectiveScope }],
      };
    });
    setTimeout(() => {
      get().dismissToast(id);
    }, 2800);
  },

  dismissToast: (id) =>
    set((s) => ({
      toasts: s.toasts.filter((t) => t.id !== id),
    })),

  // ---------------------------------------------------------------------------
  // Bootstrap & Tauri Event Listeners
  // ---------------------------------------------------------------------------

  bootstrap: async () => {
    try {
      const [network, servers, rules, rawSessions, settings, auditLogs] =
        await Promise.all([
          bridge.net_get_snapshot(),
          bridge.ssh_list_servers(),
          bridge.traffic_list_rules(),
          bridge.ai_list_sessions(),
          bridge.sys_get_settings(),
          bridge.sys_get_audit_logs(50, 0),
        ]);

      const deletedIds = loadDeletedSessionIds();
      const filteredSessions = rawSessions.filter((s) => !deletedIds.has(s.id));
      const sessions =
        filteredSessions.length > 0 ? filteredSessions : rawSessions;
      const themePref: ThemePreference = settings.theme ?? 'system';
      const resolvedTheme = resolveThemePreference(themePref);
      const langPref: LanguagePreference = settings.language ?? 'system';
      const resolvedLocale = resolveLanguagePreference(langPref);
      saveCachedLanguagePreference(langPref);

      set((s) => ({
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
        settings: mergeSettingsPreservingMeta(s.settings, settings),
        themePreference: themePref,
        theme: resolvedTheme,
        languagePreference: langPref,
        locale: resolvedLocale,
        auditLogs,
        initialized: true,
      }));
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  initEventListeners: async () => {
    if (!isTauriRuntime()) {
      return () => undefined;
    }

    const unlistenFns = await Promise.all([
      listen<NetworkSnapshot>('net:snapshot-changed', (event) => {
        set((s) => ({
          network: event.payload,
          benchTimedOutIds: pruneTimedOutIds(s.benchTimedOutIds, event.payload),
        }));
      }),
      listen<TrafficPolicyChangedEvent>('traffic:policy-changed', (event) => {
        const { target_host, policy } = event.payload;
        set((s) => ({
          trafficFrame: s.trafficFrame
            ? {
                ...s.trafficFrame,
                connections: s.trafficFrame.connections.map((c) =>
                  c.target_host === target_host ? { ...c, policy } : c
                ),
              }
            : null,
        }));
        void get().loadRules();
      }),
      listen<ServerOverview>('ssh:server-updated', (event) => {
        const updated = event.payload;
        set((s) => ({
          servers: upsertServer(s.servers, updated),
        }));
      }),
      listen<AppSettingsDto>('sys:settings-changed', (event) => {
        const next = event.payload;
        const themePref: ThemePreference = next.theme ?? get().themePreference;
        const langPref: LanguagePreference =
          next.language ?? get().languagePreference;
        saveCachedLanguagePreference(langPref);
        set((s) => ({
          settings: mergeSettingsPreservingMeta(s.settings, next),
          themePreference: themePref,
          theme: resolveThemePreference(themePref),
          languagePreference: langPref,
          locale: resolveLanguagePreference(langPref),
        }));
      }),
      listen<DaemonCoreExitedEvent>('daemon:core-exited', (event) => {
        const { exit_code, restarting, attempt } = event.payload;
        get().pushToast(
          restarting
            ? `代理内核异常退出 (code=${exit_code ?? '--'})，正在第 ${attempt} 次重启...`
            : `代理内核已退出 (code=${exit_code ?? '--'})`,
          restarting ? 'warn' : 'err'
        );
        void get().loadNetwork();
      }),
      listen<DaemonFailoverEvent>('daemon:failover', (event) => {
        const { group, from, to } = event.payload;
        get().pushToast(`线路故障切换 (${group}): ${from} → ${to}`, 'warn');
        void get().loadNetwork();
      }),
      listen<AuditLogDto>('sys:audit-logged', (event) => {
        const log = event.payload;
        set((s) => {
          if (s.auditLogs.some((item) => item.id === log.id)) {
            return s;
          }
          return { auditLogs: [log, ...s.auditLogs].slice(0, 100) };
        });
      }),
    ]);

    return () => {
      for (const unlisten of unlistenFns) {
        unlisten();
      }
    };
  },

  // ---------------------------------------------------------------------------
  // Network & Routes Actions
  // ---------------------------------------------------------------------------

  loadNetwork: async () => {
    try {
      const network = await bridge.net_get_snapshot();
      set((s) => ({
        network,
        benchTimedOutIds: pruneTimedOutIds(s.benchTimedOutIds, network),
      }));
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  setConnected: async (connected) => {
    try {
      const network = await bridge.net_set_connected(connected);
      set((s) => ({
        network,
        benchTimedOutIds: pruneTimedOutIds(s.benchTimedOutIds, network),
      }));
      get().pushToast(
        connected ? '全局加密隧道已启动' : '已断开全局代理保护',
        connected ? 'ok' : 'warn'
      );
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  setSystemProxyMode: async (enabled) => {
    if (get().proxySwitching || get().tunElevating) return;
    set({ proxySwitching: true });
    try {
      const network = await bridge.net_set_system_proxy(enabled);
      set((s) => ({
        network,
        benchTimedOutIds: pruneTimedOutIds(s.benchTimedOutIds, network),
      }));
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    } finally {
      set({ proxySwitching: false });
    }
  },

  setTunQuickMode: async (enabled) => {
    if (get().proxySwitching || get().tunElevating) return;
    set({ proxySwitching: true });
    try {
      if (!enabled) {
        set({ tunManualCommand: null });
        const network = await bridge.net_set_tun_enabled(false);
        set((s) => ({
          network,
          benchTimedOutIds: pruneTimedOutIds(s.benchTimedOutIds, network),
        }));
        await get().loadSettings();
        void get().loadTunStatus();
        return;
      }

      let handledByDaemonInstall = false;
      if (!get().tunStatus?.ready) {
        try {
          const daemon = await bridge.sys_get_daemon_status();
          if (!daemon.running && daemon.can_auto_install) {
            await bridge.sys_install_daemon();
            await get().updateSettings({ tun_mode: true });
            get().pushToast(translate(get().locale, 'settings.daemonInstallOk'), 'ok');
            handledByDaemonInstall = true;
          }
        } catch (err) {
          if (err instanceof AppErrorException || err instanceof Error) {
            // If install failed after attempting auto-install, fall through only when status probe itself is unsupported;
            // otherwise surface the error directly via toggleTunMode / toast.
            const msg = extractErrorMessage(err);
            if (msg.includes('wl-daemon') || msg.includes('授权') || msg.includes('pkexec')) {
              get().pushToast(msg, 'err');
              return;
            }
          }
        }
      }

      if (!handledByDaemonInstall) {
        await get().toggleTunMode(true);
      }

      if (get().settings?.tun_mode === true && !get().network?.connected) {
        await get().setConnected(true);
      }
    } finally {
      set({ proxySwitching: false });
    }
  },

  selectRoute: async (routeId) => {
    try {
      const network = await bridge.net_select_route(routeId);
      set((s) => ({
        network,
        benchTimedOutIds: pruneTimedOutIds(s.benchTimedOutIds, network),
      }));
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
    set((s) => {
      let nextTimedOut: Record<string, boolean> = {};
      if (routeIds !== null) {
        nextTimedOut = { ...s.benchTimedOutIds };
        for (const id of routeIds) {
          delete nextTimedOut[id];
        }
      }
      const targetIds = routeIds ?? (s.network?.routes.map((r) => r.id) ?? []);
      const nextPending: Record<string, boolean> = {};
      for (const id of targetIds) {
        nextPending[id] = true;
      }
      return {
        benchRunning: true,
        benchProgress: { done: 0, total: targetIds.length },
        benchTimedOutIds: nextTimedOut,
        benchPendingIds: nextPending,
      };
    });
    let totalCount = 0;
    let reachableCount = 0;
    try {
      await bridge.net_benchmark_routes(routeIds, (evt) => {
        if (evt.event === 'started') {
          totalCount = evt.data.total;
          set({ benchProgress: { done: 0, total: evt.data.total } });
        } else if (evt.event === 'node_result') {
          totalCount = Math.max(totalCount, evt.data.total);
          if (evt.data.latency_ms !== null) {
            reachableCount += 1;
          }
          set((s) => {
            const nextTimedOut = { ...s.benchTimedOutIds };
            if (evt.data.latency_ms === null) {
              nextTimedOut[evt.data.route_id] = true;
            } else {
              delete nextTimedOut[evt.data.route_id];
            }
            const nextPending = { ...s.benchPendingIds };
            delete nextPending[evt.data.route_id];
            if (!s.network) {
              return {
                benchProgress: { done: evt.data.done, total: evt.data.total },
                benchTimedOutIds: nextTimedOut,
                benchPendingIds: nextPending,
              };
            }
            return {
              benchProgress: { done: evt.data.done, total: evt.data.total },
              benchTimedOutIds: nextTimedOut,
              benchPendingIds: nextPending,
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
          set({ benchRunning: false, benchProgress: null, benchPendingIds: {} });
          if (totalCount === 0) {
            get().pushToast('没有可供测速的节点', 'info');
          } else if (reachableCount > 0) {
            get().pushToast(
              `测速完成：${reachableCount}/${totalCount} 个节点可达 (${evt.data.elapsed_ms} ms)`,
              'ok'
            );
          } else {
            get().pushToast(
              `测速完成：0/${totalCount} 个节点可达，请检查节点配置或网络 (${evt.data.elapsed_ms} ms)`,
              'warn'
            );
          }
        }
      });
    } catch (err) {
      set({ benchRunning: false, benchProgress: null, benchPendingIds: {} });
      get().pushToast(extractErrorMessage(err), 'err');
    } finally {
      if (get().benchRunning) {
        set({ benchRunning: false, benchProgress: null, benchPendingIds: {} });
      }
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
        servers: upsertServer(s.servers, srv),
        selectedServerId: srv.id,
      }));
      get().pushToast(`已纳管主机 ${srv.name} (${srv.host})`, 'ok');
      return srv;
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  updateServer: async (params) => {
    try {
      const updated = await bridge.ssh_update_server(params);
      set((s) => ({
        servers: upsertServer(s.servers, updated),
      }));
      void get().loadNetwork();
      get().pushToast(`已更新主机 ${updated.name}`, 'ok');
      return updated;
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
    set({ refreshingServerId: serverId });
    try {
      const updated = await bridge.ssh_refresh_telemetry(serverId);
      set((s) => ({
        refreshingServerId: null,
        servers: upsertServer(s.servers, updated),
      }));
      get().pushToast(`已刷新 ${updated.name} 实时遥测`, 'ok');
    } catch (err) {
      set({ refreshingServerId: null });
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  refreshAllServersTelemetrySilent: async () => {
    if (
      telemetryAutoRefreshInFlight ||
      (typeof document !== 'undefined' && document.visibilityState === 'hidden')
    ) {
      return;
    }
    const serverIds = get().servers.map((srv) => srv.id);
    if (serverIds.length === 0) return;

    telemetryAutoRefreshInFlight = true;
    try {
      for (let i = 0; i < serverIds.length; i += 3) {
        const batch = serverIds.slice(i, i + 3);
        const results = await Promise.allSettled(
          batch.map((id) => bridge.ssh_refresh_telemetry(id))
        );
        const updatedMap = new Map<string, ServerOverview>();
        results.forEach((res, idx) => {
          if (res.status === 'fulfilled') {
            updatedMap.set(batch[idx], res.value);
          }
        });
        if (updatedMap.size > 0) {
          set((s) => ({
            servers: s.servers.map((srv) => updatedMap.get(srv.id) ?? srv),
          }));
        }
      }
    } finally {
      telemetryAutoRefreshInFlight = false;
    }
  },

  reloadServerService: async (serverId, serviceName) => {
    const key = `${serverId}:${serviceName}`;
    set({ reloadingServiceKey: key });
    try {
      const updated = await bridge.ssh_reload_service(serverId, serviceName);
      set((s) => ({
        reloadingServiceKey: null,
        servers: upsertServer(s.servers, updated),
      }));
      get().pushToast(`已完成 ${updated.name} (${serviceName}) 安全重载`, 'ok');
    } catch (err) {
      set({ reloadingServiceKey: null });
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

  addTrafficRule: async (params) => {
    try {
      const rule = await bridge.traffic_add_rule(params);
      await get().loadRules();
      get().pushToast(`已添加分流规则「${rule.name}」`, 'ok');
      return rule;
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  deleteRule: async (ruleId) => {
    try {
      await bridge.traffic_delete_rule(ruleId);
      set((s) => ({
        rules: s.rules.filter((r) => r.id !== ruleId),
      }));
      get().pushToast('已删除分流规则', 'info');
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
      const rawSessions = await bridge.ai_list_sessions();
      const deletedIds = loadDeletedSessionIds();
      const filtered = rawSessions.filter((s) => !deletedIds.has(s.id));
      const aiSessions = filtered.length > 0 ? filtered : rawSessions;
      set({
        aiSessions,
        activeSessionId: aiSessions.some((s) => s.id === get().activeSessionId)
          ? get().activeSessionId
          : aiSessions[0]?.id ?? get().activeSessionId,
      });
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err', 'ai');
    }
  },

  createNewAiSession: async () => {
    try {
      const sess = await bridge.ai_create_session(get().aiScope);
      set((s) => ({
        aiSessions: [sess, ...s.aiSessions],
        activeSessionId: sess.id,
      }));
      get().pushToast('已开启新的 AI 运维会话', 'info', 'ai');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err', 'ai');
    }
  },

  selectAiSession: (sessionId) => {
    const target = get().aiSessions.find((s) => s.id === sessionId);
    if (!target) return;
    set({
      activeSessionId: sessionId,
      aiScope: target.default_scope ?? get().aiScope,
    });
  },

  deleteAiSession: async (sessionId) => {
    const remaining = get().aiSessions.filter((s) => s.id !== sessionId);
    const deleted = loadDeletedSessionIds();
    deleted.add(sessionId);
    saveDeletedSessionIds(deleted);

    if (remaining.length === 0) {
      set({ aiSessions: [] });
      await get().createNewAiSession();
      get().pushToast('已删除历史会话并创建新会话', 'info', 'ai');
      return;
    }

    const nextActive =
      get().activeSessionId === sessionId
        ? remaining[0].id
        : get().activeSessionId;
    set({
      aiSessions: remaining,
      activeSessionId: nextActive,
    });
    get().pushToast('已移除历史会话', 'info', 'ai');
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

    let streamErrorAppended = false;
    const appendErrorToSession = (reason: string) => {
      if (streamErrorAppended) return;
      streamErrorAppended = true;
      const errMsg = buildAiErrorMessage(
        activeSessionId,
        reason,
        trimmed,
        ctxToUse
      );
      set((s) => ({
        aiSessions: s.aiSessions.map((sess) =>
          sess.id === activeSessionId
            ? { ...sess, messages: [...sess.messages, errMsg] }
            : sess
        ),
      }));
    };

    const handleStreamEvent = (evt: AiStreamEvent) => {
      if (evt.event === 'error') {
        appendErrorToSession(evt.data.message);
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
    } catch (err) {
      const msg = extractErrorMessage(err);
      appendErrorToSession(msg);
      // Refresh audit logs because POLICY_FORBIDDEN writes an audit record
      void get().loadAuditLogs();
    } finally {
      set({ aiStreaming: false });
    }
  },

  approveAiPlan: async (planId, expectedSha256) => {
    const ownerSessionId =
      get().aiSessions.find((sess) =>
        sess.messages.some((m) => m.plan?.plan_id === planId)
      )?.id ?? get().activeSessionId;

    set((s) => ({
      aiStreaming: true,
      aiSessions: s.aiSessions.map((sess) =>
        sess.id === ownerSessionId
          ? {
              ...sess,
              messages: sess.messages.map((m) =>
                m.plan?.plan_id === planId
                  ? { ...m, plan: { ...m.plan, status: 'running' } }
                  : m
              ),
            }
          : sess
      ),
    }));
    let streamErrorAppended = false;
    const appendPlanError = (reason: string) => {
      if (streamErrorAppended) return;
      streamErrorAppended = true;
      const errMsg = buildAiErrorMessage(ownerSessionId, reason, '', null);
      set((s) => ({
        aiSessions: s.aiSessions.map((sess) =>
          sess.id === ownerSessionId
            ? { ...sess, messages: [...sess.messages, errMsg] }
            : sess
        ),
      }));
    };
    try {
      await bridge.ai_approve_plan(planId, expectedSha256, (evt) => {
        if (evt.event === 'error') {
          appendPlanError(evt.data.message);
          return;
        }
        set((s) => ({
          aiSessions: applyStreamEventToSessions(
            s.aiSessions,
            ownerSessionId,
            evt
          ),
        }));
        if (evt.event === 'plan_finished') {
          void Promise.all([
            get().loadNetwork(),
            get().loadServers(),
            get().loadAuditLogs(),
          ]);
          if (evt.data.status === 'completed') {
            get().pushToast('计划已批准并执行完成', 'ok', 'ai');
          } else if (evt.data.status === 'failed') {
            get().pushToast('计划执行失败，正在整理诊断结论', 'warn', 'ai');
          }
        }
      });
    } catch (err) {
      appendPlanError(extractErrorMessage(err));
      void get().loadAiSessions();
    } finally {
      set({ aiStreaming: false });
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
      get().pushToast('已取消执行计划', 'info', 'ai');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err', 'ai');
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
      get().pushToast('已熔断中止正在执行的任务', 'warn', 'ai');
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err', 'ai');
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
      const themePref: ThemePreference = settings.theme ?? get().themePreference;
      const langPref: LanguagePreference =
        settings.language ?? get().languagePreference;
      saveCachedLanguagePreference(langPref);
      set((s) => ({
        settings: mergeSettingsPreservingMeta(s.settings, settings),
        themePreference: themePref,
        theme: resolveThemePreference(themePref),
        languagePreference: langPref,
        locale: resolveLanguagePreference(langPref),
      }));
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
    }
  },

  updateSettings: async (patch) => {
    try {
      const updated = await bridge.sys_update_settings(patch);
      const nextThemePref: ThemePreference =
        patch.theme ?? updated.theme ?? get().themePreference;
      const nextLangPref: LanguagePreference =
        patch.language ?? updated.language ?? get().languagePreference;
      saveCachedLanguagePreference(nextLangPref);
      set((s) => ({
        settings: mergeSettingsPreservingMeta(s.settings, updated),
        themePreference: nextThemePref,
        theme: resolveThemePreference(nextThemePref),
        languagePreference: nextLangPref,
        locale: resolveLanguagePreference(nextLangPref),
      }));
      if (typeof patch.tun_mode === 'boolean' || typeof patch.auto_failover === 'boolean') {
        void get().loadNetwork();
      }
      return true;
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      return false;
    }
  },

  loadTunStatus: async () => {
    try {
      const tunStatus = await bridge.sys_get_tun_status();
      set({
        tunStatus,
        tunManualCommand: tunStatus.ready ? null : get().tunManualCommand,
      });
    } catch {
      // ignore non-fatal probe errors
    }
  },

  toggleTunMode: async (enabled) => {
    if (!enabled) {
      set({ tunManualCommand: null });
      await get().updateSettings({ tun_mode: false });
      void get().loadTunStatus();
      return;
    }

    if (get().tunElevating) return;
    set({ tunElevating: true });
    try {
      const current = get().tunStatus ?? (await bridge.sys_get_tun_status());
      set({ tunStatus: current });
      if (current.ready) {
        const ok = await get().updateSettings({ tun_mode: true });
        if (ok) {
          get().pushToast('已开启 TUN 虚拟网卡接管模式', 'ok');
        }
        void get().loadTunStatus();
        return;
      }

      const res = await bridge.sys_enable_tun_with_elevation();
      set({
        tunStatus: res.tun_status,
        tunManualCommand:
          res.status === 'needs_manual'
            ? (res.tun_status.manual_command ?? null)
            : null,
      });
      if (res.status === 'enabled') {
        await Promise.all([get().loadSettings(), get().loadNetwork()]);
        get().pushToast(res.message, 'ok');
      } else if (res.status === 'relaunching') {
        get().pushToast(res.message, 'ok');
      } else {
        get().pushToast(res.message, 'info');
      }
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'info');
    } finally {
      set({ tunElevating: false });
    }
  },

  saveSecret: async (kind, id, plaintextSecret) => {
    try {
      const refId = await bridge.sys_set_secret(kind, id, plaintextSecret);
      await get().loadSettings();
      set((s) => ({
        settings: s.settings
          ? {
              ...s.settings,
              configured_secrets: {
                ...(s.settings.configured_secrets ?? {}),
                [`${kind}:${id}`]: true,
              },
            }
          : s.settings,
      }));
      get().pushToast(`凭证已加密写入系统钥匙串 (${refId})`, 'ok');
      return refId;
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  upsertAiProvider: async (input) => {
    try {
      const saved = await bridge.ai_upsert_provider(input);
      await get().loadSettings();
      get().pushToast(`已保存 AI 供应商「${saved.name}」`, 'ok');
      return saved;
    } catch (err) {
      get().pushToast(extractErrorMessage(err), 'err');
      throw err;
    }
  },

  deleteAiProvider: async (id) => {
    try {
      await bridge.ai_delete_provider(id);
      await get().loadSettings();
      get().pushToast('已删除 AI 供应商配置', 'info');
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
      saveDeletedSessionIds(new Set());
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
};
});
