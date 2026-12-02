import React, { useEffect, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Select from '@radix-ui/react-select';
import * as Switch from '@radix-ui/react-switch';
import {
  Activity,
  Check,
  ChevronDown,
  ChevronRight,
  Download,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { bridge, isTauriRuntime } from '@/api/bridge';
import { useAppStore } from '@/store/useAppStore';
import { detectSystemLocale, useI18n } from '@/i18n';
import { InfoHint } from '@/components/InfoHint';
import { shortcutLabel } from '@/components/Icons';
import {
  AppErrorException,
  formatAppError,
  type AiProtocol,
  type AiProviderProfile,
  type ApprovalDecision,
  type DaemonStatusDto,
  type LanguagePreference,
  type RiskLevel,
  type TelemetryRefreshIntervalSec,
  type ThemePreference,
} from '@/types/ipc';
import '@/styles/views.css';

const PROTOCOL_OPTIONS: Array<{
  id: AiProtocol;
  label: string;
  shortLabel: string;
  placeholderUrl: string;
  placeholderModel: string;
}> = [
  {
    id: 'open_ai_chat',
    label: 'OpenAI Chat (/v1/chat/completions)',
    shortLabel: 'OpenAI Chat',
    placeholderUrl: 'https://api.openai.com/v1',
    placeholderModel: 'gpt-4o',
  },
  {
    id: 'open_ai_responses',
    label: 'OpenAI Responses (/v1/responses)',
    shortLabel: 'Responses',
    placeholderUrl: 'https://api.openai.com/v1',
    placeholderModel: 'gpt-4.1',
  },
  {
    id: 'claude',
    label: 'Claude (/v1/messages)',
    shortLabel: 'Claude',
    placeholderUrl: 'https://api.anthropic.com/v1',
    placeholderModel: 'claude-3-7-sonnet-latest',
  },
  {
    id: 'gemini',
    label: 'Gemini (:streamGenerateContent)',
    shortLabel: 'Gemini',
    placeholderUrl: 'https://generativelanguage.googleapis.com/v1beta',
    placeholderModel: 'gemini-2.5-pro',
  },
  {
    id: 'ollama',
    label: 'Ollama (/api/chat)',
    shortLabel: 'Ollama',
    placeholderUrl: 'http://127.0.0.1:11434',
    placeholderModel: 'qwen2.5:14b',
  },
];

function protocolShortLabel(protocol: AiProtocol): string {
  return PROTOCOL_OPTIONS.find((p) => p.id === protocol)?.shortLabel ?? protocol;
}

function formatPlatformName(platform: string): string {
  const norm = platform.trim().toLowerCase();
  switch (norm) {
    case 'macos':
    case 'darwin':
      return 'macOS';
    case 'windows':
    case 'win32':
      return 'Windows';
    case 'linux':
      return 'Linux';
    case 'android':
      return 'Android';
    case 'ios':
      return 'iOS';
    default:
      return platform ? platform.charAt(0).toUpperCase() + platform.slice(1) : 'Device';
  }
}

function formatRelTime(unixSec: number): string {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
  if (diff < 60) return '刚刚';
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
}

function formatTimeClock(unixSec: number): string {
  const d = new Date(unixSec * 1000);
  return d.toLocaleTimeString('zh-CN', { hour12: false });
}

function riskBadgeMeta(risk: RiskLevel): { cls: string; label: string } {
  switch (risk) {
    case 'read_only':
      return { cls: 'info', label: '只读' };
    case 'forbidden':
      return { cls: 'err', label: '拦截' };
    case 'mutation':
    default:
      return { cls: 'warn', label: '变更' };
  }
}

function decisionLabel(d: ApprovalDecision): string {
  switch (d) {
    case 'manual_approved':
      return '人工批准';
    case 'auto_readonly':
      return '只读放行';
    case 'auto_unrestricted':
      return '自动放行';
    case 'rejected':
      return '策略拦截';
    case 'cancelled':
      return '已取消';
    case 'aborted':
      return '熔断中止';
  }
}

const THEME_OPTIONS: Array<{
  id: ThemePreference;
  labelKey: 'settings.theme.light' | 'settings.theme.dark' | 'settings.theme.system';
}> = [
  { id: 'light', labelKey: 'settings.theme.light' },
  { id: 'dark', labelKey: 'settings.theme.dark' },
  { id: 'system', labelKey: 'settings.theme.system' },
];

const LANGUAGE_OPTIONS: Array<{
  id: LanguagePreference;
  labelKey: 'settings.lang.system' | 'settings.lang.zh_cn' | 'settings.lang.en_us';
}> = [
  { id: 'system', labelKey: 'settings.lang.system' },
  { id: 'zh_cn', labelKey: 'settings.lang.zh_cn' },
  { id: 'en_us', labelKey: 'settings.lang.en_us' },
];

const TELEMETRY_INTERVAL_OPTIONS: Array<{
  sec: TelemetryRefreshIntervalSec;
  label: string;
}> = [
  { sec: 15, label: '15s' },
  { sec: 30, label: '30s' },
  { sec: 60, label: '60s' },
  { sec: 300, label: '5min' },
  { sec: 900, label: '15min' },
];

export const SettingsView: React.FC = () => {
  const os = useAppStore((s) => s.os);
  const themePreference = useAppStore((s) => s.themePreference);
  const network = useAppStore((s) => s.network);
  const settings = useAppStore((s) => s.settings);
  const auditLogs = useAppStore((s) => s.auditLogs);

  const setThemePreference = useAppStore((s) => s.setThemePreference);
  const { languagePreference, setLanguagePreference, t } = useI18n();
  const openModal = useAppStore((s) => s.openModal);
  const refreshSubscription = useAppStore((s) => s.refreshSubscription);
  const deleteSubscription = useAppStore((s) => s.deleteSubscription);
  const updateSettings = useAppStore((s) => s.updateSettings);
  const tunStatus = useAppStore((s) => s.tunStatus);
  const tunElevating = useAppStore((s) => s.tunElevating);
  const tunManualCommand = useAppStore((s) => s.tunManualCommand);
  const loadTunStatus = useAppStore((s) => s.loadTunStatus);
  const toggleTunMode = useAppStore((s) => s.toggleTunMode);
  const upsertAiProvider = useAppStore((s) => s.upsertAiProvider);
  const deleteAiProvider = useAppStore((s) => s.deleteAiProvider);
  const loadAuditLogs = useAppStore((s) => s.loadAuditLogs);
  const resetDemo = useAppStore((s) => s.resetDemo);
  const pushToast = useAppStore((s) => s.pushToast);

  const isTauri = isTauriRuntime();
  const subscriptions = network?.subscriptions ?? [];
  const devices = settings?.sync_status?.devices ?? [];
  const aiProviders = settings?.ai_providers ?? [];
  const aiModel = settings?.ai_model ?? (aiProviders[0] ? `profile:${aiProviders[0].id}` : '');

  const [providerFormOpen, setProviderFormOpen] = useState(false);
  const [editingProviderId, setEditingProviderId] = useState<string | null>(null);
  const [formProtocol, setFormProtocol] = useState<AiProtocol>('open_ai_chat');
  const [formName, setFormName] = useState('');
  const [formBaseUrl, setFormBaseUrl] = useState('');
  const [formModel, setFormModel] = useState('');
  const [formApiKey, setFormApiKey] = useState('');
  const [savingProvider, setSavingProvider] = useState(false);
  const [confirmDeleteProviderId, setConfirmDeleteProviderId] = useState<string | null>(null);

  const [syncEndpointDraft, setSyncEndpointDraft] = useState(
    () => settings?.sync_endpoint ?? ''
  );
  const [testingConn, setTestingConn] = useState(false);
  const [testingProviderId, setTestingProviderId] = useState<string | null>(null);
  const [connProbeResult, setConnProbeResult] = useState<{
    ok: boolean;
    text: string;
  } | null>(null);
  const [expandedAuditId, setExpandedAuditId] = useState<number | null>(null);
  const [auditLimit, setAuditLimit] = useState<number>(10);
  const [exportingLogs, setExportingLogs] = useState(false);
  const [daemonStatus, setDaemonStatus] = useState<DaemonStatusDto | null>(null);
  const [installingDaemon, setInstallingDaemon] = useState(false);
  const [confirmDeleteSubId, setConfirmDeleteSubId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void bridge
      .sys_get_daemon_status()
      .then((res) => {
        if (active) setDaemonStatus(res);
      })
      .catch(() => {
        // ignore daemon status probe error on non-Linux or shutdown
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    setSyncEndpointDraft(settings?.sync_endpoint ?? '');
  }, [settings?.sync_endpoint]);

  useEffect(() => {
    void loadTunStatus();
  }, [loadTunStatus]);

  const activeProtocolMeta =
    PROTOCOL_OPTIONS.find((p) => p.id === formProtocol) ?? PROTOCOL_OPTIONS[0];

  const openAddProviderForm = () => {
    setEditingProviderId(null);
    setFormProtocol('open_ai_chat');
    setFormName('');
    setFormBaseUrl('');
    setFormModel('');
    setFormApiKey('');
    setConnProbeResult(null);
    setProviderFormOpen(true);
  };

  const openEditProviderForm = (prof: AiProviderProfile) => {
    setEditingProviderId(prof.id);
    setFormProtocol(prof.protocol);
    setFormName(prof.name);
    setFormBaseUrl(prof.base_url);
    setFormModel(prof.model);
    setFormApiKey('');
    setConnProbeResult(null);
    setProviderFormOpen(true);
  };

  const handleSaveProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    if (savingProvider) return;
    setSavingProvider(true);
    try {
      await upsertAiProvider({
        id: editingProviderId,
        name: formName.trim(),
        protocol: formProtocol,
        base_url: formBaseUrl.trim(),
        model: formModel.trim(),
        api_key: formApiKey.trim() || null,
      });
      setProviderFormOpen(false);
      setEditingProviderId(null);
      setFormApiKey('');
    } catch {
      // toast handled by store
    } finally {
      setSavingProvider(false);
    }
  };

  const handleTestProvider = async (target?: AiProviderProfile) => {
    if (testingConn) return;
    setTestingConn(true);
    setTestingProviderId(target?.id ?? '__form__');
    setConnProbeResult(null);

    try {
      const msg = target
        ? await bridge.ai_test_provider(
            target.id,
            target.base_url,
            target.model,
            null,
            target.protocol
          )
        : await bridge.ai_test_provider(
            editingProviderId ?? formProtocol,
            formBaseUrl.trim() || null,
            formModel.trim() || null,
            formApiKey.trim() || null,
            formProtocol
          );
      setConnProbeResult({ ok: true, text: msg });
      pushToast('AI 端点连通性与鉴权校验通过', 'ok');
    } catch (err) {
      const msg =
        err instanceof AppErrorException
          ? formatAppError(err.appError)
          : err instanceof Error
            ? err.message
            : String(err);
      setConnProbeResult({ ok: false, text: msg });
      pushToast(msg, 'warn');
    } finally {
      setTestingConn(false);
      setTestingProviderId(null);
    }
  };

  const handleSaveSyncEndpoint = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = syncEndpointDraft.trim();
    if (trimmed && !/^https?:\/\/.+/i.test(trimmed)) {
      pushToast('同步服务器地址须为有效的 http(s):// URL', 'warn');
      return;
    }
    await updateSettings({ sync_endpoint: trimmed || null });
    pushToast(trimmed ? '已保存远端同步服务器地址' : '已清除远端同步地址（仅本地快照）', 'ok');
  };

  const detectedLocaleLabel =
    detectSystemLocale() === 'zh_cn'
      ? t('settings.lang.zh_cn')
      : t('settings.lang.en_us');
  const telemetryAutoRefresh = settings?.telemetry_auto_refresh ?? false;
  const telemetryIntervalSec: TelemetryRefreshIntervalSec =
    settings?.telemetry_refresh_interval_secs ?? 60;
  const visibleAuditLogs = auditLogs.slice(0, auditLimit);

  const handleExportAuditLogs = async () => {
    if (exportingLogs) return;
    setExportingLogs(true);
    try {
      const res = await bridge.sys_export_audit_logs();
      pushToast(
        t('settings.exportLogsOk', { count: res.count, path: res.path }),
        'ok'
      );
    } catch (err) {
      const msg =
        err instanceof AppErrorException
          ? formatAppError(err.appError)
          : err instanceof Error
            ? err.message
            : String(err);
      pushToast(msg, 'err');
    } finally {
      setExportingLogs(false);
    }
  };

  const handleInstallDaemon = async () => {
    if (installingDaemon) return;
    setInstallingDaemon(true);
    try {
      const status = await bridge.sys_install_daemon();
      setDaemonStatus(status);
      pushToast(t('settings.daemonInstallOk'), 'ok');
      await updateSettings({ tun_mode: true });
    } catch (err) {
      const msg =
        err instanceof AppErrorException
          ? formatAppError(err.appError)
          : err instanceof Error
            ? err.message
            : String(err);
      pushToast(msg, 'err');
    } finally {
      setInstallingDaemon(false);
    }
  };

  return (
    <div className="settings-wrap">
      {/* Appearance & Language */}
      <section className="settings-section">
        <div className="settings-section-head">
          <span>{t('settings.secAppearance')}</span>
        </div>
        <div className="settings-card">
          <div className="setting-row">
            <div>
              <div className="setting-title">
                <span>{t('settings.themeTitle')}</span>
                <InfoHint text={t('settings.themeSub')} />
              </div>
            </div>
            <div
              className="seg-control"
              role="radiogroup"
              aria-label={t('settings.themeTitle')}
            >
              {THEME_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  role="radio"
                  aria-checked={themePreference === opt.id}
                  className={`seg-btn${themePreference === opt.id ? ' active' : ''}`}
                  onClick={() => setThemePreference(opt.id)}
                >
                  {t(opt.labelKey)}
                </button>
              ))}
            </div>
          </div>

          <div className="setting-row">
            <div>
              <div className="setting-title">
                <span>{t('settings.langTitle')}</span>
                <InfoHint
                  text={
                    languagePreference === 'system'
                      ? t('settings.langSubSystem', { resolved: detectedLocaleLabel })
                      : t('settings.langSubFixed')
                  }
                />
              </div>
            </div>
            <div
              className="seg-control"
              role="radiogroup"
              aria-label={t('settings.langTitle')}
            >
              {LANGUAGE_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  role="radio"
                  aria-checked={languagePreference === opt.id}
                  className={`seg-btn${languagePreference === opt.id ? ' active' : ''}`}
                  onClick={() => setLanguagePreference(opt.id)}
                >
                  {t(opt.labelKey)}
                </button>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Multi-device E2EE Sync */}
      <section className="settings-section">
        <div className="settings-section-head">
          <div className="settings-section-title-group">
            <span>{t('settings.secSync')}</span>
            <span className="source-pill">
              {settings?.sync_status?.cipher ?? 'Argon2id + XChaCha20-Poly1305'}
            </span>
            <span className="mono tabular" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
              rev.{settings?.sync_status?.revision ?? 0}
            </span>
          </div>
        </div>

        <div className="settings-card">
          <div className="setting-row">
            <div style={{ minWidth: 0, flex: 1 }}>
              <div className="setting-title">
                <span>{t('settings.syncEndpointTitle')}</span>
                <InfoHint text={t('settings.syncEndpointSub')} />
              </div>
            </div>
            <form className="secret-input-row" onSubmit={handleSaveSyncEndpoint}>
              <input
                type="text"
                inputMode="url"
                className="secret-input"
                placeholder="https://sync.example.com/v1"
                aria-label={t('settings.syncEndpointTitle')}
                value={syncEndpointDraft}
                onChange={(e) => setSyncEndpointDraft(e.target.value)}
                spellCheck={false}
                autoComplete="off"
              />
              <button type="submit" className="btn btn-ghost btn-compact">
                <span>{t('settings.save')}</span>
              </button>
            </form>
          </div>

          {devices.map((d) => (
            <div key={d.device_id} className="setting-row">
              <div>
                <div className="setting-title">{d.device_name}</div>
                <div className="setting-sub">
                  {formatPlatformName(d.platform)} · rev.{d.last_revision}
                </div>
              </div>
              <span className="mono tabular" style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                {d.is_current ? t('settings.currentDevice') : formatRelTime(d.last_sync_at)}
              </span>
            </div>
          ))}
        </div>
      </section>

      {/* Server Telemetry Auto-Refresh */}
      <section className="settings-section" data-testid="telemetry-refresh-section">
        <div className="settings-section-head">
          <span>{t('settings.secTelemetry')}</span>
        </div>
        <div className="settings-card">
          <div className="setting-row">
            <div>
              <div className="setting-title">
                <span>{t('settings.telemetryAutoTitle')}</span>
                <InfoHint text={t('settings.telemetryAutoSub')} />
              </div>
            </div>
            <Switch.Root
              className="radix-switch-root"
              checked={telemetryAutoRefresh}
              onCheckedChange={(checked) =>
                void updateSettings({ telemetry_auto_refresh: checked })
              }
              aria-label={t('settings.telemetryAutoTitle')}
            >
              <Switch.Thumb className="radix-switch-thumb" />
            </Switch.Root>
          </div>

          {telemetryAutoRefresh && (
            <div className="setting-row">
              <div>
                <div className="setting-title">
                  <span>{t('settings.telemetryIntervalTitle')}</span>
                  <InfoHint text={t('settings.telemetryIntervalSub')} />
                </div>
              </div>
              <div
                className="seg-control"
                role="radiogroup"
                aria-label={t('settings.telemetryIntervalTitle')}
              >
                {TELEMETRY_INTERVAL_OPTIONS.map((opt) => (
                  <button
                    key={opt.sec}
                    type="button"
                    role="radio"
                    aria-checked={telemetryIntervalSec === opt.sec}
                    className={`seg-btn mono${telemetryIntervalSec === opt.sec ? ' active' : ''}`}
                    onClick={() =>
                      void updateSettings({ telemetry_refresh_interval_secs: opt.sec })
                    }
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Subscription Manager */}
      <section className="settings-section">
        <div className="settings-section-head">
          <span>{t('settings.secSubs')}</span>
          <button
            type="button"
            className="btn btn-ghost btn-compact"
            onClick={() => openModal('importSub')}
          >
            <Plus size={12} aria-hidden="true" />
            <span>{t('settings.importSub')}</span>
          </button>
        </div>
        <div className="settings-card">
          {subscriptions.length > 0 ? (
            subscriptions.map((sub) => (
              <div key={sub.id} className="setting-row">
                <div style={{ minWidth: 0, paddingRight: 12 }}>
                  <div className="setting-title">{sub.name}</div>
                  <div className="setting-sub mono" title={sub.url_masked}>
                    {sub.url_masked}
                  </div>
                </div>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 6,
                    flexShrink: 0,
                  }}
                >
                  <span
                    className="tabular"
                    style={{
                      fontSize: 12,
                      color: 'var(--ink-muted)',
                      marginRight: 4,
                    }}
                  >
                    {t('settings.nodeCount', { count: sub.node_count })} ({formatRelTime(sub.updated_at)})
                  </span>
                  <button
                    type="button"
                    className="table-action-btn"
                    onClick={() => void refreshSubscription(sub.id)}
                  >
                    {t('settings.refreshSub')}
                  </button>
                  {confirmDeleteSubId === sub.id ? (
                    <div
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 6,
                      }}
                    >
                      <span style={{ fontSize: 12, color: 'var(--err)' }}>
                        {t('settings.confirmDelSub')}
                      </span>
                      <button
                        type="button"
                        className="table-action-btn"
                        style={{
                          color: 'var(--err)',
                          borderColor: 'var(--err)',
                        }}
                        onClick={() => {
                          setConfirmDeleteSubId(null);
                          void deleteSubscription(sub.id);
                        }}
                      >
                        {t('settings.confirm')}
                      </button>
                      <button
                        type="button"
                        className="table-action-btn"
                        onClick={() => setConfirmDeleteSubId(null)}
                      >
                        {t('settings.cancel')}
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      className="table-action-btn"
                      title={t('settings.confirm')}
                      aria-label={`${sub.name}`}
                      style={{ color: 'var(--err)' }}
                      onClick={() => setConfirmDeleteSubId(sub.id)}
                    >
                      <Trash2 size={12} aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>
            ))
          ) : (
            <div className="setting-row">
              <div className="setting-sub">{t('settings.noSubs')}</div>
            </div>
          )}
        </div>
      </section>

      {/* AI Engine & Safety Boundaries */}
      <section className="settings-section">
        <div className="settings-section-head">
          <span>{t('settings.secAi')}</span>
          <button
            type="button"
            className="btn btn-ghost btn-compact"
            onClick={openAddProviderForm}
          >
            <span className="icon-slot">
              <Plus size={12} aria-hidden="true" />
            </span>
            <span>添加供应商</span>
          </button>
        </div>

        <div className="settings-card">
          {connProbeResult && !providerFormOpen && (
            <div
              className={`conn-probe-banner ${connProbeResult.ok ? 'ok' : 'warn'}`}
            >
              {connProbeResult.text}
            </div>
          )}

          <div className="setting-row">
            <div>
              <div className="setting-title">
                <span>{t('settings.defaultModel')}</span>
                <InfoHint text="选择右侧 AI 助手与巡检默认使用的自定义供应商及模型" />
              </div>
            </div>
            {aiProviders.length > 0 ? (
              <Select.Root
                value={
                  aiProviders.some((p) => `profile:${p.id}` === aiModel)
                    ? aiModel
                    : `profile:${aiProviders[0].id}`
                }
                onValueChange={(val) => {
                  const chosen = aiProviders.find((p) => `profile:${p.id}` === val);
                  void updateSettings({ ai_model: val }).then((ok) => {
                    if (ok && chosen) {
                      pushToast(`默认模型已切换至 ${chosen.name} (${chosen.model})`, 'ok');
                    }
                  });
                }}
              >
                <Select.Trigger
                  className="radix-select-trigger"
                  aria-label="默认推理模型"
                >
                  <Select.Value />
                  <Select.Icon>
                    <ChevronDown size={12} aria-hidden="true" />
                  </Select.Icon>
                </Select.Trigger>
                <Select.Portal>
                  <Select.Content
                    className="radix-select-content"
                    position="popper"
                    sideOffset={4}
                  >
                    <Select.Viewport className="radix-select-viewport">
                      {aiProviders.map((p) => (
                        <Select.Item
                          key={p.id}
                          value={`profile:${p.id}`}
                          className="radix-select-item"
                        >
                          <Select.ItemText>
                            {p.name} · {p.model}
                          </Select.ItemText>
                          <Select.ItemIndicator className="radix-select-item-indicator">
                            <Check size={12} aria-hidden="true" />
                          </Select.ItemIndicator>
                        </Select.Item>
                      ))}
                    </Select.Viewport>
                  </Select.Content>
                </Select.Portal>
              </Select.Root>
            ) : (
              <span className="setting-sub">尚未添加，点击右上角添加供应商</span>
            )}
          </div>

          {aiProviders.map((p) => {
            const isSelected = aiModel === `profile:${p.id}`;
            const isTestingRow = testingConn && testingProviderId === p.id;
            const missingKey = !p.has_api_key && p.protocol !== 'ollama';
            return (
              <div key={p.id} className="setting-row ai-provider-row">
                <div className="ai-provider-info">
                  <div className="ai-provider-head">
                    <span
                      className={`status-dot ${isSelected ? 'dot-ok' : 'dot-muted'}`}
                    />
                    <span className="ai-provider-name">{p.name}</span>
                    <span className="ai-provider-proto mono">
                      {protocolShortLabel(p.protocol)}
                    </span>
                    {missingKey && (
                      <span className="ai-provider-key-warn">缺密钥</span>
                    )}
                  </div>
                  <div className="setting-sub mono ai-provider-meta">
                    {p.model} · {p.base_url}
                    {p.has_api_key ? ' · 已配密钥' : ''}
                  </div>
                </div>

                <div className="ai-provider-actions">
                  <button
                    type="button"
                    className="table-action-btn"
                    disabled={testingConn}
                    onClick={() => void handleTestProvider(p)}
                  >
                    <span className={`icon-slot${isTestingRow ? ' spin' : ''}`}>
                      <Activity size={11} aria-hidden="true" />
                    </span>
                    <span>{isTestingRow ? '测试中' : '测试'}</span>
                  </button>
                  <button
                    type="button"
                    className="table-action-btn ai-provider-icon-btn"
                    title={`编辑 ${p.name}`}
                    aria-label={`编辑 ${p.name}`}
                    onClick={() => openEditProviderForm(p)}
                  >
                    <Pencil size={12} aria-hidden="true" />
                  </button>
                  {confirmDeleteProviderId === p.id ? (
                    <>
                      <button
                        type="button"
                        className="table-action-btn"
                        style={{ color: 'var(--err)', borderColor: 'var(--err)' }}
                        onClick={() => {
                          setConfirmDeleteProviderId(null);
                          void deleteAiProvider(p.id);
                        }}
                      >
                        删除
                      </button>
                      <button
                        type="button"
                        className="table-action-btn"
                        onClick={() => setConfirmDeleteProviderId(null)}
                      >
                        取消
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="table-action-btn ai-provider-icon-btn"
                      title={`删除 ${p.name}`}
                      aria-label={`删除 ${p.name}`}
                      style={{ color: 'var(--err)' }}
                      onClick={() => setConfirmDeleteProviderId(p.id)}
                    >
                      <Trash2 size={12} aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>
            );
          })}

          <div className="setting-row">
            <div>
              <div className="setting-title">
                <span>{t('settings.requireApproval')}</span>
                <InfoHint text={t('settings.requireApprovalSub')} />
              </div>
            </div>
            <Switch.Root
              className="radix-switch-root"
              checked={settings?.require_approval ?? true}
              onCheckedChange={(checked) =>
                void updateSettings({ require_approval: checked })
              }
              aria-label={t('settings.requireApproval')}
            >
              <Switch.Thumb className="radix-switch-thumb" />
            </Switch.Root>
          </div>

          <div className="setting-row">
            <div>
              <div className="setting-title">
                <span>{t('settings.readonlyAuto')}</span>
                <InfoHint text={t('settings.readonlyAutoSub')} />
              </div>
            </div>
            <Switch.Root
              className="radix-switch-root"
              checked={settings?.readonly_auto ?? true}
              onCheckedChange={(checked) =>
                void updateSettings({ readonly_auto: checked })
              }
              aria-label={t('settings.readonlyAuto')}
            >
              <Switch.Thumb className="radix-switch-thumb" />
            </Switch.Root>
          </div>
        </div>
      </section>

      {/* Add / Edit AI Provider Modal */}
      <Dialog.Root
        open={providerFormOpen}
        onOpenChange={(open) => {
          setProviderFormOpen(open);
          if (!open) {
            setEditingProviderId(null);
            setFormApiKey('');
            setConnProbeResult(null);
          }
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="radix-dialog-overlay" />
          <Dialog.Content
            className="radix-dialog-content ai-provider-modal"
            aria-describedby={undefined}
          >
            <div className="modal-head">
              <Dialog.Title className="modal-title">
                {editingProviderId ? '编辑 AI 供应商' : '添加 AI 供应商'}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  className="icon-close-btn"
                  type="button"
                  aria-label="关闭弹窗"
                >
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>

            <form onSubmit={handleSaveProvider}>
              <div className="modal-body">
                {connProbeResult && (
                  <div
                    className={`conn-probe-banner ${connProbeResult.ok ? 'ok' : 'warn'}`}
                  >
                    {connProbeResult.text}
                  </div>
                )}

                <div>
                  <span className="field-label">协议规则</span>
                  <div
                    className="ai-proto-seg"
                    role="radiogroup"
                    aria-label="协议规则"
                  >
                    {PROTOCOL_OPTIONS.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        role="radio"
                        aria-checked={formProtocol === opt.id}
                        className={`ai-proto-seg-btn${
                          formProtocol === opt.id ? ' active' : ''
                        }`}
                        onClick={() => setFormProtocol(opt.id)}
                      >
                        {opt.shortLabel}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <label className="field-label" htmlFor="aiProviderNameInput">
                    站点名称
                  </label>
                  <input
                    id="aiProviderNameInput"
                    type="text"
                    className="field-input"
                    placeholder="如 Gemini Antigravity / 本地 Ollama"
                    value={formName}
                    onChange={(e) => setFormName(e.target.value)}
                    required
                  />
                </div>

                <div>
                  <label className="field-label" htmlFor="aiProviderUrlInput">
                    站点或端点 URL
                  </label>
                  <input
                    id="aiProviderUrlInput"
                    type="text"
                    inputMode="url"
                    className="field-input mono"
                    placeholder={activeProtocolMeta.placeholderUrl}
                    value={formBaseUrl}
                    onChange={(e) => setFormBaseUrl(e.target.value)}
                    spellCheck={false}
                    autoComplete="off"
                    required
                  />
                </div>

                <div className="ai-modal-row">
                  <div>
                    <label className="field-label" htmlFor="aiProviderModelInput">
                      模型 ID
                    </label>
                    <input
                      id="aiProviderModelInput"
                      type="text"
                      className="field-input mono"
                      placeholder={activeProtocolMeta.placeholderModel}
                      value={formModel}
                      onChange={(e) => setFormModel(e.target.value)}
                      spellCheck={false}
                      autoComplete="off"
                      required
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="aiProviderKeyInput">
                      API Key{formProtocol === 'ollama' ? '（可选）' : ''}
                    </label>
                    <input
                      id="aiProviderKeyInput"
                      type="password"
                      className="field-input mono"
                      placeholder={
                        editingProviderId
                          ? '留空保留原密钥'
                          : formProtocol === 'ollama'
                            ? '可留空或填密钥'
                            : 'sk-… / AIza…'
                      }
                      value={formApiKey}
                      onChange={(e) => setFormApiKey(e.target.value)}
                      spellCheck={false}
                      autoComplete="off"
                    />
                  </div>
                </div>
              </div>

              <div className="modal-foot ai-modal-foot">
                <button
                  type="button"
                  className="btn btn-ghost btn-compact"
                  disabled={testingConn || !formBaseUrl.trim()}
                  onClick={() => void handleTestProvider()}
                >
                  <span
                    className={`icon-slot${
                      testingConn && testingProviderId === '__form__' ? ' spin' : ''
                    }`}
                  >
                    <Activity size={12} aria-hidden="true" />
                  </span>
                  <span>
                    {testingConn && testingProviderId === '__form__'
                      ? t('settings.testing')
                      : t('settings.testConn')}
                  </span>
                </button>
                <div className="ai-modal-foot-right">
                  <button
                    type="button"
                    className="btn btn-ghost"
                    onClick={() => setProviderFormOpen(false)}
                  >
                    取消
                  </button>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={
                      savingProvider ||
                      !formName.trim() ||
                      !formBaseUrl.trim() ||
                      !formModel.trim()
                    }
                  >
                    {savingProvider ? t('settings.writing') : t('settings.save')}
                  </button>
                </div>
              </div>
            </form>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      {/* Network Kernel & Crash-Safe Watchdog */}
      <section className="settings-section">
        <div className="settings-section-head">
          <span>{t('settings.secNet')}</span>
        </div>
        <div className="settings-card">
          <div className="setting-row" style={{ flexWrap: 'wrap', gap: 10 }}>
            <div style={{ minWidth: 0, flex: 1 }}>
              <div className="setting-title">
                <span>{t('settings.tunTitle')}</span>
                <InfoHint text={tunStatus?.detail || t('settings.tunSub')} />
                {!daemonStatus && tunStatus && (
                  <span
                    className={`audit-badge ${tunStatus.ready ? 'ok' : ''}`}
                    style={
                      tunStatus.ready
                        ? undefined
                        : { color: 'var(--ink-secondary)', borderColor: 'var(--border)' }
                    }
                  >
                    {tunStatus.ready
                      ? t('settings.tunReady')
                      : t('settings.tunNeedsElevation')}
                  </span>
                )}
              </div>
              {tunManualCommand && (
                <div
                  style={{
                    marginTop: 8,
                    padding: '8px 10px',
                    borderRadius: 8,
                    border: '1px solid var(--border)',
                    background: 'var(--surface-2)',
                    fontSize: 12,
                  }}
                >
                  <div style={{ color: 'var(--ink-secondary)', marginBottom: 4 }}>
                    {t('settings.tunManualHint')}
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <code
                      className="mono"
                      style={{
                        flex: 1,
                        overflowX: 'auto',
                        whiteSpace: 'nowrap',
                        fontSize: 11.5,
                      }}
                    >
                      {tunManualCommand}
                    </code>
                    <button
                      type="button"
                      className="btn btn-ghost btn-compact"
                      onClick={() => {
                        void navigator.clipboard
                          .writeText(tunManualCommand)
                          .then(() => pushToast(t('settings.tunCmdCopied'), 'ok'))
                          .catch(() => undefined);
                      }}
                    >
                      {t('settings.tunCopyCmd')}
                    </button>
                  </div>
                </div>
              )}
            </div>
            <div className="setting-row-actions">
              {daemonStatus?.running ? (
                <span className="daemon-badge ready">
                  <ShieldCheck size={12} aria-hidden="true" />
                  <span>{t('settings.daemonReady')}</span>
                </span>
              ) : daemonStatus?.can_auto_install ? (
                <button
                  type="button"
                  className="ghost-btn daemon-auth-btn"
                  disabled={installingDaemon}
                  onClick={() => void handleInstallDaemon()}
                >
                  <ShieldCheck size={12} aria-hidden="true" />
                  <span>
                    {installingDaemon
                      ? t('settings.daemonAuthorizing')
                      : t('settings.daemonAuthorize')}
                  </span>
                </button>
              ) : tunStatus?.ready ? (
                <span className="daemon-badge ready">
                  <ShieldCheck size={12} aria-hidden="true" />
                  <span>{t('settings.tunReady')}</span>
                </span>
              ) : tunStatus && !tunStatus.ready && tunStatus.needs_elevation ? (
                <button
                  type="button"
                  className="btn btn-ghost btn-compact"
                  disabled={tunElevating}
                  onClick={() => void toggleTunMode(true)}
                >
                  {tunElevating
                    ? t('settings.tunAuthorizing')
                    : t('settings.tunAuthorizeBtn')}
                </button>
              ) : daemonStatus ? (
                <span className="daemon-badge offline">{t('settings.daemonStopped')}</span>
              ) : null}
              <Switch.Root
                className="radix-switch-root"
                checked={settings?.tun_mode ?? false}
                disabled={tunElevating || installingDaemon}
                onCheckedChange={(checked) => {
                  if (checked && !daemonStatus?.running && !tunStatus?.ready && daemonStatus?.can_auto_install) {
                    void handleInstallDaemon();
                    return;
                  }
                  void toggleTunMode(checked);
                }}
                aria-label={t('settings.tunTitle')}
              >
                <Switch.Thumb className="radix-switch-thumb" />
              </Switch.Root>
            </div>
          </div>
          <div className="setting-row">
            <div>
              <div className="setting-title">
                <span>{t('settings.failoverTitle')}</span>
                <InfoHint text={t('settings.failoverSub')} />
              </div>
            </div>
            <Switch.Root
              className="radix-switch-root"
              checked={settings?.auto_failover ?? true}
              onCheckedChange={(checked) =>
                void updateSettings({ auto_failover: checked })
              }
              aria-label={t('settings.failoverTitle')}
            >
              <Switch.Thumb className="radix-switch-thumb" />
            </Switch.Root>
          </div>
          <div className="setting-row">
            <div>
              <div className="setting-title">
                <span>
                  {t('settings.keepaliveTitle', {
                    mode: settings?.keepalive_on_exit
                      ? t('settings.exitModeB')
                      : t('settings.exitModeA'),
                  })}
                </span>
                <InfoHint text={t('settings.keepaliveSub')} />
              </div>
            </div>
            <Switch.Root
              className="radix-switch-root"
              checked={settings?.keepalive_on_exit ?? false}
              onCheckedChange={(checked) =>
                void updateSettings({ keepalive_on_exit: checked })
              }
              aria-label={t('settings.keepaliveTitle', { mode: '' })}
            >
              <Switch.Thumb className="radix-switch-thumb" />
            </Switch.Root>
          </div>
          <div className="setting-row">
            <div>
              <div className="setting-title">
                <span>{t('settings.autoLaunchTitle')}</span>
                <InfoHint text={t('settings.autoLaunchSub')} />
              </div>
            </div>
            <Switch.Root
              className="radix-switch-root"
              checked={settings?.auto_launch ?? true}
              onCheckedChange={(checked) =>
                void updateSettings({ auto_launch: checked })
              }
              aria-label={t('settings.autoLaunchTitle')}
            >
              <Switch.Thumb className="radix-switch-thumb" />
            </Switch.Root>
          </div>
        </div>
      </section>

      {/* Security Audit Logs Table */}
      <section className="settings-section" data-testid="audit-logs-section">
        <div className="settings-section-head">
          <span>{t('settings.secAudit')}</span>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Select.Root
              value={String(auditLimit)}
              onValueChange={(val) => {
                const n = Number(val);
                setAuditLimit(n);
                void loadAuditLogs(Math.max(n, 50), 0);
              }}
            >
              <Select.Trigger
                className="radix-select-trigger"
                aria-label="审计日志显示条数"
                style={{ height: 24, minHeight: 24, padding: '0 8px', fontSize: 12 }}
              >
                <Select.Value />
                <Select.Icon>
                  <ChevronDown size={11} aria-hidden="true" />
                </Select.Icon>
              </Select.Trigger>
              <Select.Portal>
                <Select.Content
                  className="radix-select-content"
                  position="popper"
                  sideOffset={4}
                >
                  <Select.Viewport className="radix-select-viewport">
                    {[10, 20, 50].map((n) => (
                      <Select.Item key={n} value={String(n)} className="radix-select-item">
                        <Select.ItemText>
                          {t('settings.auditLimitLabel', { count: n })}
                        </Select.ItemText>
                        <Select.ItemIndicator className="radix-select-item-indicator">
                          <Check size={12} aria-hidden="true" />
                        </Select.ItemIndicator>
                      </Select.Item>
                    ))}
                  </Select.Viewport>
                </Select.Content>
              </Select.Portal>
            </Select.Root>

            <button
              type="button"
              className="btn btn-ghost btn-compact"
              disabled={exportingLogs}
              onClick={() => void handleExportAuditLogs()}
            >
              <Download size={12} aria-hidden="true" />
              <span>{exportingLogs ? t('settings.exportingLogs') : t('settings.exportLogs')}</span>
            </button>

            <button
              type="button"
              className="btn btn-ghost btn-compact"
              onClick={() => void loadAuditLogs(Math.max(auditLimit, 50), 0)}
            >
              <RefreshCw size={12} aria-hidden="true" />
              <span>{t('settings.refreshLogs')}</span>
            </button>
          </div>
        </div>
        <div className="settings-card">
          <div className="audit-table-wrap">
            <table className="audit-table">
              <thead>
                <tr>
                  <th style={{ width: 26 }} />
                  <th>{t('settings.colTime')}</th>
                  <th>{t('settings.colHost')}</th>
                  <th>{t('settings.colRisk')}</th>
                  <th>{t('settings.colDecision')}</th>
                  <th>{t('settings.colCmd')}</th>
                  <th>{t('settings.colExitCode')}</th>
                </tr>
              </thead>
              <tbody>
                {visibleAuditLogs.length > 0 ? (
                  visibleAuditLogs.map((log) => {
                    const rMeta = riskBadgeMeta(log.risk_level);
                    const isExpanded = expandedAuditId === log.id;
                    return (
                      <React.Fragment key={log.id}>
                        <tr
                          className="audit-row-clickable"
                          tabIndex={0}
                          aria-expanded={isExpanded}
                          onClick={() =>
                            setExpandedAuditId((cur) =>
                              cur === log.id ? null : log.id
                            )
                          }
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              setExpandedAuditId((cur) =>
                                cur === log.id ? null : log.id
                              );
                            }
                          }}
                        >
                          <td style={{ paddingRight: 0 }}>
                            {isExpanded ? (
                              <ChevronDown size={13} aria-hidden="true" />
                            ) : (
                              <ChevronRight size={13} aria-hidden="true" />
                            )}
                          </td>
                          <td className="mono tabular">
                            {formatTimeClock(log.created_at)}
                          </td>
                          <td>{log.server_name}</td>
                          <td>
                            <span className={`audit-badge ${rMeta.cls}`}>
                              {rMeta.label}
                            </span>
                          </td>
                          <td>{decisionLabel(log.approval_decision)}</td>
                          <td>
                            <div className="audit-cmd" title={log.command_text}>
                              {log.command_text}
                            </div>
                            <div
                              className="mono"
                              style={{ fontSize: 11, color: 'var(--ink-muted)' }}
                            >
                              sha256:{log.command_sha256.slice(0, 12)}
                            </div>
                          </td>
                          <td className="mono tabular">
                            {log.exit_code !== null ? log.exit_code : '--'}
                          </td>
                        </tr>
                        {isExpanded && (
                          <tr className="audit-detail-row">
                            <td colSpan={7}>
                              <div className="audit-detail-box">
                                <div className="audit-detail-meta">
                                  <span>{t('settings.auditModel')}{log.model_used}</span>
                                  <span className="tabular">
                                    {t('settings.auditDur')}
                                    {log.duration_ms !== null
                                      ? `${log.duration_ms} ms`
                                      : '--'}
                                  </span>
                                  <span className="mono">
                                    SHA-256: {log.command_sha256}
                                  </span>
                                </div>
                                <div className="audit-detail-block">
                                  <div className="audit-detail-label">{t('settings.auditCmd')}</div>
                                  <pre className="audit-detail-pre">
                                    {log.command_text}
                                  </pre>
                                </div>
                                <div className="audit-detail-block">
                                  <div className="audit-detail-label">{t('settings.auditSummary')}</div>
                                  <pre className="audit-detail-pre">
                                    {log.output_summary || t('settings.auditNoSummary')}
                                  </pre>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })
                ) : (
                  <tr>
                      <td
                        colSpan={7}
                        style={{
                          textAlign: 'center',
                          color: 'var(--ink-muted)',
                          padding: 18,
                        }}
                      >
                        {t('settings.noAudits')}
                      </td>
                    </tr>
                  )}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* Shortcuts & Browser Preview Demo Reset */}
      <section className="settings-section">
        <div className="settings-section-head">
          <span>
            {isTauri
              ? t('settings.secShortcutsTauri')
              : t('settings.secShortcutsDemo')}
          </span>
          {!isTauri && (
            <button
              type="button"
              className="btn btn-danger-ghost btn-compact"
              onClick={() => void resetDemo()}
            >
              <RotateCcw size={12} aria-hidden="true" />
              <span>{t('settings.resetDemo')}</span>
            </button>
          )}
        </div>
        <div className="settings-card">
          <div className="shortcut-grid">
            <div className="shortcut-item">
              <span>{t('settings.scPalette')}</span>
              <span className="kbd-hint">{shortcutLabel('K', os)}</span>
            </div>
            <div className="shortcut-item">
              <span>{t('settings.scAi')}</span>
              <span className="kbd-hint">{shortcutLabel('I', os)}</span>
            </div>
            <div className="shortcut-item">
              <span>{t('settings.scViewport')}</span>
              <span className="kbd-hint">F</span>
            </div>
            <div className="shortcut-item">
              <span>{t('settings.scTerminal')}</span>
              <span className="kbd-hint">Ctrl+L / Ctrl+C</span>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
