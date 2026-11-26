import React, { useEffect, useState } from 'react';
import * as Select from '@radix-ui/react-select';
import * as Switch from '@radix-ui/react-switch';
import {
  Activity,
  Check,
  ChevronDown,
  ChevronRight,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
} from 'lucide-react';
import { AVAILABLE_MODELS, isTauriRuntime } from '@/api/bridge';
import { useAppStore } from '@/store/useAppStore';
import { shortcutLabel } from '@/components/Icons';
import type { ApprovalDecision, RiskLevel, ThemePreference } from '@/types/ipc';

const PROVIDER_META_STORAGE_KEY = 'opentruth:ai_provider_meta_v1';

type ProviderId = 'gemini' | 'claude' | 'openai' | 'ollama';

interface ProviderMeta {
  baseUrl?: string;
  modelId?: string;
}

const DEFAULT_PROVIDER_HINTS: Record<
  ProviderId,
  {
    label: string;
    baseUrlKey: string;
    modelKey: string;
    defaultBaseUrl: string;
    defaultModel: string;
    baseUrlSub: string;
    modelSub: string;
  }
> = {
  gemini: {
    label: 'Gemini',
    baseUrlKey: 'gemini_base_url',
    modelKey: 'gemini_model',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com',
    defaultModel: 'gemini-2.5-pro',
    baseUrlSub: '可填写官方地址或中转代理地址',
    modelSub: '默认 gemini-2.5-pro，可改为 gemini-2.5-flash 等',
  },
  claude: {
    label: 'Claude',
    baseUrlKey: 'claude_base_url',
    modelKey: 'claude_model',
    defaultBaseUrl: 'https://api.anthropic.com',
    defaultModel: 'claude-3-7-sonnet-latest',
    baseUrlSub: '可填写 Anthropic 官方或兼容中转地址',
    modelSub: '默认 claude-3-7-sonnet-latest，可改为 claude-sonnet-4-0 等',
  },
  openai: {
    label: 'OpenAI 兼容',
    baseUrlKey: 'openai_base_url',
    modelKey: 'openai_model',
    defaultBaseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4o',
    baseUrlSub: '支持 OpenAI、DeepSeek、OneAPI / NewAPI 等兼容端点',
    modelSub: '默认 gpt-4o，可改为 deepseek-chat、gpt-4.1 等',
  },
  ollama: {
    label: 'Ollama',
    baseUrlKey: 'ollama_url',
    modelKey: 'ollama_model',
    defaultBaseUrl: 'http://127.0.0.1:11434',
    defaultModel: 'qwen2.5:14b',
    baseUrlSub: '默认 http://127.0.0.1:11434',
    modelSub: '默认 qwen2.5:14b，可填写已拉取的任意本地模型',
  },
};

function loadProviderMetaMap(): Partial<Record<ProviderId, ProviderMeta>> {
  if (typeof localStorage === 'undefined') return {};
  try {
    const raw = localStorage.getItem(PROVIDER_META_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Partial<Record<ProviderId, ProviderMeta>>) : {};
  } catch {
    return {};
  }
}

function saveProviderMetaMap(next: Partial<Record<ProviderId, ProviderMeta>>): void {
  if (typeof localStorage === 'undefined') return;
  try {
    localStorage.setItem(PROVIDER_META_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // ignore storage quota errors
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

function resolveProviderKeyringId(aiModel: string): ProviderId {
  const lc = aiModel.toLowerCase();
  if (lc.includes('claude')) return 'claude';
  if (lc.includes('gpt') || lc.includes('openai')) return 'openai';
  if (lc.includes('ollama') || lc.includes('本地')) return 'ollama';
  return 'gemini';
}

const THEME_OPTIONS: Array<{ id: ThemePreference; label: string }> = [
  { id: 'light', label: '浅色' },
  { id: 'dark', label: '深色' },
  { id: 'system', label: '跟随系统' },
];

export const SettingsView: React.FC = () => {
  const os = useAppStore((s) => s.os);
  const themePreference = useAppStore((s) => s.themePreference);
  const network = useAppStore((s) => s.network);
  const settings = useAppStore((s) => s.settings);
  const auditLogs = useAppStore((s) => s.auditLogs);
  const syncing = useAppStore((s) => s.syncing);

  const setThemePreference = useAppStore((s) => s.setThemePreference);
  const triggerSync = useAppStore((s) => s.triggerSync);
  const openModal = useAppStore((s) => s.openModal);
  const refreshSubscription = useAppStore((s) => s.refreshSubscription);
  const deleteSubscription = useAppStore((s) => s.deleteSubscription);
  const updateSettings = useAppStore((s) => s.updateSettings);
  const saveSecret = useAppStore((s) => s.saveSecret);
  const loadAuditLogs = useAppStore((s) => s.loadAuditLogs);
  const resetDemo = useAppStore((s) => s.resetDemo);
  const pushToast = useAppStore((s) => s.pushToast);

  const isTauri = isTauriRuntime();
  const [providerMeta, setProviderMeta] = useState<Partial<Record<ProviderId, ProviderMeta>>>(
    () => loadProviderMetaMap()
  );

  const subscriptions = network?.subscriptions ?? [];
  const devices = settings?.sync_status?.devices ?? [];
  const aiModel = settings?.ai_model ?? AVAILABLE_MODELS[0];
  const providerKeyId = resolveProviderKeyringId(aiModel);
  const providerHint = DEFAULT_PROVIDER_HINTS[providerKeyId];

  const [apiKeyDraft, setApiKeyDraft] = useState('');
  const [endpointDraft, setEndpointDraft] = useState(
    () => providerMeta[providerKeyId]?.baseUrl ?? ''
  );
  const [customModelDraft, setCustomModelDraft] = useState(
    () => providerMeta[providerKeyId]?.modelId ?? ''
  );
  const [syncEndpointDraft, setSyncEndpointDraft] = useState(
    () => settings?.sync_endpoint ?? ''
  );
  const [savingSecret, setSavingSecret] = useState(false);
  const [testingConn, setTestingConn] = useState(false);
  const [connProbeResult, setConnProbeResult] = useState<{
    ok: boolean;
    text: string;
  } | null>(null);
  const [expandedAuditId, setExpandedAuditId] = useState<number | null>(null);

  useEffect(() => {
    setEndpointDraft(providerMeta[providerKeyId]?.baseUrl ?? '');
    setCustomModelDraft(providerMeta[providerKeyId]?.modelId ?? '');
    setConnProbeResult(null);
  }, [providerKeyId, providerMeta]);

  useEffect(() => {
    setSyncEndpointDraft(settings?.sync_endpoint ?? '');
  }, [settings?.sync_endpoint]);

  const hasModelKey = Boolean(
    settings?.configured_secrets?.[`ai_key:${providerKeyId}`]
  );
  const savedBaseUrlEcho = providerMeta[providerKeyId]?.baseUrl ?? '';
  const savedModelEcho = providerMeta[providerKeyId]?.modelId ?? '';
  const hasSavedBaseUrl = Boolean(
    savedBaseUrlEcho || settings?.configured_secrets?.[`ai_key:${providerHint.baseUrlKey}`]
  );
  const hasSavedModel = Boolean(
    savedModelEcho || settings?.configured_secrets?.[`ai_key:${providerHint.modelKey}`]
  );

  const handleSaveApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiKeyDraft.trim() || savingSecret || providerKeyId === 'ollama') return;
    setSavingSecret(true);
    try {
      await saveSecret('ai_key', providerKeyId, apiKeyDraft.trim());
      setApiKeyDraft('');
    } catch {
      // toast handled by store
    } finally {
      setSavingSecret(false);
    }
  };

  const handleSaveProviderField = async (
    field: 'baseUrl' | 'modelId',
    keyId: string,
    rawVal: string
  ) => {
    const val = rawVal.trim();
    if (!val || savingSecret) return;
    setSavingSecret(true);
    try {
      await saveSecret('ai_key', keyId, val);
      const nextMap: Partial<Record<ProviderId, ProviderMeta>> = {
        ...providerMeta,
        [providerKeyId]: {
          ...(providerMeta[providerKeyId] ?? {}),
          [field]: val,
        },
      };
      setProviderMeta(nextMap);
      saveProviderMetaMap(nextMap);
    } catch {
      // toast handled by store
    } finally {
      setSavingSecret(false);
    }
  };

  const handleTestProviderConnection = async () => {
    if (testingConn) return;
    setTestingConn(true);
    setConnProbeResult(null);
    const targetBase = (
      endpointDraft.trim() ||
      savedBaseUrlEcho ||
      providerHint.defaultBaseUrl
    ).replace(/\/+$/, '');

    try {
      if (providerKeyId === 'ollama') {
        const controller = new AbortController();
        const tid = setTimeout(() => controller.abort(), 3500);
        const resp = await fetch(`${targetBase}/api/tags`, {
          method: 'GET',
          signal: controller.signal,
        });
        clearTimeout(tid);
        if (!resp.ok) {
          throw new Error(`HTTP ${resp.status}`);
        }
        const data = (await resp.json()) as { models?: Array<{ name: string }> };
        const names = (data.models ?? []).map((m) => m.name).slice(0, 4);
        const msg =
          names.length > 0
            ? `Ollama 连通正常 · 检测到 ${data.models?.length ?? names.length} 个本地模型：${names.join(', ')}`
            : `Ollama 服务在线 (${targetBase})，但尚未拉取本地模型（可运行 ollama pull ${providerHint.defaultModel}）`;
        setConnProbeResult({ ok: true, text: msg });
        pushToast('Ollama 探测成功', 'ok');
        return;
      }

      if (!hasModelKey) {
        const msg = `尚未配置 ${providerHint.label} API Key，请先写入密钥到系统钥匙串后再测试。`;
        setConnProbeResult({ ok: false, text: msg });
        pushToast(msg, 'warn');
        return;
      }

      if (!/^https?:\/\/.+/i.test(targetBase)) {
        const msg = `接口地址格式无效: ${targetBase}`;
        setConnProbeResult({ ok: false, text: msg });
        pushToast(msg, 'err');
        return;
      }

      const controller = new AbortController();
      const tid = setTimeout(() => controller.abort(), 3500);
      try {
        await fetch(targetBase, {
          method: 'HEAD',
          mode: 'no-cors',
          signal: controller.signal,
        });
        clearTimeout(tid);
        const msg = `Keyring 密钥已就绪，端点 ${targetBase} 网络可达（实际鉴权将在对话请求时验证）。`;
        setConnProbeResult({ ok: true, text: msg });
        pushToast('端点可达性与密钥状态校验通过', 'ok');
      } catch (err) {
        clearTimeout(tid);
        const reason = err instanceof Error ? err.message : String(err);
        const msg = `端点 ${targetBase} 探测失败：${reason}`;
        setConnProbeResult({ ok: false, text: msg });
        pushToast(msg, 'warn');
      }
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      const msg =
        providerKeyId === 'ollama'
          ? `无法连接 Ollama (${targetBase})：${reason}。请确认本地 Ollama 服务已启动。`
          : `连接探测失败：${reason}`;
      setConnProbeResult({ ok: false, text: msg });
      pushToast(msg, 'warn');
    } finally {
      setTestingConn(false);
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

  return (
    <div className="settings-wrap">
      {/* Appearance & Theme */}
      <div className="settings-section">
        <div className="settings-head">
          <span>外观与主题</span>
        </div>
        <div className="setting-row">
          <div>
            <div className="setting-title">界面外观主题</div>
            <div className="setting-sub">
              支持浅色、深色或自动跟随系统深浅外观变化
            </div>
          </div>
          <div className="seg-control" role="radiogroup" aria-label="外观主题选择">
            {THEME_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                className={`seg-btn${themePreference === opt.id ? ' active' : ''}`}
                onClick={() => setThemePreference(opt.id)}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Multi-device E2EE Sync */}
      <div className="settings-section">
        <div className="settings-head">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span>多端配置同步</span>
            <span className="source-pill">
              {settings?.sync_status?.cipher ?? 'Argon2id + XChaCha20-Poly1305'}
            </span>
            <span className="mono" style={{ fontSize: 11 }}>
              rev.{settings?.sync_status?.revision ?? 0}
            </span>
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={syncing}
            onClick={() => void triggerSync()}
          >
            <span className={syncing ? 'spin' : ''}>
              <RefreshCw size={12} />
            </span>
            <span>{syncing ? '同步中...' : '立即同步'}</span>
          </button>
        </div>

        <div className="setting-row">
          <div style={{ minWidth: 0, flex: 1 }}>
            <div className="setting-title">远端同步端点 (Sync Endpoint)</div>
            <div className="setting-sub">
              点击「立即同步」会生成本地加密 <span className="mono">.otsync</span>{' '}
              快照；若填写了 <span className="mono">https://</span> 端点则同步推送密文信封。
            </div>
          </div>
          <form className="secret-input-row" onSubmit={handleSaveSyncEndpoint}>
            <input
              type="text"
              className="secret-input"
              placeholder="https://sync.example.com/v1 (可选)"
              value={syncEndpointDraft}
              onChange={(e) => setSyncEndpointDraft(e.target.value)}
            />
            <button type="submit" className="btn btn-ghost">
              <span>保存</span>
            </button>
          </form>
        </div>

        {devices.map((d) => (
          <div key={d.device_id} className="setting-row">
            <div>
              <div className="setting-title">
                {d.device_name}{' '}
                {d.is_current && (
                  <span className="source-pill dual" style={{ marginLeft: 6 }}>
                    当前设备
                  </span>
                )}
              </div>
              <div className="setting-sub">
                {d.platform.toUpperCase()} · rev.{d.last_revision}
              </div>
            </div>
            <span className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
              {d.is_current ? '当前设备' : formatRelTime(d.last_sync_at)}
            </span>
          </div>
        ))}
      </div>

      {/* Subscription Manager */}
      <div className="settings-section">
        <div className="settings-head">
          <span>订阅源管理</span>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => openModal('importSub')}
          >
            <Plus size={12} />
            <span>导入订阅</span>
          </button>
        </div>
        {subscriptions.length > 0 ? (
          subscriptions.map((sub) => (
            <div key={sub.id} className="setting-row">
              <div style={{ minWidth: 0, paddingRight: 12 }}>
                <div className="setting-title">{sub.name}</div>
                <div className="setting-sub mono" title="完整订阅链接已脱敏并加密保护">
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
                  style={{
                    fontSize: 12,
                    color: 'var(--ink-muted)',
                    marginRight: 4,
                  }}
                >
                  {sub.node_count} 个节点 ({formatRelTime(sub.updated_at)})
                </span>
                <button
                  type="button"
                  className="table-action-btn"
                  onClick={() => void refreshSubscription(sub.id)}
                >
                  更新
                </button>
                <button
                  type="button"
                  className="table-action-btn"
                  title="移除订阅源"
                  style={{ color: 'var(--err)' }}
                  onClick={() => void deleteSubscription(sub.id)}
                >
                  <Trash2 size={12} />
                </button>
              </div>
            </div>
          ))
        ) : (
          <div className="setting-row">
            <div className="setting-sub">
              暂无已导入的订阅源，点击右上角导入订阅
            </div>
          </div>
        )}
      </div>

      {/* AI Engine & Safety Boundaries */}
      <div className="settings-section">
        <div className="settings-head">
          <span>AI 运维引擎与安全边界</span>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={testingConn}
            onClick={() => void handleTestProviderConnection()}
          >
            <Activity size={12} />
            <span>
              {testingConn
                ? '探测中...'
                : providerKeyId === 'ollama'
                  ? '探测 Ollama'
                  : '测试连接'}
            </span>
          </button>
        </div>

        {connProbeResult && (
          <div
            className={`conn-probe-banner ${connProbeResult.ok ? 'ok' : 'warn'}`}
          >
            {connProbeResult.text}
          </div>
        )}

        <div className="setting-row">
          <div>
            <div className="setting-title">默认推理模型</div>
            <div className="setting-sub">支持云端 API 或本地部署模型端点</div>
          </div>
          <Select.Root
            value={aiModel}
            onValueChange={(val) => {
              void updateSettings({ ai_model: val });
              pushToast(`AI 模型已切换至 ${val}`, 'ok');
            }}
          >
            <Select.Trigger className="radix-select-trigger">
              <Select.Value />
              <Select.Icon>
                <ChevronDown size={12} />
              </Select.Icon>
            </Select.Trigger>
            <Select.Portal>
              <Select.Content
                className="radix-select-content"
                position="popper"
                sideOffset={4}
              >
                <Select.Viewport className="radix-select-viewport">
                  {AVAILABLE_MODELS.map((m) => (
                    <Select.Item key={m} value={m} className="radix-select-item">
                      <Select.ItemText>{m}</Select.ItemText>
                      <Select.ItemIndicator className="radix-select-item-indicator">
                        <Check size={12} />
                      </Select.ItemIndicator>
                    </Select.Item>
                  ))}
                </Select.Viewport>
              </Select.Content>
            </Select.Portal>
          </Select.Root>
        </div>

        {providerKeyId !== 'ollama' && (
          <div className="setting-row">
            <div>
              <div className="setting-title">
                {providerHint.label} API Key（系统钥匙串只写不回显）
                {hasModelKey && (
                  <span className="audit-badge ok" style={{ marginLeft: 8 }}>
                    Keyring 已配置
                  </span>
                )}
              </div>
              <div className="setting-sub">
                密钥存入 OS Keyring (ai_key:{providerKeyId})，绝不落盘明文 SQLite
              </div>
            </div>
            <form className="secret-input-row" onSubmit={handleSaveApiKey}>
              <input
                type="password"
                className="secret-input"
                placeholder={hasModelKey ? '输入新密钥以覆盖...' : 'sk-... / AIza...'}
                value={apiKeyDraft}
                onChange={(e) => setApiKeyDraft(e.target.value)}
              />
              <button
                type="submit"
                className="btn btn-ghost"
                disabled={!apiKeyDraft.trim() || savingSecret}
              >
                <KeyRound size={12} />
                <span>{savingSecret ? '写入中...' : '写入'}</span>
              </button>
            </form>
          </div>
        )}

        <div className="setting-row">
          <div style={{ minWidth: 0, flex: 1 }}>
            <div className="setting-title">
              {providerHint.label} 接口地址 (Base URL)
              {hasSavedBaseUrl && (
                <span className="audit-badge ok" style={{ marginLeft: 8 }}>
                  已自定义
                </span>
              )}
            </div>
            <div className="setting-sub">
              {providerHint.baseUrlSub}
              {savedBaseUrlEcho ? ` · 已保存: ${savedBaseUrlEcho}` : ''}
            </div>
          </div>
          <form
            className="secret-input-row"
            onSubmit={(e) => {
              e.preventDefault();
              void handleSaveProviderField(
                'baseUrl',
                providerHint.baseUrlKey,
                endpointDraft
              );
            }}
          >
            <input
              type="text"
              className="secret-input"
              placeholder={providerHint.defaultBaseUrl}
              value={endpointDraft}
              onChange={(e) => setEndpointDraft(e.target.value)}
            />
            <button
              type="submit"
              className="btn btn-ghost"
              disabled={!endpointDraft.trim() || savingSecret}
            >
              <span>保存</span>
            </button>
          </form>
        </div>

        <div className="setting-row">
          <div style={{ minWidth: 0, flex: 1 }}>
            <div className="setting-title">
              {providerHint.label} 模型标识 (Model ID)
              {hasSavedModel && (
                <span className="audit-badge ok" style={{ marginLeft: 8 }}>
                  已自定义
                </span>
              )}
            </div>
            <div className="setting-sub">
              {providerHint.modelSub}
              {savedModelEcho ? ` · 已保存: ${savedModelEcho}` : ''}
            </div>
          </div>
          <form
            className="secret-input-row"
            onSubmit={(e) => {
              e.preventDefault();
              void handleSaveProviderField(
                'modelId',
                providerHint.modelKey,
                customModelDraft
              );
            }}
          >
            <input
              type="text"
              className="secret-input"
              placeholder={providerHint.defaultModel}
              value={customModelDraft}
              onChange={(e) => setCustomModelDraft(e.target.value)}
            />
            <button
              type="submit"
              className="btn btn-ghost"
              disabled={!customModelDraft.trim() || savingSecret}
            >
              <span>保存</span>
            </button>
          </form>
        </div>

        <div className="setting-row">
          <div>
            <div className="setting-title">命令执行前强制人工审批</div>
            <div className="setting-sub">
              变更类 SSH 命令必须通过 SHA-256 哈希核验与人工批准
            </div>
          </div>
          <Switch.Root
            className="radix-switch-root"
            checked={settings?.require_approval ?? true}
            onCheckedChange={(checked) =>
              void updateSettings({ require_approval: checked })
            }
            aria-label="命令执行前强制人工审批"
          >
            <Switch.Thumb className="radix-switch-thumb" />
          </Switch.Root>
        </div>

        <div className="setting-row">
          <div>
            <div className="setting-title">只读状态采集自动放行</div>
            <div className="setting-sub">
              允许 AI 自动执行 AST 证明只读的 uptime、df、ss 等采集命令
            </div>
          </div>
          <Switch.Root
            className="radix-switch-root"
            checked={settings?.readonly_auto ?? true}
            onCheckedChange={(checked) =>
              void updateSettings({ readonly_auto: checked })
            }
            aria-label="只读状态采集自动放行"
          >
            <Switch.Thumb className="radix-switch-thumb" />
          </Switch.Root>
        </div>
      </div>

      {/* Network Kernel & Crash-Safe Watchdog */}
      <div className="settings-section">
        <div className="settings-head">
          <span>网络内核与系统接管</span>
        </div>
        <div className="setting-row">
          <div>
            <div className="setting-title">TUN 虚拟网卡接管模式</div>
            <div className="setting-sub">
              接管终端 CLI、容器及全部非系统代理感知进程
            </div>
          </div>
          <Switch.Root
            className="radix-switch-root"
            checked={settings?.tun_mode ?? true}
            onCheckedChange={(checked) =>
              void updateSettings({ tun_mode: checked })
            }
            aria-label="TUN 虚拟网卡接管模式"
          >
            <Switch.Thumb className="radix-switch-thumb" />
          </Switch.Root>
        </div>
        <div className="setting-row">
          <div>
            <div className="setting-title">主路径阻断自动切换兜底隧道</div>
            <div className="setting-sub">
              直连节点握手失败时毫秒级切往 Cloudflare Tunnel
            </div>
          </div>
          <Switch.Root
            className="radix-switch-root"
            checked={settings?.auto_failover ?? true}
            onCheckedChange={(checked) =>
              void updateSettings({ auto_failover: checked })
            }
            aria-label="主路径阻断自动切换兜底隧道"
          >
            <Switch.Thumb className="radix-switch-thumb" />
          </Switch.Root>
        </div>
        <div className="setting-row">
          <div>
            <div className="setting-title">
              守护进程退出策略（
              {settings?.keepalive_on_exit ? 'Mode B 常驻' : 'Mode A 安全回滚'}）
            </div>
            <div className="setting-sub">
              Mode A 退出/崩溃自动还原系统网络；Mode B 最小化到托盘后保持后台接管
            </div>
          </div>
          <Switch.Root
            className="radix-switch-root"
            checked={settings?.keepalive_on_exit ?? false}
            onCheckedChange={(checked) =>
              void updateSettings({ keepalive_on_exit: checked })
            }
            aria-label="最小化到托盘后保持守护"
          >
            <Switch.Thumb className="radix-switch-thumb" />
          </Switch.Root>
        </div>
        <div className="setting-row">
          <div>
            <div className="setting-title">开机随系统自动连接</div>
            <div className="setting-sub">登录桌面后静默建立保护通道</div>
          </div>
          <Switch.Root
            className="radix-switch-root"
            checked={settings?.auto_launch ?? true}
            onCheckedChange={(checked) =>
              void updateSettings({ auto_launch: checked })
            }
            aria-label="开机随系统自动连接"
          >
            <Switch.Thumb className="radix-switch-thumb" />
          </Switch.Root>
        </div>
      </div>

      {/* Security Audit Logs Table */}
      <div className="settings-section">
        <div className="settings-head">
          <span>AI 运维安全审计日志（不可篡改只读视图）</span>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => void loadAuditLogs(50, 0)}
          >
            <RefreshCw size={12} />
            <span>刷新日志</span>
          </button>
        </div>
        <div className="audit-table-wrap">
          <table className="audit-table">
            <thead>
              <tr>
                <th style={{ width: 26 }} />
                <th>时间</th>
                <th>主机</th>
                <th>分级</th>
                <th>审批决策</th>
                <th>命令 & SHA-256</th>
                <th>退出码</th>
              </tr>
            </thead>
            <tbody>
              {auditLogs.length > 0 ? (
                auditLogs.map((log) => {
                  const rMeta = riskBadgeMeta(log.risk_level);
                  const isExpanded = expandedAuditId === log.id;
                  return (
                    <React.Fragment key={log.id}>
                      <tr
                        className="audit-row-clickable"
                        onClick={() =>
                          setExpandedAuditId((cur) =>
                            cur === log.id ? null : log.id
                          )
                        }
                      >
                        <td style={{ paddingRight: 0 }}>
                          {isExpanded ? (
                            <ChevronDown size={13} />
                          ) : (
                            <ChevronRight size={13} />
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
                            style={{ fontSize: 10.5, color: 'var(--ink-muted)' }}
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
                                <span>模型: {log.model_used}</span>
                                <span>
                                  耗时:{' '}
                                  {log.duration_ms !== null
                                    ? `${log.duration_ms} ms`
                                    : '--'}
                                </span>
                                <span className="mono">
                                  完整 SHA-256: {log.command_sha256}
                                </span>
                              </div>
                              <div className="audit-detail-block">
                                <div className="audit-detail-label">执行命令</div>
                                <pre className="audit-detail-pre">
                                  {log.command_text}
                                </pre>
                              </div>
                              <div className="audit-detail-block">
                                <div className="audit-detail-label">输出摘要</div>
                                <pre className="audit-detail-pre">
                                  {log.output_summary || '（无输出摘要）'}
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
                    暂无审计记录
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Shortcuts & Browser Preview Demo Reset */}
      <div className="settings-section">
        <div className="settings-head">
          <span>{isTauri ? '快捷键指南' : '快捷键与演示重置'}</span>
          {!isTauri && (
            <button
              type="button"
              className="btn btn-danger-ghost"
              onClick={() => void resetDemo()}
            >
              <RotateCcw size={12} />
              <span>重置演示数据</span>
            </button>
          )}
        </div>
        <div className="shortcut-grid">
          <div className="shortcut-item">
            <span>快捷命令面板</span>
            <span className="kbd-hint">{shortcutLabel('K', os)}</span>
          </div>
          <div className="shortcut-item">
            <span>收起 / 展开 AI 侧栏</span>
            <span className="kbd-hint">{shortcutLabel('I', os)}</span>
          </div>
          <div className="shortcut-item">
            <span>展开 / 还原工作台视口</span>
            <span className="kbd-hint">F</span>
          </div>
          <div className="shortcut-item">
            <span>SSH 终端清屏 / 中断</span>
            <span className="kbd-hint">Ctrl+L / Ctrl+C</span>
          </div>
        </div>
      </div>
    </div>
  );
};
