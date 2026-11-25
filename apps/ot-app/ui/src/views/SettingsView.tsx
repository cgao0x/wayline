import React, { useState } from 'react';
import * as Select from '@radix-ui/react-select';
import * as Switch from '@radix-ui/react-switch';
import {
  Check,
  ChevronDown,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
} from 'lucide-react';
import { AVAILABLE_MODELS } from '@/api/bridge';
import { useAppStore } from '@/store/useAppStore';
import { shortcutLabel } from '@/components/Icons';
import type { ApprovalDecision, RiskLevel } from '@/types/ipc';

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

function resolveProviderKeyringId(aiModel: string): 'gemini' | 'claude' | 'openai' | 'ollama' {
  const lc = aiModel.toLowerCase();
  if (lc.includes('claude')) return 'claude';
  if (lc.includes('gpt') || lc.includes('openai')) return 'openai';
  if (lc.includes('ollama') || lc.includes('本地')) return 'ollama';
  return 'gemini';
}

export const SettingsView: React.FC = () => {
  const os = useAppStore((s) => s.os);
  const network = useAppStore((s) => s.network);
  const settings = useAppStore((s) => s.settings);
  const auditLogs = useAppStore((s) => s.auditLogs);
  const syncing = useAppStore((s) => s.syncing);

  const triggerSync = useAppStore((s) => s.triggerSync);
  const openModal = useAppStore((s) => s.openModal);
  const refreshSubscription = useAppStore((s) => s.refreshSubscription);
  const deleteSubscription = useAppStore((s) => s.deleteSubscription);
  const updateSettings = useAppStore((s) => s.updateSettings);
  const saveSecret = useAppStore((s) => s.saveSecret);
  const loadAuditLogs = useAppStore((s) => s.loadAuditLogs);
  const resetDemo = useAppStore((s) => s.resetDemo);
  const pushToast = useAppStore((s) => s.pushToast);

  const [apiKeyDraft, setApiKeyDraft] = useState('');
  const [endpointDraft, setEndpointDraft] = useState('');
  const [customModelDraft, setCustomModelDraft] = useState('');
  const [savingSecret, setSavingSecret] = useState(false);

  const subscriptions = network?.subscriptions ?? [];
  const devices = settings?.sync_status?.devices ?? [];
  const aiModel = settings?.ai_model ?? AVAILABLE_MODELS[0];
  const providerKeyId = resolveProviderKeyringId(aiModel);
  const hasModelKey = Boolean(
    settings?.configured_secrets?.[`ai_key:${providerKeyId}`]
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

  const handleSaveProviderConfig = async (
    keyId: string,
    val: string,
    clearFn: () => void
  ) => {
    if (!val.trim() || savingSecret) return;
    setSavingSecret(true);
    try {
      await saveSecret('ai_key', keyId, val.trim());
      clearFn();
    } catch {
      // toast handled by store
    } finally {
      setSavingSecret(false);
    }
  };

  const handleCopySubUrl = async (name: string, urlMasked: string) => {
    try {
      await navigator.clipboard.writeText(urlMasked);
      pushToast(`已复制订阅源信息：${name}`, 'ok');
    } catch {
      pushToast('复制失败', 'warn');
    }
  };

  return (
    <div className="settings-wrap">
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
              {d.is_current ? '实时同步' : formatRelTime(d.last_sync_at)}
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
                <div className="setting-sub mono">{sub.url_masked}</div>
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
                  title="复制订阅链接"
                  onClick={() =>
                    void handleCopySubUrl(sub.name, sub.url_masked)
                  }
                >
                  <Copy size={12} />
                </button>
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
        </div>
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
                模型 API Key（系统钥匙串只写不回显）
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

        {(providerKeyId === 'openai' || providerKeyId === 'ollama') && (
          <>
            <div className="setting-row">
              <div>
                <div className="setting-title">
                  {providerKeyId === 'openai'
                    ? 'OpenAI 兼容接口地址 (Base URL)'
                    : 'Ollama 服务地址'}
                  {settings?.configured_secrets?.[
                    providerKeyId === 'openai'
                      ? 'ai_key:openai_base_url'
                      : 'ai_key:ollama_url'
                  ] && (
                    <span className="audit-badge ok" style={{ marginLeft: 8 }}>
                      已自定义
                    </span>
                  )}
                </div>
                <div className="setting-sub">
                  {providerKeyId === 'openai'
                    ? '支持 OpenAI、DeepSeek、OneAPI / NewAPI 等兼容端点'
                    : '默认 http://127.0.0.1:11434'}
                </div>
              </div>
              <form
                className="secret-input-row"
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleSaveProviderConfig(
                    providerKeyId === 'openai' ? 'openai_base_url' : 'ollama_url',
                    endpointDraft,
                    () => setEndpointDraft('')
                  );
                }}
              >
                <input
                  type="text"
                  className="secret-input"
                  placeholder={
                    providerKeyId === 'openai'
                      ? 'https://api.openai.com/v1'
                      : 'http://127.0.0.1:11434'
                  }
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
              <div>
                <div className="setting-title">
                  自定义模型标识 (Model ID)
                  {settings?.configured_secrets?.[
                    providerKeyId === 'openai'
                      ? 'ai_key:openai_model'
                      : 'ai_key:ollama_model'
                  ] && (
                    <span className="audit-badge ok" style={{ marginLeft: 8 }}>
                      已自定义
                    </span>
                  )}
                </div>
                <div className="setting-sub">
                  {providerKeyId === 'openai'
                    ? '默认 gpt-4o，可改为 deepseek-chat、gpt-4.1 等'
                    : '默认 qwen2.5:14b'}
                </div>
              </div>
              <form
                className="secret-input-row"
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleSaveProviderConfig(
                    providerKeyId === 'openai' ? 'openai_model' : 'ollama_model',
                    customModelDraft,
                    () => setCustomModelDraft('')
                  );
                }}
              >
                <input
                  type="text"
                  className="secret-input"
                  placeholder={providerKeyId === 'openai' ? 'gpt-4o' : 'qwen2.5:14b'}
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
          </>
        )}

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
              守护进程退出策略（{settings?.keepalive_on_exit ? 'Mode B 常驻' : 'Mode A 安全回滚'}）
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
                  return (
                    <tr key={log.id}>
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
                  );
                })
              ) : (
                <tr>
                  <td
                    colSpan={6}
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

      {/* Shortcuts & Demo Reset */}
      <div className="settings-section">
        <div className="settings-head">
          <span>快捷键与演示重置</span>
          <button
            type="button"
            className="btn btn-danger-ghost"
            onClick={() => void resetDemo()}
          >
            <RotateCcw size={12} />
            <span>重置演示数据</span>
          </button>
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
