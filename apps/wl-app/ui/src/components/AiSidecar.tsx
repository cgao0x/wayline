import React, { useEffect, useMemo, useRef, useState } from 'react';
import '@/styles/ai-modals.css';
import * as Select from '@radix-ui/react-select';
import * as Tooltip from '@radix-ui/react-tooltip';
import {
  Activity,
  AlertCircle,
  ArrowUp,
  Bolt,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Lock,
  Plus,
  RotateCcw,
  Server,
  Settings,
  Shield,
  Square,
  TerminalSquare,
  Trash2,
  X,
} from 'lucide-react';
import { AVAILABLE_MODELS, PROMPT_PRESETS } from '@/api/bridge';
import { ToastHost } from '@/components/ToastHost';
import { useAppStore } from '@/store/useAppStore';
import { shortcutLabel } from '@/components/Icons';
import { useI18n } from '@/i18n';
import type { AiExecutionPlanDto, HostScope } from '@/types/ipc';

function decodeBasicEntities(text: string): string {
  return text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function renderInlineFormatted(raw: string): React.ReactNode {
  const tokenRegex =
    /(<strong>[\s\S]*?<\/strong>|<code>[\s\S]*?<\/code>|\*\*[^*\n]+\*\*|`[^`\n]+`|\*[^*\n]+\*)/g;
  const parts = raw.split(tokenRegex);
  return parts.map((part, idx) => {
    if (!part) return null;
    if (part.startsWith('<strong>') && part.endsWith('</strong>')) {
      return (
        <strong key={idx}>{decodeBasicEntities(part.slice(8, -9))}</strong>
      );
    }
    if (part.startsWith('<code>') && part.endsWith('</code>')) {
      return <code key={idx}>{decodeBasicEntities(part.slice(6, -7))}</code>;
    }
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
      return <strong key={idx}>{decodeBasicEntities(part.slice(2, -2))}</strong>;
    }
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
      return <code key={idx}>{decodeBasicEntities(part.slice(1, -1))}</code>;
    }
    if (part.startsWith('*') && part.endsWith('*') && part.length > 2) {
      return <em key={idx}>{decodeBasicEntities(part.slice(1, -1))}</em>;
    }
    return <React.Fragment key={idx}>{decodeBasicEntities(part)}</React.Fragment>;
  });
}

function renderMarkdownBlocks(
  text: string,
  onCopyCode: (code: string) => void
): React.ReactNode {
  const segments = text.split(/(```[\s\S]*?```)/g);
  return segments.map((seg, segIdx) => {
    if (!seg) return null;
    if (seg.startsWith('```') && seg.endsWith('```')) {
      const inner = seg.slice(3, -3);
      const firstNl = inner.indexOf('\n');
      const lang = firstNl >= 0 ? inner.slice(0, firstNl).trim() : '';
      const code = (firstNl >= 0 ? inner.slice(firstNl + 1) : inner).replace(/\n$/, '');
      return (
        <div key={`code-${segIdx}`} className="ai-md-code-wrap">
          {lang && <div className="ai-md-code-lang">{lang}</div>}
          <pre className="ai-md-pre">
            <code>{code}</code>
          </pre>
          <button
            type="button"
            className="plan-copy-btn"
            title="复制代码块"
            aria-label="复制代码块"
            onClick={() => onCopyCode(code)}
          >
            <Copy size={11} aria-hidden="true" />
          </button>
        </div>
      );
    }

    const lines = seg.split(/\r?\n/);
    const elements: React.ReactNode[] = [];
    let ulItems: string[] = [];
    let olItems: string[] = [];

    const flushLists = (keyPrefix: string) => {
      if (ulItems.length > 0) {
        elements.push(
          <ul key={`${keyPrefix}-ul-${elements.length}`} className="ai-md-list">
            {ulItems.map((item, idx) => (
              <li key={idx}>{renderInlineFormatted(item)}</li>
            ))}
          </ul>
        );
        ulItems = [];
      }
      if (olItems.length > 0) {
        elements.push(
          <ol key={`${keyPrefix}-ol-${elements.length}`} className="ai-md-list ordered">
            {olItems.map((item, idx) => (
              <li key={idx}>{renderInlineFormatted(item)}</li>
            ))}
          </ol>
        );
        olItems = [];
      }
    };

    lines.forEach((line, lineIdx) => {
      const trimmed = line.trim();
      if (!trimmed) {
        flushLists(`${segIdx}-${lineIdx}`);
        return;
      }

      const ulMatch = trimmed.match(/^[-*]\s+(.+)$/);
      if (ulMatch) {
        if (olItems.length > 0) flushLists(`${segIdx}-${lineIdx}`);
        ulItems.push(ulMatch[1]);
        return;
      }

      const olMatch = trimmed.match(/^\d+\.\s+(.+)$/);
      if (olMatch) {
        if (ulItems.length > 0) flushLists(`${segIdx}-${lineIdx}`);
        olItems.push(olMatch[1]);
        return;
      }

      flushLists(`${segIdx}-${lineIdx}`);

      const hMatch = trimmed.match(/^(#{1,6})\s+(.+?)(?:\s+#+)?$/);
      if (hMatch) {
        elements.push(
          <div
            key={`${segIdx}-h-${lineIdx}`}
            className={`ai-md-heading level-${hMatch[1].length}`}
          >
            {renderInlineFormatted(hMatch[2])}
          </div>
        );
        return;
      }

      if (/^(?:[-*_]\s*){3,}$/.test(trimmed)) {
        elements.push(<hr key={`${segIdx}-hr-${lineIdx}`} className="ai-md-hr" />);
        return;
      }

      if (trimmed.startsWith('> ')) {
        elements.push(
          <blockquote key={`${segIdx}-q-${lineIdx}`} className="ai-md-quote">
            {renderInlineFormatted(trimmed.slice(2))}
          </blockquote>
        );
        return;
      }

      elements.push(
        <p key={`${segIdx}-p-${lineIdx}`} className="ai-md-p">
          {renderInlineFormatted(trimmed)}
        </p>
      );
    });

    flushLists(`${segIdx}-end`);
    return <React.Fragment key={`seg-${segIdx}`}>{elements}</React.Fragment>;
  });
}

function planStatusLabel(
  status: AiExecutionPlanDto['status'],
  isExpired: boolean
): {
  dotClass: string;
  text: string;
} {
  if (status === 'pending_approval' && isExpired) {
    return { dotClass: 'dot-err', text: '已过期' };
  }
  switch (status) {
    case 'completed':
      return { dotClass: 'dot-ok', text: '执行完成' };
    case 'running':
      return { dotClass: 'dot-warn pulse', text: '执行中' };
    case 'failed':
      return { dotClass: 'dot-err', text: '执行失败' };
    case 'cancelled':
      return { dotClass: 'dot-muted', text: '已取消' };
    case 'rejected':
      return { dotClass: 'dot-err', text: '已拦截' };
    case 'pending_approval':
    default:
      return { dotClass: 'dot-warn', text: '待审批' };
  }
}

function planRiskBadge(risk: AiExecutionPlanDto['risk']): {
  cls: string;
  label: string;
} {
  switch (risk) {
    case 'read_only':
      return { cls: 'risk-readonly', label: '只读' };
    case 'forbidden':
      return { cls: 'risk-forbidden', label: '拦截' };
    case 'mutation':
    default:
      return { cls: 'risk-change', label: '变更' };
  }
}

function formatCountdown(sec: number): string {
  const safe = Math.max(0, sec);
  const m = Math.floor(safe / 60);
  const s = safe % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export const AiSidecar: React.FC = () => {
  const { t, locale } = useI18n();
  const os = useAppStore((s) => s.os);
  const servers = useAppStore((s) => s.servers);
  const aiSessions = useAppStore((s) => s.aiSessions);
  const activeSessionId = useAppStore((s) => s.activeSessionId);
  const aiScope = useAppStore((s) => s.aiScope);
  const aiDraftPrompt = useAppStore((s) => s.aiDraftPrompt);
  const aiAttachedTerminalCtx = useAppStore((s) => s.aiAttachedTerminalCtx);
  const aiStreaming = useAppStore((s) => s.aiStreaming);
  const settings = useAppStore((s) => s.settings);

  const setAiOpen = useAppStore((s) => s.setAiOpen);
  const setActiveView = useAppStore((s) => s.setActiveView);
  const setAiScope = useAppStore((s) => s.setAiScope);
  const setSelectedServerId = useAppStore((s) => s.setSelectedServerId);
  const setAiDraftPrompt = useAppStore((s) => s.setAiDraftPrompt);
  const setAiAttachedTerminalCtx = useAppStore((s) => s.setAiAttachedTerminalCtx);
  const createNewAiSession = useAppStore((s) => s.createNewAiSession);
  const selectAiSession = useAppStore((s) => s.selectAiSession);
  const deleteAiSession = useAppStore((s) => s.deleteAiSession);
  const sendAiPrompt = useAppStore((s) => s.sendAiPrompt);
  const approveAiPlan = useAppStore((s) => s.approveAiPlan);
  const cancelAiPlan = useAppStore((s) => s.cancelAiPlan);
  const abortRunningAiPlan = useAppStore((s) => s.abortRunningAiPlan);
  const updateSettings = useAppStore((s) => s.updateSettings);
  const pushToast = useAppStore((s) => s.pushToast);

  const streamRef = useRef<HTMLDivElement | null>(null);
  const [expandedAstPlans, setExpandedAstPlans] = useState<Record<string, boolean>>({});
  const [ctxPreviewOpen, setCtxPreviewOpen] = useState(false);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));

  const activeSession =
    aiSessions.find((s) => s.id === activeSessionId) ?? aiSessions[0] ?? null;
  const messages = activeSession?.messages ?? [];

  const hasPendingApproval = useMemo(
    () => messages.some((m) => m.plan?.status === 'pending_approval'),
    [messages]
  );

  useEffect(() => {
    if (!hasPendingApproval) return;
    setNowSec(Math.floor(Date.now() / 1000));
    const timer = setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => clearInterval(timer);
  }, [hasPendingApproval]);

  useEffect(() => {
    if (!aiAttachedTerminalCtx) {
      setCtxPreviewOpen(false);
    }
  }, [aiAttachedTerminalCtx]);

  const requireApproval = settings?.require_approval ?? true;
  const aiProviders = settings?.ai_providers ?? [];
  const providerSelectOptions =
    aiProviders.length > 0
      ? aiProviders.map((p) => ({
          value: `profile:${p.id}`,
          label: `${p.name} · ${p.model}`,
        }))
      : AVAILABLE_MODELS.map((m) => ({ value: m, label: m }));
  const rawAiModel = settings?.ai_model ?? providerSelectOptions[0]?.value ?? AVAILABLE_MODELS[0];
  const aiModel = providerSelectOptions.some((o) => o.value === rawAiModel)
    ? rawAiModel
    : (providerSelectOptions[0]?.value ?? rawAiModel);

  useEffect(() => {
    if (streamRef.current) {
      streamRef.current.scrollTop = streamRef.current.scrollHeight;
    }
  }, [messages.length, aiStreaming, messages]);

  const scopeValue = aiScope.type === 'all' ? 'all' : aiScope.server_id;

  const handleScopeChange = (val: string) => {
    if (val === 'all') {
      setAiScope({ type: 'all' });
    } else {
      const nextScope: HostScope = { type: 'single', server_id: val };
      setAiScope(nextScope);
      setSelectedServerId(val);
    }
  };

  const handleToggleApproval = () => {
    const next = !requireApproval;
    void updateSettings({ require_approval: next });
    pushToast(
      next ? '已开启变更命令人工审批' : '已切换为自动执行模式',
      next ? 'info' : 'warn',
      'ai'
    );
  };

  const handleModelChange = (model: string) => {
    const label =
      providerSelectOptions.find((o) => o.value === model)?.label ?? model;
    void updateSettings({ ai_model: model });
    pushToast(`AI 模型已切换至 ${label}`, 'ok', 'ai');
  };

  const handleSend = () => {
    if (!aiDraftPrompt.trim() || aiStreaming) return;
    const text = aiDraftPrompt;
    void sendAiPrompt(text);
  };

  const handleCopyText = async (cmd: string, label = '已复制执行命令') => {
    try {
      await navigator.clipboard.writeText(cmd);
      pushToast(label, 'ok', 'ai');
    } catch {
      pushToast('复制失败', 'warn', 'ai');
    }
  };

  const renderGreetingContent = (msgId: string, content: string): string => {
    if (msgId !== 'm0' && !content.includes('已挂载云主机舰队')) return content;
    if (locale === 'en_us') {
      if (servers.length === 0) {
        return 'No cloud servers connected yet. Add a host under <strong>Servers</strong> or import routes first, then run diagnostics or ops tasks here.';
      }
      if (aiScope.type === 'all') {
        return `Cloud fleet attached. Active scope: <strong>All ${servers.length} hosts</strong>. Coordinate checks across Routes, Servers, and Sync &amp; Settings — <code>Mutation</code> commands require SHA-256 approval by default.`;
      }
      const curHost = servers.find((s) => s.id === aiScope.server_id) ?? servers[0];
      if (!curHost) return content;
      const svcTags = curHost.services
        .slice(0, 2)
        .map((sv) => `<code>${sv.name}</code>`)
        .join(' &amp; ');
      const svcStatus = curHost.status === 'warn' ? 'elevated load' : 'healthy';
      return `Cloud fleet attached. Active scope: <strong>${curHost.name}</strong>${
        svcTags ? ` (${svcTags} ${svcStatus})` : ''
      }. Issue diagnostics or ops commands directly; <code>Mutation</code> commands require SHA-256 approval by default.`;
    }
    if (servers.length === 0) {
      return '当前尚未接入云端主机，你可以先在「云端主机」接入节点，或在「网络与线路」导入订阅，再下达运维或诊断指令。';
    }
    if (aiScope.type === 'all') {
      return `已挂载云端主机舰队。当前作用域 <strong>全部 ${servers.length} 台主机</strong>。你可以在「网络与线路」「云端主机」「同步与设置」间协同排查，<code>Mutation</code> 变更命令默认需 SHA-256 审批。`;
    }
    const curHost = servers.find((s) => s.id === aiScope.server_id) ?? servers[0];
    if (!curHost) return content;
    const svcTags = curHost.services
      .slice(0, 2)
      .map((sv) => `<code>${sv.name}</code>`)
      .join(' 与 ');
    const svcStatus = curHost.status === 'warn' ? '存在高负载告警' : '运行正常';
    return `已挂载云端主机舰队。当前作用域 <strong>${curHost.name}</strong>${
      svcTags ? `（${svcTags} ${svcStatus}）` : ''
    }。你可以直接下达运维指令，<code>Mutation</code> 变更命令默认需 SHA-256 审批。`;
  };

  const findPromptForPlan = (msgIdx: number, planTitle: string): string => {
    for (let i = msgIdx - 1; i >= 0; i -= 1) {
      if (messages[i]?.role === 'user' && messages[i].content.trim()) {
        return messages[i].content.split('\n\n[已附带终端上下文')[0].trim();
      }
    }
    return `请重新生成并执行计划：${planTitle}`;
  };

  return (
    <aside className="ai-sidecar" aria-label={t('ai.title')}>
      <div className="sidecar-head">
        <div className="sidecar-head-left">
          <TerminalSquare size={15} strokeWidth={1.5} className="sidecar-brand-icon" aria-hidden="true" />
          <span className="sidecar-title">{t('ai.title')}</span>
          <Select.Root value={scopeValue} onValueChange={handleScopeChange}>
            <Select.Trigger
              className="radix-select-trigger host-trigger"
              aria-label={t('ai.title')}
            >
              <Select.Value />
              <Select.Icon>
                <ChevronDown size={11} aria-hidden="true" />
              </Select.Icon>
            </Select.Trigger>
            <Select.Portal>
              <Select.Content className="radix-select-content" position="popper" sideOffset={4}>
                <Select.Viewport className="radix-select-viewport">
                  {servers.map((s) => (
                    <Select.Item key={s.id} value={s.id} className="radix-select-item">
                      <Select.ItemText>@{s.name}</Select.ItemText>
                      <Select.ItemIndicator className="radix-select-item-indicator">
                        <Check size={12} />
                      </Select.ItemIndicator>
                    </Select.Item>
                  ))}
                  <Select.Item value="all" className="radix-select-item">
                    <Select.ItemText>@{t('ai.allHosts', { count: servers.length })}</Select.ItemText>
                    <Select.ItemIndicator className="radix-select-item-indicator">
                      <Check size={12} />
                    </Select.ItemIndicator>
                  </Select.Item>
                </Select.Viewport>
              </Select.Content>
            </Select.Portal>
          </Select.Root>
        </div>

        <div className="sidecar-head-right">
          <Tooltip.Root>
            <Tooltip.Trigger asChild>
              <button
                type="button"
                className={`approval-tag clickable${requireApproval ? '' : ' auto'}`}
                onClick={handleToggleApproval}
              >
                {requireApproval ? <Lock size={11} /> : <Bolt size={11} />}
                <span>{requireApproval ? t('ai.approvalMode') : t('ai.autoMode')}</span>
              </button>
            </Tooltip.Trigger>
            <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
              {locale === 'en_us'
                ? requireApproval
                  ? 'Mutation commands require manual approval. Click to switch to Auto-Run'
                  : 'Auto-Run mode active. Click to require manual approval'
                : requireApproval
                  ? '当前为变更人工审批，点击切换为自动执行'
                  : '当前为自动执行模式，点击切换为人工审批'}
              <Tooltip.Arrow className="radix-tooltip-arrow" />
            </Tooltip.Content>
          </Tooltip.Root>

          <Tooltip.Root>
            <Tooltip.Trigger asChild>
              <button
                type="button"
                className="icon-close-btn"
                aria-label={t('ai.newChatTip')}
                onClick={() => void createNewAiSession()}
              >
                <Plus size={14} />
              </button>
            </Tooltip.Trigger>
            <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
              {t('ai.newChatTip')}
              <Tooltip.Arrow className="radix-tooltip-arrow" />
            </Tooltip.Content>
          </Tooltip.Root>

          <Tooltip.Root>
            <Tooltip.Trigger asChild>
              <button
                type="button"
                className="icon-close-btn"
                aria-label={t('shell.aiTooltip')}
                onClick={() => setAiOpen(false)}
              >
                <X size={14} />
              </button>
            </Tooltip.Trigger>
            <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
              {t('shell.aiTooltip')} ({shortcutLabel('I', os)})
              <Tooltip.Arrow className="radix-tooltip-arrow" />
            </Tooltip.Content>
          </Tooltip.Root>
        </div>
      </div>

      {/* History Session Switcher Bar */}
      {aiSessions.length > 0 && (
        <div className="sidecar-session-bar">
          <Select.Root
            value={activeSession?.id ?? activeSessionId}
            onValueChange={selectAiSession}
          >
            <Select.Trigger
              className="radix-select-trigger session-trigger"
              aria-label="切换历史对话会话"
            >
              <Select.Value />
              <Select.Icon>
                <ChevronDown size={11} />
              </Select.Icon>
            </Select.Trigger>
            <Select.Portal>
              <Select.Content className="radix-select-content" position="popper" sideOffset={4}>
                <Select.Viewport className="radix-select-viewport">
                  {aiSessions.map((sess) => (
                    <Select.Item key={sess.id} value={sess.id} className="radix-select-item">
                      <Select.ItemText>
                        {sess.title} ({sess.messages.length}条)
                      </Select.ItemText>
                      <Select.ItemIndicator className="radix-select-item-indicator">
                        <Check size={12} />
                      </Select.ItemIndicator>
                    </Select.Item>
                  ))}
                </Select.Viewport>
              </Select.Content>
            </Select.Portal>
          </Select.Root>
          <button
            type="button"
            className="icon-close-btn"
            title="删除当前历史会话"
            aria-label="删除当前历史会话"
            onClick={() => {
              if (activeSession) {
                void deleteAiSession(activeSession.id);
              }
            }}
          >
            <Trash2 size={12} />
          </button>
        </div>
      )}

      <div className="ai-stream" ref={streamRef}>
        {messages.map((m, msgIdx) => {
          if (m.role === 'user') {
            return (
              <div key={m.id} className="msg-user">
                {m.content}
              </div>
            );
          }

          if (m.error_info) {
            const info = m.error_info;
            return (
              <div key={m.id} className="ai-error-card">
                <div className="ai-error-head">
                  <AlertCircle size={14} />
                  <span>AI 响应失败</span>
                </div>
                <div className="ai-error-reason">{info.reason}</div>
                <div className="ai-error-actions">
                  {(info.is_key_error || info.is_ollama_error) && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-compact"
                      onClick={() => setActiveView('settings')}
                    >
                      <Settings size={12} aria-hidden="true" />
                      <span>
                        {info.is_ollama_error
                          ? '前往检查 Ollama'
                          : '前往设置配置 Key'}
                      </span>
                    </button>
                  )}
                  {info.retry_prompt && (
                    <button
                      type="button"
                      className="btn btn-primary btn-compact"
                      disabled={aiStreaming}
                      onClick={() =>
                        void sendAiPrompt(
                          info.retry_prompt!,
                          info.retry_attached_ctx ?? null
                        )
                      }
                    >
                      <RotateCcw size={12} aria-hidden="true" />
                      <span>{t('ai.retry')}</span>
                    </button>
                  )}
                </div>
              </div>
            );
          }

          const renderedContent = renderGreetingContent(m.id, m.content);
          const plan = m.plan;

          return (
            <div key={m.id} className="msg-ai">
              <div className="msg-ai-label">
                <TerminalSquare size={13} strokeWidth={1.5} />
                <span>Wayline Copilot</span>
              </div>
              {renderedContent && (
                <div className="msg-ai-text">
                  {renderMarkdownBlocks(renderedContent, (code) =>
                    void handleCopyText(code, '已复制代码块')
                  )}
                </div>
              )}

              {plan && (() => {
                const riskMeta = planRiskBadge(plan.risk);
                const remainingSec = Math.max(0, plan.expires_at - nowSec);
                const isExpired =
                  plan.status === 'pending_approval' && remainingSec <= 0;
                const stateMeta = planStatusLabel(plan.status, isExpired);
                const logs = plan.logs ?? [];
                const astExpanded = Boolean(expandedAstPlans[plan.plan_id]);
                const shouldCollapseAst =
                  plan.ast_summary.length > 2 && !astExpanded;

                return (
                  <div className="plan-box">
                    <div className="plan-head">
                      <div className="plan-head-left">
                        <span className={`plan-risk-badge ${riskMeta.cls}`}>
                          {riskMeta.label}
                        </span>
                        <span className="plan-title" title={plan.title}>
                          {plan.title}
                        </span>
                      </div>
                      <span className="plan-state">
                        <span className={`status-dot ${stateMeta.dotClass}`} />
                        <span>{stateMeta.text}</span>
                        {plan.status === 'pending_approval' && !isExpired && (
                          <span className="plan-ttl-badge mono tabular">
                            <Clock size={10} />
                            <span>{formatCountdown(remainingSec)}</span>
                          </span>
                        )}
                      </span>
                    </div>

                    {plan.ast_summary.length > 0 && (
                      <div className="plan-ast">
                        {shouldCollapseAst ? (
                          <button
                            type="button"
                            className="plan-ast-chip clickable"
                            onClick={() =>
                              setExpandedAstPlans((prev) => ({
                                ...prev,
                                [plan.plan_id]: true,
                              }))
                            }
                          >
                            <span>
                              AST 检查 ({plan.ast_summary.length} 项) · 点击展开
                            </span>
                            <ChevronDown size={10} />
                          </button>
                        ) : (
                          <>
                            {plan.ast_summary.map((item, idx) => (
                              <span key={idx} className="plan-ast-chip">
                                {item}
                              </span>
                            ))}
                            {plan.ast_summary.length > 2 && (
                              <button
                                type="button"
                                className="plan-ast-chip clickable"
                                onClick={() =>
                                  setExpandedAstPlans((prev) => ({
                                    ...prev,
                                    [plan.plan_id]: false,
                                  }))
                                }
                              >
                                <span>收起</span>
                                <ChevronUp size={10} />
                              </button>
                            )}
                          </>
                        )}
                        <span className="plan-ast-chip">
                          SHA256:{plan.command_sha256.slice(0, 8)}
                        </span>
                      </div>
                    )}

                    <div className="plan-code-wrap">
                      <div className="plan-code">{plan.command}</div>
                      <button
                        type="button"
                        className="plan-copy-btn"
                        title="复制命令"
                        aria-label="复制命令"
                        onClick={() => void handleCopyText(plan.command)}
                      >
                        <Copy size={12} aria-hidden="true" />
                      </button>
                    </div>

                    {logs.length > 0 && (
                      <div className="plan-logs-wrap">
                        <div className="plan-logs">
                          {logs.map((l, idx) => {
                            const cls =
                              l.level === 'ok'
                                ? 'log-ok'
                                : l.level === 'warn'
                                  ? 'log-warn'
                                  : l.level === 'err'
                                    ? 'log-err'
                                    : 'log-info';
                            return (
                              <div key={idx} className={cls}>
                                [{l.ts}] [{l.host_name}] {l.line}
                              </div>
                            );
                          })}
                        </div>
                        <button
                          type="button"
                          className="plan-copy-btn"
                          title="复制执行输出"
                          aria-label="复制执行输出"
                          onClick={() =>
                            void handleCopyText(
                              logs
                                .map((l) => `[${l.ts}] [${l.host_name}] ${l.line}`)
                                .join('\n'),
                              '已复制执行输出'
                            )
                          }
                        >
                          <Copy size={12} aria-hidden="true" />
                        </button>
                      </div>
                    )}

                    {plan.status === 'pending_approval' && (
                      <div className="plan-foot">
                        <button
                          type="button"
                          className="btn btn-ghost"
                          onClick={() => void cancelAiPlan(plan.plan_id)}
                        >
                          {t('ai.cancel')}
                        </button>
                        {isExpired ? (
                          <button
                            type="button"
                            className="btn btn-primary"
                            disabled={aiStreaming}
                            onClick={() =>
                              void sendAiPrompt(
                                findPromptForPlan(msgIdx, plan.title)
                              )
                            }
                          >
                            <RotateCcw size={12} />
                            <span>{t('ai.regenerate')}</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-primary"
                            disabled={aiStreaming}
                            onClick={() =>
                              void approveAiPlan(plan.plan_id, plan.command_sha256)
                            }
                          >
                            {t('ai.approve')}
                          </button>
                        )}
                      </div>
                    )}

                    {plan.status === 'running' && (
                      <div className="plan-foot">
                        <button
                          type="button"
                          className="btn btn-danger-ghost"
                          onClick={() => void abortRunningAiPlan(plan.plan_id)}
                        >
                          <Square size={12} />
                          <span>{t('ai.abort')}</span>
                        </button>
                      </div>
                    )}
                  </div>
                );
              })()}
            </div>
          );
        })}

        {messages.length <= 1 && (
          <div className="ai-welcome-card">
            <div className="ai-welcome-title">
              {t('ai.welcomeTitle')}
            </div>
            <div className="ai-context-pills">
              {servers.map((s) => {
                const isActive =
                  aiScope.type === 'single' && aiScope.server_id === s.id;
                const dotCls =
                  s.status === 'ok'
                    ? 'dot-ok'
                    : s.status === 'warn'
                      ? 'dot-warn'
                      : 'dot-err';
                return (
                  <button
                    key={s.id}
                    type="button"
                    className={`ai-context-pill${isActive ? ' active' : ''}`}
                    onClick={() => {
                      setAiScope({ type: 'single', server_id: s.id });
                      setSelectedServerId(s.id);
                    }}
                  >
                    <span className={`status-dot ${dotCls}`} aria-hidden="true" />
                    <span>{s.name}</span>
                  </button>
                );
              })}
            </div>
            <div className="ai-starter-grid">
              {PROMPT_PRESETS.map((preset) => {
                const Icon =
                  preset.icon === 'shield'
                    ? Shield
                    : preset.icon === 'activity'
                      ? Activity
                      : Server;
                return (
                  <button
                    key={preset.key}
                    type="button"
                    className="ai-starter-btn"
                    onClick={() => void sendAiPrompt(preset.text)}
                  >
                    <span className="ai-starter-icon">
                      <Icon size={14} />
                    </span>
                    <div>
                      <div className="ai-starter-title">{preset.label}</div>
                      <div className="ai-starter-desc">{preset.desc}</div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>

      <div className="ai-composer-wrap">
        {messages.length > 1 && (
          <div className="prompt-chips">
            {PROMPT_PRESETS.map((preset) => (
              <button
                key={preset.key}
                type="button"
                className="prompt-chip"
                onClick={() => void sendAiPrompt(preset.text)}
              >
                {preset.label}
              </button>
            ))}
          </div>
        )}

        {aiAttachedTerminalCtx !== null && (
          <div className="ai-ctx-preview-box">
            <div className="ai-ctx-preview-bar">
              <span>
                已附加终端上下文 ({aiAttachedTerminalCtx.split('\n').length} 行)
              </span>
              <div className="ai-ctx-bar-actions">
                <button
                  type="button"
                  className="ai-ctx-toggle-btn"
                  onClick={() => setCtxPreviewOpen((v) => !v)}
                >
                  {ctxPreviewOpen ? '收起预览' : '预览/编辑'}
                </button>
                <button
                  type="button"
                  className="ai-ctx-clear-btn"
                  onClick={() => setAiAttachedTerminalCtx(null)}
                  aria-label="清除终端上下文"
                >
                  <X size={12} aria-hidden="true" />
                </button>
              </div>
            </div>
            {ctxPreviewOpen && (
              <textarea
                className="ai-ctx-textarea mono"
                rows={4}
                spellCheck={false}
                value={aiAttachedTerminalCtx}
                onChange={(e) => setAiAttachedTerminalCtx(e.target.value)}
                aria-label="编辑附加的终端上下文"
              />
            )}
          </div>
        )}

        <div className="composer-box">
          <textarea
            className="composer-input"
            rows={1}
            placeholder={t('ai.inputPlaceholder')}
            value={aiDraftPrompt}
            onChange={(e) => setAiDraftPrompt(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                handleSend();
              }
            }}
          />
          <div className="composer-bar">
            <Select.Root value={aiModel} onValueChange={handleModelChange}>
              <Select.Trigger
                className="radix-select-trigger model-trigger"
                aria-label="选择推理模型"
              >
                <Select.Value />
                <Select.Icon>
                  <ChevronDown size={11} />
                </Select.Icon>
              </Select.Trigger>
              <Select.Portal>
                <Select.Content className="radix-select-content" position="popper" sideOffset={4}>
                  <Select.Viewport className="radix-select-viewport">
                    {providerSelectOptions.map((opt) => (
                      <Select.Item
                        key={opt.value}
                        value={opt.value}
                        className="radix-select-item"
                      >
                        <Select.ItemText>{opt.label}</Select.ItemText>
                        <Select.ItemIndicator className="radix-select-item-indicator">
                          <Check size={12} />
                        </Select.ItemIndicator>
                      </Select.Item>
                    ))}
                  </Select.Viewport>
                </Select.Content>
              </Select.Portal>
            </Select.Root>

            <button
              type="button"
              className="send-btn"
              disabled={!aiDraftPrompt.trim() || aiStreaming}
              aria-label="发送指令"
              onClick={handleSend}
            >
              <ArrowUp size={15} />
            </button>
          </div>
        </div>
      </div>
      <ToastHost scope="ai" />
    </aside>
  );
};
