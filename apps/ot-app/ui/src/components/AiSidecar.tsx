import React, { useEffect, useRef } from 'react';
import * as Select from '@radix-ui/react-select';
import * as Tooltip from '@radix-ui/react-tooltip';
import {
  ArrowUp,
  Bolt,
  Check,
  ChevronDown,
  Copy,
  Lock,
  Plus,
  Server,
  Shield,
  Sparkles,
  Square,
  X,
  Activity,
} from 'lucide-react';
import { AVAILABLE_MODELS, PROMPT_PRESETS } from '@/api/bridge';
import { useAppStore } from '@/store/useAppStore';
import { shortcutLabel } from '@/components/Icons';
import type { AiExecutionPlanDto, HostScope } from '@/types/ipc';

function decodeBasicEntities(text: string): string {
  return text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function renderFormattedText(raw: string): React.ReactNode {
  const tokenRegex = /(<strong>[\s\S]*?<\/strong>|<code>[\s\S]*?<\/code>)/g;
  const parts = raw.split(tokenRegex);
  return parts.map((part, idx) => {
    if (part.startsWith('<strong>') && part.endsWith('</strong>')) {
      return (
        <strong key={idx}>{decodeBasicEntities(part.slice(8, -9))}</strong>
      );
    }
    if (part.startsWith('<code>') && part.endsWith('</code>')) {
      return <code key={idx}>{decodeBasicEntities(part.slice(6, -7))}</code>;
    }
    return <React.Fragment key={idx}>{decodeBasicEntities(part)}</React.Fragment>;
  });
}

function planStatusLabel(status: AiExecutionPlanDto['status']): {
  dotClass: string;
  text: string;
} {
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

export const AiSidecar: React.FC = () => {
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
  const setAiScope = useAppStore((s) => s.setAiScope);
  const setSelectedServerId = useAppStore((s) => s.setSelectedServerId);
  const setAiDraftPrompt = useAppStore((s) => s.setAiDraftPrompt);
  const setAiAttachedTerminalCtx = useAppStore((s) => s.setAiAttachedTerminalCtx);
  const createNewAiSession = useAppStore((s) => s.createNewAiSession);
  const sendAiPrompt = useAppStore((s) => s.sendAiPrompt);
  const approveAiPlan = useAppStore((s) => s.approveAiPlan);
  const cancelAiPlan = useAppStore((s) => s.cancelAiPlan);
  const abortRunningAiPlan = useAppStore((s) => s.abortRunningAiPlan);
  const updateSettings = useAppStore((s) => s.updateSettings);
  const pushToast = useAppStore((s) => s.pushToast);

  const streamRef = useRef<HTMLDivElement | null>(null);

  const activeSession =
    aiSessions.find((s) => s.id === activeSessionId) ?? aiSessions[0] ?? null;
  const messages = activeSession?.messages ?? [];

  const requireApproval = settings?.require_approval ?? true;
  const aiModel = settings?.ai_model ?? AVAILABLE_MODELS[0];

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
      next ? 'info' : 'warn'
    );
  };

  const handleModelChange = (model: string) => {
    void updateSettings({ ai_model: model });
    pushToast(`AI 模型已切换至 ${model}`, 'ok');
  };

  const handleSend = () => {
    if (!aiDraftPrompt.trim() || aiStreaming) return;
    const text = aiDraftPrompt;
    void sendAiPrompt(text);
  };

  const handleCopyCommand = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      pushToast('已复制执行命令', 'ok');
    } catch {
      pushToast('复制命令失败', 'warn');
    }
  };

  const renderGreetingContent = (msgId: string, content: string): string => {
    if (msgId !== 'm0' || servers.length === 0) return content;
    if (aiScope.type === 'all') {
      return `已挂载云主机舰队。当前作用域 <strong>全部 ${servers.length} 台主机</strong>。你可以直接下达运维指令，<code>Mutation</code> 变更命令默认需 SHA-256 审批。`;
    }
    const curHost = servers.find((s) => s.id === aiScope.server_id) ?? servers[0];
    if (!curHost) return content;
    const svcTags = curHost.services
      .slice(0, 2)
      .map((sv) => `<code>${sv.name}</code>`)
      .join(' 与 ');
    const svcStatus = curHost.status === 'warn' ? '存在高负载告警' : '运行正常';
    return `已挂载云主机舰队。当前作用域 <strong>${curHost.name}</strong>${
      svcTags ? `（${svcTags} ${svcStatus}）` : ''
    }。你可以直接下达运维指令，<code>Mutation</code> 变更命令默认需 SHA-256 审批。`;
  };

  return (
    <aside className="ai-sidecar" aria-label="AI 运维助手侧栏">
      <div className="sidecar-head">
        <div className="sidecar-head-left">
          <Sparkles size={14} style={{ color: 'var(--accent)', flexShrink: 0 }} />
          <span className="sidecar-title">AI 助手</span>
          <Select.Root value={scopeValue} onValueChange={handleScopeChange}>
            <Select.Trigger
              className="radix-select-trigger host-trigger"
              aria-label="选择 AI 目标主机"
            >
              <Select.Value />
              <Select.Icon>
                <ChevronDown size={11} />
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
                    <Select.ItemText>@全部主机 ({servers.length} 台)</Select.ItemText>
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
                <span>{requireApproval ? '审批模式' : '自动执行'}</span>
              </button>
            </Tooltip.Trigger>
            <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
              {requireApproval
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
                aria-label="新建会话"
                onClick={() => void createNewAiSession()}
              >
                <Plus size={14} />
              </button>
            </Tooltip.Trigger>
            <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
              开启新对话上下文
              <Tooltip.Arrow className="radix-tooltip-arrow" />
            </Tooltip.Content>
          </Tooltip.Root>

          <Tooltip.Root>
            <Tooltip.Trigger asChild>
              <button
                type="button"
                className="icon-close-btn"
                aria-label="收起 AI 侧栏"
                onClick={() => setAiOpen(false)}
              >
                <X size={14} />
              </button>
            </Tooltip.Trigger>
            <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
              收起侧栏 ({shortcutLabel('I', os)})
              <Tooltip.Arrow className="radix-tooltip-arrow" />
            </Tooltip.Content>
          </Tooltip.Root>
        </div>
      </div>

      <div className="ai-stream" ref={streamRef}>
        {messages.map((m) => {
          if (m.role === 'user') {
            return (
              <div key={m.id} className="msg-user">
                {m.content}
              </div>
            );
          }

          const renderedContent = renderGreetingContent(m.id, m.content);
          const plan = m.plan;

          return (
            <div key={m.id} className="msg-ai">
              <div className="msg-ai-label">
                <Sparkles size={12} />
                <span>OpenTruth Copilot</span>
              </div>
              {renderedContent && (
                <div className="msg-ai-text">
                  {renderFormattedText(renderedContent)}
                </div>
              )}

              {plan && (() => {
                const riskMeta = planRiskBadge(plan.risk);
                const stateMeta = planStatusLabel(plan.status);
                const logs = plan.logs ?? [];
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
                      </span>
                    </div>

                    {plan.ast_summary.length > 0 && (
                      <div className="plan-ast">
                        {plan.ast_summary.map((item, idx) => (
                          <span key={idx} className="plan-ast-chip">
                            {item}
                          </span>
                        ))}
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
                        onClick={() => void handleCopyCommand(plan.command)}
                      >
                        <Copy size={12} />
                      </button>
                    </div>

                    {logs.length > 0 && (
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
                    )}

                    {plan.status === 'pending_approval' && (
                      <div className="plan-foot">
                        <button
                          type="button"
                          className="btn btn-ghost"
                          onClick={() => void cancelAiPlan(plan.plan_id)}
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={() =>
                            void approveAiPlan(plan.plan_id, plan.command_sha256)
                          }
                        >
                          批准执行
                        </button>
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
                          <span>中止</span>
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
            <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--ink-secondary)' }}>
              快速上下文与运维场景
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
                    className="ai-context-pill"
                    style={
                      isActive
                        ? {
                            borderColor: 'var(--accent)',
                            color: 'var(--ink-primary)',
                            fontWeight: 500,
                          }
                        : undefined
                    }
                    onClick={() => {
                      setAiScope({ type: 'single', server_id: s.id });
                      setSelectedServerId(s.id);
                    }}
                  >
                    <span className={`status-dot ${dotCls}`} />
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

        {aiAttachedTerminalCtx && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 6,
              padding: '4px 8px',
              borderRadius: 6,
              background: 'var(--accent-soft)',
              color: 'var(--accent)',
              fontSize: 11,
            }}
          >
            <span>
              已附加终端上下文 ({aiAttachedTerminalCtx.split('\n').length} 行)
            </span>
            <button
              type="button"
              onClick={() => setAiAttachedTerminalCtx(null)}
              aria-label="清除终端上下文"
            >
              <X size={12} />
            </button>
          </div>
        )}

        <div className="composer-box">
          <textarea
            className="composer-input"
            rows={1}
            placeholder="输入服务器任务、诊断需求或 SSH 运维指令..."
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
                    {AVAILABLE_MODELS.map((model) => (
                      <Select.Item
                        key={model}
                        value={model}
                        className="radix-select-item"
                      >
                        <Select.ItemText>{model}</Select.ItemText>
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
    </aside>
  );
};
