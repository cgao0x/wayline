import React, { useMemo, useState } from 'react';
import * as Select from '@radix-ui/react-select';
import * as Switch from '@radix-ui/react-switch';
import * as Tooltip from '@radix-ui/react-tooltip';
import { Check, ChevronDown, Pause, Play, Plus, Search, Trash2, X } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { useI18n, type I18nKey } from '@/i18n';
import { InfoHint } from '@/components/InfoHint';
import type { DiagStepEvent, TrafficPolicy } from '@/types/ipc';
import '@/styles/views.css';

function formatRate(bps: number): string {
  if (bps <= 0) return '0 B/s';
  if (bps < 1024) return `${bps} B/s`;
  if (bps < 1_000_000) return `${(bps / 1024).toFixed(0)} KB/s`;
  return `${(bps / 1_000_000).toFixed(2)} MB/s`;
}

function policyLabelKey(pol: TrafficPolicy): I18nKey {
  switch (pol) {
    case 'proxy':
      return 'traffic.pol.proxy';
    case 'direct':
      return 'traffic.pol.direct';
    case 'reject':
      return 'traffic.pol.reject';
  }
}

function buildSmoothPath(pts: ReadonlyArray<readonly [number, number]>, maxY: number): string {
  if (pts.length === 0) return '';
  if (pts.length === 1) return `M${pts[0][0]},${pts[0][1]}`;
  if (pts.length === 2) {
    return `M${pts[0][0]},${pts[0][1]} L${pts[1][0]},${pts[1][1]}`;
  }
  const parts = [`M${pts[0][0]},${pts[0][1]}`];
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(0, i - 1)];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[Math.min(pts.length - 1, i + 2)];
    const cp1x = Number((p1[0] + (p2[0] - p0[0]) / 6).toFixed(1));
    const cp1y = Number(Math.min(maxY, Math.max(0, p1[1] + (p2[1] - p0[1]) / 6)).toFixed(1));
    const cp2x = Number((p2[0] - (p3[0] - p1[0]) / 6).toFixed(1));
    const cp2y = Number(Math.min(maxY, Math.max(0, p2[1] - (p3[1] - p1[1]) / 6)).toFixed(1));
    parts.push(`C${cp1x},${cp1y} ${cp2x},${cp2y} ${p2[0]},${p2[1]}`);
  }
  return parts.join(' ');
}

function renderSparklineSvg(
  downArr: number[],
  upArr: number[],
  showDots: boolean
) {
  const down = downArr.length > 0 ? downArr : [0, 0];
  const up = upArr.length > 0 ? upArr : [0, 0];
  const w = 640;
  const h = 132;
  const padTop = 12;
  const padBottom = 16;
  const padLeft = 2;
  const padRight = 54;
  const plotW = w - padLeft - padRight;
  const baselineY = h - padBottom;
  const maxVal = Math.max(6, ...down, ...up) * 1.15;
  const midVal = maxVal / 2;

  const formatTick = (val: number): string =>
    val === 0 ? '0 Mbps' : `${val >= 10 ? Math.round(val) : val.toFixed(1)} M`;

  const buildPoints = (arr: number[]) =>
    arr.map((v, idx) => {
      const x =
        arr.length === 1
          ? padLeft + plotW
          : padLeft + (idx / (arr.length - 1)) * plotW;
      const y =
        baselineY - (Math.max(0, v) / maxVal) * (baselineY - padTop);
      return [Number(x.toFixed(1)), Number(y.toFixed(1))] as const;
    });

  const dPts = buildPoints(down);
  const uPts = buildPoints(up);
  const dLine = buildSmoothPath(dPts, baselineY);
  const uLine = buildSmoothPath(uPts, baselineY);
  const firstX = dPts[0]?.[0] ?? padLeft;
  const lastX = dPts[dPts.length - 1]?.[0] ?? padLeft + plotW;
  const dArea = `${dLine} L${lastX},${baselineY} L${firstX},${baselineY} Z`;
  const lastD = dPts[dPts.length - 1];
  const lastU = uPts[uPts.length - 1];
  const midY = Number(((padTop + baselineY) / 2).toFixed(1));
  const plotEndX = padLeft + plotW;

  return (
    <svg
      className="sparkline-svg"
      viewBox={`0 0 ${w} ${h}`}
      preserveAspectRatio="none"
      aria-label="实时下行与上行速率曲线"
    >
      <defs>
        <linearGradient id="otDownFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.18" />
          <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.0" />
        </linearGradient>
      </defs>
      <line x1={padLeft} y1={padTop} x2={plotEndX} y2={padTop} className="sparkline-gridline" />
      <line x1={padLeft} y1={midY} x2={plotEndX} y2={midY} className="sparkline-gridline" />
      <line x1={padLeft} y1={baselineY} x2={plotEndX} y2={baselineY} className="sparkline-gridline" />
      <text x={w - 2} y={padTop + 3} textAnchor="end" className="sparkline-tick">
        {formatTick(maxVal)}
      </text>
      <text x={w - 2} y={midY + 3} textAnchor="end" className="sparkline-tick">
        {formatTick(midVal)}
      </text>
      <text x={w - 2} y={baselineY + 3} textAnchor="end" className="sparkline-tick">
        0 Mbps
      </text>
      <path d={dArea} fill="url(#otDownFill)" />
      <path
        d={uLine}
        fill="none"
        stroke="var(--ink-secondary)"
        strokeOpacity="0.6"
        strokeWidth="1.5"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
      <path
        d={dLine}
        fill="none"
        stroke="var(--accent)"
        strokeWidth="2"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
      {showDots && lastD && lastU && (
        <>
          <circle cx={lastU[0]} cy={lastU[1]} r="2.5" fill="var(--ink-secondary)" />
          <circle
            cx={lastD[0]}
            cy={lastD[1]}
            r="3.5"
            fill="var(--accent)"
            stroke="var(--surface-bg)"
            strokeWidth="1.5"
          />
        </>
      )}
    </svg>
  );
}

const DIAG_ITEMS: Array<{
  step: Exclude<DiagStepEvent['step'], 'completed'>;
  labelKey: I18nKey;
}> = [
  { step: 'doh_check', labelKey: 'traffic.diag.doh' },
  { step: 'tls13_alpn', labelKey: 'traffic.diag.tls' },
  { step: 'exit_ip_purity', labelKey: 'traffic.diag.purity' },
  { step: 'web_rtc_leak', labelKey: 'traffic.diag.webrtc' },
];

type DiagMatchedEvent = Exclude<DiagStepEvent, { step: 'completed' }>;

interface DiagCardView {
  metric: string;
  primary: string;
  secondary: string;
}

function formatDiagCard(
  matched: DiagMatchedEvent | undefined,
  isRunning: boolean,
  isEn: boolean,
  waitingLabel: string,
  probingLabel: string
): DiagCardView {
  if (!matched) {
    return {
      metric: '--',
      primary: isRunning ? probingLabel : waitingLabel,
      secondary: isEn ? 'Ready to verify' : '等待探测结果',
    };
  }

  const parts = matched.summary
    .split(/\s*·\s*/)
    .map((s) => s.trim())
    .filter(Boolean);

  switch (matched.step) {
    case 'doh_check': {
      const viaOrDetail = parts.slice(1).join(' · ') || matched.summary;
      return {
        metric: matched.latency_ms > 0 ? `${matched.latency_ms} ms` : '--',
        primary: matched.ok
          ? isEn
            ? 'DoH encrypted'
            : 'DoH 加密正常'
          : isEn
            ? 'DoH probe failed'
            : 'DoH 探测异常',
        secondary: viaOrDetail,
      };
    }
    case 'tls13_alpn': {
      const protoMetric = matched.negotiated !== 'none' ? matched.negotiated : isEn ? 'Failed' : '失败';
      const detail = parts.slice(1).join(' · ') || matched.summary;
      return {
        metric: protoMetric,
        primary: matched.ok
          ? isEn
            ? 'ALPN verified'
            : 'ALPN 握手成功'
          : isEn
            ? 'TLS handshake failed'
            : 'TLS 握手失败',
        secondary: detail,
      };
    }
    case 'exit_ip_purity': {
      const endpointPart = parts[0] ?? matched.asn;
      const tailDetail =
        parts.length > 1
          ? parts.slice(1).join(' · ')
          : matched.asn;
      return {
        metric: `${matched.risk_score}/100`,
        primary: endpointPart,
        secondary: tailDetail,
      };
    }
    case 'web_rtc_leak': {
      const isLeak = matched.leaked_ips.length > 0;
      return {
        metric: matched.ok
          ? isEn
            ? 'Protected'
            : '已防护'
          : isLeak
            ? `${matched.leaked_ips.length} IP`
            : isEn
              ? 'Exposed'
              : '未隔离',
        primary: parts[0] ?? matched.summary,
        secondary:
          parts.slice(1).join(' · ') ||
          (matched.ok
            ? isEn
              ? 'No public IP leak'
              : '未检测到公网泄漏'
            : matched.summary),
      };
    }
  }
}

export const TrafficView: React.FC = () => {
  const network = useAppStore((s) => s.network);
  const trafficFrame = useAppStore((s) => s.trafficFrame);
  const trafficHistory = useAppStore((s) => s.trafficHistory);
  const trafficPaused = useAppStore((s) => s.trafficPaused);
  const trafficTab = useAppStore((s) => s.trafficTab);
  const connQuery = useAppStore((s) => s.connQuery);
  const connPolicyFilter = useAppStore((s) => s.connPolicyFilter);
  const rules = useAppStore((s) => s.rules);
  const diagOpen = useAppStore((s) => s.diagOpen);
  const diagState = useAppStore((s) => s.diagState);
  const diagSteps = useAppStore((s) => s.diagSteps);

  const toggleTrafficPaused = useAppStore((s) => s.toggleTrafficPaused);
  const setTrafficTab = useAppStore((s) => s.setTrafficTab);
  const setConnQuery = useAppStore((s) => s.setConnQuery);
  const setConnPolicyFilter = useAppStore((s) => s.setConnPolicyFilter);
  const overrideConnectionPolicy = useAppStore(
    (s) => s.overrideConnectionPolicy
  );
  const toggleRule = useAppStore((s) => s.toggleRule);
  const addTrafficRule = useAppStore((s) => s.addTrafficRule);
  const deleteRule = useAppStore((s) => s.deleteRule);
  const { t, locale } = useI18n();

  const [addRuleOpen, setAddRuleOpen] = useState(false);
  const [confirmDeleteRuleId, setConfirmDeleteRuleId] = useState<string | null>(null);
  const [ruleName, setRuleName] = useState('');
  const [ruleMatchExpr, setRuleMatchExpr] = useState('');
  const [rulePolicy, setRulePolicy] = useState<TrafficPolicy>('proxy');
  const [ruleDesc, setRuleDesc] = useState('');
  const [addingRule, setAddingRule] = useState(false);

  const connected = network?.connected ?? false;
  const tunEnabled = network?.tun_enabled ?? true;
  const connections = trafficFrame?.connections ?? [];
  const activeConnCount = trafficFrame?.active_conn_count ?? 0;

  const downMbps =
    trafficFrame !== null
      ? (trafficFrame.down_bps * 8) / 1_000_000
      : trafficHistory.downMbps[trafficHistory.downMbps.length - 1] ?? 0;
  const upMbps =
    trafficFrame !== null
      ? (trafficFrame.up_bps * 8) / 1_000_000
      : trafficHistory.upMbps[trafficHistory.upMbps.length - 1] ?? 0;

  const filteredConns = useMemo(() => {
    const q = connQuery.trim().toLowerCase();
    return connections.filter((c) => {
      const matchPol =
        connPolicyFilter === 'all' || c.policy === connPolicyFilter;
      const matchQ =
        !q ||
        c.target_host.toLowerCase().includes(q) ||
        c.process_name.toLowerCase().includes(q) ||
        c.exit_node.toLowerCase().includes(q);
      return matchPol && matchQ;
    });
  }, [connections, connQuery, connPolicyFilter]);

  const policyPills: Array<{ id: 'all' | TrafficPolicy; label: string }> = [
    { id: 'all', label: t('traffic.pol.all') },
    { id: 'proxy', label: t('traffic.pol.proxy') },
    { id: 'direct', label: t('traffic.pol.direct') },
    { id: 'reject', label: t('traffic.pol.reject') },
  ];

  const handleAddRuleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ruleName.trim() || !ruleMatchExpr.trim() || addingRule) return;
    setAddingRule(true);
    try {
      await addTrafficRule({
        name: ruleName.trim(),
        description: ruleDesc.trim(),
        match_expr: ruleMatchExpr.trim(),
        policy: rulePolicy,
      });
      setRuleName('');
      setRuleMatchExpr('');
      setRuleDesc('');
      setRulePolicy('proxy');
      setAddRuleOpen(false);
    } catch {
      // toast handled by store
    } finally {
      setAddingRule(false);
    }
  };

  return (
    <>
      <div className="telemetry-grid">
        <div className="metric-cell">
          <div className="metric-label">{t('traffic.downRate')}</div>
          <div className="metric-value metric-figure mono tabular">
            {downMbps.toFixed(1)} Mbps
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">{t('traffic.upRate')}</div>
          <div className="metric-value metric-figure mono tabular">
            {upMbps.toFixed(1)} Mbps
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">{t('traffic.activeConns')}</div>
          <div className="metric-value metric-figure mono tabular">{activeConnCount}</div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">{t('traffic.blockedToday')}</div>
          <div className="metric-value metric-figure mono tabular">
            {trafficFrame?.blocked_today_count ?? 0}
          </div>
        </div>
      </div>

      <div className="telemetry-toolbar">
        <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
          {t('traffic.enginePrefix')}
          {tunEnabled ? t('traffic.engineTun') : t('traffic.engineSys')}
        </span>
        <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
          {connected ? t('traffic.engineRunning') : t('traffic.engineStandby')}
        </span>
      </div>

      <div className="sparkline-card">
        <div className="sparkline-head">
          <div className="sparkline-legend">
            <strong style={{ fontWeight: 600, color: 'var(--ink-primary)' }}>
              {t('traffic.throughput')}
            </strong>
            <span className="mono tabular">
              ↓ {downMbps.toFixed(1)} Mbps · ↑ {upMbps.toFixed(1)} Mbps
            </span>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-compact"
            onClick={() => void toggleTrafficPaused()}
          >
            {trafficPaused ? (
              <Play size={12} aria-hidden="true" />
            ) : (
              <Pause size={12} aria-hidden="true" />
            )}
            <span>{trafficPaused ? t('traffic.resume') : t('traffic.pause')}</span>
          </button>
        </div>
        <div>
          {renderSparklineSvg(
            trafficHistory.downMbps,
            trafficHistory.upMbps,
            connected && !trafficPaused
          )}
        </div>
      </div>

      {diagOpen && (
        <div className="diag-strip">
          {DIAG_ITEMS.map((item, idx) => {
            const matched = diagSteps.find(
              (s): s is DiagMatchedEvent => s.step === item.step
            );
            const isRunning =
              !matched &&
              diagState === 'running' &&
              diagSteps.length === idx;
            const dotCls = matched
              ? matched.ok
                ? 'dot-ok'
                : 'dot-warn'
              : isRunning
                ? 'dot-warn pulse'
                : 'dot-muted';
            const card = formatDiagCard(
              matched,
              isRunning,
              locale === 'en_us',
              t('traffic.diag.waiting'),
              t('traffic.diag.probing')
            );
            return (
              <div
                key={item.step}
                className="diag-item"
                title={matched?.summary}
              >
                <div className="diag-item-head">
                  <span className="diag-item-title">
                    <span className={`status-dot ${dotCls}`} />
                    <span className="diag-item-label">{t(item.labelKey)}</span>
                  </span>
                  <span className="diag-item-metric mono tabular">{card.metric}</span>
                </div>
                <div className="diag-item-primary">{card.primary}</div>
                <div className="diag-item-sub">{card.secondary}</div>
              </div>
            );
          })}
        </div>
      )}

      <div className="filter-bar">
        <div className="tab-strip">
          <Tooltip.Root>
            <Tooltip.Trigger asChild>
              <button
                type="button"
                className={`tab-link${trafficTab === 'connections' ? ' active' : ''}`}
                onClick={() => setTrafficTab('connections')}
              >
                {t('traffic.tabConns', {
                  total: connections.length,
                  active: activeConnCount,
                })}
              </button>
            </Tooltip.Trigger>
            <Tooltip.Portal>
              <Tooltip.Content className="radix-tooltip-content" side="bottom" sideOffset={6}>
                {t('traffic.overrideHint')}
                <Tooltip.Arrow className="radix-tooltip-arrow" />
              </Tooltip.Content>
            </Tooltip.Portal>
          </Tooltip.Root>
          <button
            type="button"
            className={`tab-link${trafficTab === 'rules' ? ' active' : ''}`}
            onClick={() => setTrafficTab('rules')}
          >
            {t('traffic.tabRules', { count: rules.length })}
          </button>
        </div>
        {trafficTab === 'rules' ? (
          <button
            type="button"
            className="btn btn-primary btn-compact"
            onClick={() => setAddRuleOpen((v) => !v)}
          >
            {addRuleOpen ? (
              <X size={12} aria-hidden="true" />
            ) : (
              <Plus size={12} aria-hidden="true" />
            )}
            <span>
              {addRuleOpen ? t('traffic.collapseForm') : t('traffic.addRule')}
            </span>
          </button>
        ) : null}
      </div>

      {trafficTab === 'connections' ? (
        <>
          <div className="traffic-filter-row">
            <div className="traffic-search-wrap">
              <Search size={12} className="svg-icon" aria-hidden="true" />
              <input
                type="search"
                className="traffic-search-input"
                value={connQuery}
                onChange={(e) => setConnQuery(e.target.value)}
                placeholder={t('traffic.searchConn')}
                aria-label={t('traffic.searchConn')}
                spellCheck={false}
                autoComplete="off"
              />
            </div>
            <div className="traffic-filter-pills">
              <div className="seg-control" role="tablist" aria-label={t('traffic.colPolicy')}>
                {policyPills.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    role="tab"
                    aria-selected={connPolicyFilter === p.id}
                    className={`seg-btn${connPolicyFilter === p.id ? ' active' : ''}`}
                    onClick={() => setConnPolicyFilter(p.id)}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '32%' }}>{t('traffic.colTarget')}</th>
                <th style={{ width: '20%' }}>{t('traffic.colExit')}</th>
                <th style={{ width: '12%' }}>{t('traffic.colProto')}</th>
                <th style={{ width: '14%' }}>{t('traffic.colRate')}</th>
                <th style={{ width: '22%' }}>{t('traffic.colPolicy')}</th>
              </tr>
            </thead>
            <tbody>
              {filteredConns.length > 0 ? (
                filteredConns.map((c) => {
                  const dotCls =
                    c.policy === 'reject'
                      ? 'dot-err'
                      : c.policy === 'direct'
                        ? 'dot-warn'
                        : 'dot-ok';

                  return (
                    <tr key={c.id} className="data-row">
                      <td>
                        <div className="row-main">
                          <span className={`status-dot ${dotCls}`} />
                          <span className="mono" style={{ fontSize: 12 }}>
                            {c.target_host}
                          </span>
                        </div>
                        <div
                          style={{
                            paddingLeft: 15,
                            fontSize: 11.5,
                            color: 'var(--ink-muted)',
                          }}
                        >
                          {c.process_name}
                        </div>
                      </td>
                      <td>{c.exit_node}</td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {c.protocol}
                      </td>
                      <td className="mono tabular" style={{ fontSize: 12 }}>
                        {formatRate(c.down_bps)}
                      </td>
                      <td>
                        <div
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            justifyContent: 'flex-end',
                            gap: 6,
                          }}
                        >
                          <Select.Root
                            value={c.policy}
                            onValueChange={(val) =>
                              void overrideConnectionPolicy(
                                c.id,
                                c.target_host,
                                val as TrafficPolicy
                              )
                            }
                          >
                            <Select.Trigger
                              className="radix-select-trigger policy-select-trigger"
                              aria-label={`覆写 ${c.target_host} 策略`}
                            >
                              <span className="policy-select-val">
                                <span className={`status-dot ${dotCls}`} aria-hidden="true" />
                                <Select.Value />
                              </span>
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
                                  {(['proxy', 'direct', 'reject'] as const).map(
                                    (pol) => (
                                      <Select.Item
                                        key={pol}
                                        value={pol}
                                        className="radix-select-item"
                                      >
                                        <Select.ItemText>
                                          {t(policyLabelKey(pol))}
                                        </Select.ItemText>
                                        <Select.ItemIndicator className="radix-select-item-indicator">
                                          <Check size={12} aria-hidden="true" />
                                        </Select.ItemIndicator>
                                      </Select.Item>
                                    )
                                  )}
                                </Select.Viewport>
                              </Select.Content>
                            </Select.Portal>
                          </Select.Root>
                        </div>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td
                    colSpan={5}
                    style={{
                      textAlign: 'center',
                      color: 'var(--ink-muted)',
                      padding: '26px 12px',
                    }}
                  >
                    {t('traffic.noConns')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </>
      ) : (
        <div className="rule-list">
          {addRuleOpen && (
            <form className="add-rule-form" onSubmit={handleAddRuleSubmit}>
              <div className="add-rule-grid">
                <div>
                  <label className="field-label" htmlFor="newRuleName">
                    {t('traffic.ruleName')}
                  </label>
                  <input
                    id="newRuleName"
                    className="field-input"
                    value={ruleName}
                    onChange={(e) => setRuleName(e.target.value)}
                    placeholder="Anthropic API"
                    autoComplete="off"
                    required
                  />
                </div>
                <div>
                  <label className="field-label" htmlFor="newRuleMatch">
                    {t('traffic.ruleMatch')}
                  </label>
                  <input
                    id="newRuleMatch"
                    className="field-input mono"
                    value={ruleMatchExpr}
                    onChange={(e) => setRuleMatchExpr(e.target.value)}
                    placeholder="DOMAIN-SUFFIX,anthropic.com"
                    spellCheck={false}
                    autoComplete="off"
                    required
                  />
                </div>
                <div>
                  <label className="field-label">{t('traffic.ruleAction')}</label>
                  <Select.Root
                    value={rulePolicy}
                    onValueChange={(v) => setRulePolicy(v as TrafficPolicy)}
                  >
                    <Select.Trigger
                      className="radix-select-trigger field-trigger"
                      aria-label={t('traffic.ruleAction')}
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
                          {(['proxy', 'direct', 'reject'] as const).map((pol) => (
                            <Select.Item
                              key={pol}
                              value={pol}
                              className="radix-select-item"
                            >
                              <Select.ItemText>{t(policyLabelKey(pol))}</Select.ItemText>
                              <Select.ItemIndicator className="radix-select-item-indicator">
                                <Check size={12} aria-hidden="true" />
                              </Select.ItemIndicator>
                            </Select.Item>
                          ))}
                        </Select.Viewport>
                      </Select.Content>
                    </Select.Portal>
                  </Select.Root>
                </div>
              </div>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <input
                  className="field-input"
                  value={ruleDesc}
                  onChange={(e) => setRuleDesc(e.target.value)}
                  placeholder={t('traffic.ruleDescPlaceholder')}
                  aria-label={t('traffic.ruleDescPlaceholder')}
                  autoComplete="off"
                />
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={addingRule}
                >
                  {addingRule ? t('traffic.savingRule') : t('traffic.saveRule')}
                </button>
              </div>
            </form>
          )}

          {rules.map((r) => {
            const cleanDesc = r.description?.trim() ?? '';
            const isAutoFallbackDesc =
              !cleanDesc ||
              cleanDesc === `自定义规则 (${r.match_pattern})` ||
              cleanDesc === `自定义分流规则: ${r.match_pattern}`;
            const isDuplicatePlain = cleanDesc === r.match_pattern;
            const labelText = isAutoFallbackDesc
              ? r.kind === 'builtin_group'
                ? null
                : t('traffic.customRule')
              : isDuplicatePlain
                ? null
                : cleanDesc;

            return (
              <div key={r.id} className="rule-row">
                <div style={{ minWidth: 0 }}>
                  <div className="rule-name">
                    <span>{r.name}</span>
                    {labelText && <InfoHint text={labelText} />}
                    <span
                      className={`policy-badge ${
                        r.policy === 'reject'
                          ? 'pol-block'
                          : r.policy === 'direct'
                            ? 'pol-direct'
                            : 'pol-proxy'
                      }`}
                    >
                      {t(policyLabelKey(r.policy))}
                    </span>
                  </div>
                  <div className="rule-desc">
                    <code className="rule-pattern-chip">{r.match_pattern}</code>
                  </div>
                </div>
                <div
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 8,
                    flexShrink: 0,
                  }}
                >
                  {r.kind !== 'builtin_group' &&
                    (confirmDeleteRuleId === r.id ? (
                      <div
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 4,
                        }}
                      >
                        <button
                          type="button"
                          className="table-action-btn"
                          style={{
                            color: 'var(--err)',
                            borderColor: 'var(--err)',
                          }}
                          onClick={() => {
                            setConfirmDeleteRuleId(null);
                            void deleteRule(r.id);
                          }}
                        >
                          {t('traffic.confirmDeleteRule')}
                        </button>
                        <button
                          type="button"
                          className="table-action-btn"
                          onClick={() => setConfirmDeleteRuleId(null)}
                        >
                          {t('traffic.cancel')}
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        className="table-action-btn"
                        title={t('traffic.delete')}
                        aria-label={`${t('traffic.delete')} ${r.name}`}
                        style={{ color: 'var(--err)' }}
                        onClick={() => setConfirmDeleteRuleId(r.id)}
                      >
                        <Trash2 size={12} aria-hidden="true" />
                        <span>{t('traffic.delete')}</span>
                      </button>
                    ))}
                  <Switch.Root
                    className="radix-switch-root"
                    checked={r.enabled}
                    onCheckedChange={(checked) => void toggleRule(r.id, checked)}
                    aria-label={r.name}
                  >
                    <Switch.Thumb className="radix-switch-thumb" />
                  </Switch.Root>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </>
  );
};
