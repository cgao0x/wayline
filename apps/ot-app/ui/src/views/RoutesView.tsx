import React, { useMemo, useRef } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Check, RefreshCw } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { SignalBars } from '@/components/Icons';
import type { RouteSource, RoutingMode } from '@/types/ipc';

const ROUTING_MODES: Array<{ id: RoutingMode; label: string }> = [
  { id: 'smart_split', label: '智能分流' },
  { id: 'ai_dedicated', label: 'AI 专线' },
  { id: 'streaming', label: '流媒体' },
  { id: 'global_proxy', label: '全局加密' },
];

const SOURCE_FILTERS: Array<{ id: 'all' | RouteSource; label: string }> = [
  { id: 'all', label: '全部线路' },
  { id: 'public_edge', label: '公共加速' },
  { id: 'self_hosted', label: '自建云主机' },
  { id: 'subscription', label: '第三方订阅' },
];

function sourceLabel(src: RouteSource): string {
  switch (src) {
    case 'public_edge':
      return '公共加速';
    case 'self_hosted':
      return '自建云主机';
    case 'subscription':
      return '第三方订阅';
  }
}

export const RoutesView: React.FC = () => {
  const network = useAppStore((s) => s.network);
  const routeFilter = useAppStore((s) => s.routeFilter);
  const benchRunning = useAppStore((s) => s.benchRunning);
  const benchProgress = useAppStore((s) => s.benchProgress);

  const setRoutingMode = useAppStore((s) => s.setRoutingMode);
  const setRouteFilter = useAppStore((s) => s.setRouteFilter);
  const benchmarkRoutes = useAppStore((s) => s.benchmarkRoutes);
  const selectRoute = useAppStore((s) => s.selectRoute);

  const scrollRef = useRef<HTMLDivElement | null>(null);

  const routes = network?.routes ?? [];
  const connected = network?.connected ?? false;
  const routingMode = network?.routing_mode ?? 'smart_split';
  const activeRoute =
    routes.find((r) => r.id === network?.active_route_id) ?? routes[0] ?? null;

  const filteredRoutes = useMemo(
    () =>
      routeFilter === 'all'
        ? routes
        : routes.filter((r) => r.source === routeFilter),
    [routes, routeFilter]
  );

  const countBySource = (src: 'all' | RouteSource): number =>
    src === 'all'
      ? routes.length
      : routes.filter((r) => r.source === src).length;

  const virtualizer = useVirtualizer({
    count: filteredRoutes.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 58,
    overscan: 6,
  });

  return (
    <>
      <div className="telemetry-grid">
        <div className="metric-cell">
          <div className="metric-label">当前出口</div>
          <div
            className="metric-value"
            title={connected ? activeRoute?.name ?? '未连接' : '未连接（直连）'}
          >
            <span
              className={`status-dot ${connected ? 'dot-ok pulse' : 'dot-muted'}`}
            />
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
              {connected ? activeRoute?.name ?? '已连接' : '未连接（直连）'}
            </span>
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">端到端延迟</div>
          <div className="metric-value mono tabular">
            {connected && activeRoute?.latency_ms !== null && activeRoute?.latency_ms !== undefined
              ? `${activeRoute.latency_ms} ms`
              : '--'}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">传输协议</div>
          <div className="metric-value">
            {connected ? activeRoute?.protocol ?? 'VLESS Reality' : '待机'}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">服务兼容</div>
          <div className="metric-value">
            {connected ? 'OpenAI / Claude 可达' : '本地网络'}
          </div>
        </div>
      </div>

      <div className="telemetry-toolbar">
        <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
          分流策略模式
        </span>
        <div className="seg-control" role="tablist" aria-label="分流模式">
          {ROUTING_MODES.map((m) => (
            <button
              key={m.id}
              type="button"
              className={`seg-btn${routingMode === m.id ? ' active' : ''}`}
              onClick={() => void setRoutingMode(m.id)}
            >
              {m.label}
            </button>
          ))}
        </div>
      </div>

      <div className="filter-bar">
        <div className="tab-strip">
          {SOURCE_FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              className={`tab-link${routeFilter === f.id ? ' active' : ''}`}
              onClick={() => setRouteFilter(f.id)}
            >
              {f.label} ({countBySource(f.id)})
            </button>
          ))}
        </div>

        <button
          type="button"
          className="btn btn-ghost"
          disabled={benchRunning}
          onClick={() => void benchmarkRoutes(null)}
        >
          <span className={benchRunning ? 'spin' : ''}>
            <RefreshCw size={13} />
          </span>
          <span>
            {benchRunning
              ? benchProgress && benchProgress.total > 0
                ? `测速中 (${benchProgress.done}/${benchProgress.total})`
                : '测速中...'
              : '一键测速'}
          </span>
        </button>
      </div>

      <div ref={scrollRef} className="virtual-table-scroll">
        <div className="virtual-route-header">
          <div>线路</div>
          <div>协议</div>
          <div>适用场景</div>
          <div>延迟</div>
          <div>操作</div>
        </div>

        {filteredRoutes.length === 0 ? (
          <div
            style={{
              textAlign: 'center',
              color: 'var(--ink-muted)',
              padding: '32px 16px',
            }}
          >
            当前分类下暂无可用线路
          </div>
        ) : (
          <div
            style={{
              height: `${virtualizer.getTotalSize()}px`,
              width: '100%',
              position: 'relative',
            }}
          >
            {virtualizer.getVirtualItems().map((virtualRow) => {
              const r = filteredRoutes[virtualRow.index];
              const isCur = connected && network?.active_route_id === r.id;
              const lat = r.latency_ms;
              const dotClass =
                lat === null
                  ? 'dot-muted'
                  : lat < 80
                    ? 'dot-ok'
                    : lat < 150
                      ? 'dot-warn'
                      : 'dot-err';

              return (
                <div
                  key={r.id}
                  data-index={virtualRow.index}
                  ref={virtualizer.measureElement}
                  className={`virtual-route-row${isCur ? ' active' : ''}`}
                  style={{
                    position: 'absolute',
                    top: 0,
                    left: 0,
                    width: '100%',
                    transform: `translateY(${virtualRow.start}px)`,
                  }}
                >
                  <div>
                    <div className="route-cell-main">
                      <span
                        className={`status-dot ${dotClass}${isCur ? ' pulse' : ''}`}
                      />
                      <span>{r.name}</span>
                    </div>
                    <div className="route-cell-sub">
                      <span>{r.city || '全球'}</span>
                      <span className="source-pill">{sourceLabel(r.source)}</span>
                      {r.has_cf_fallback && (
                        <span className="source-pill dual">CF Tunnel 双路</span>
                      )}
                    </div>
                  </div>

                  <div className="mono" style={{ fontSize: 12 }}>
                    {r.protocol}
                  </div>

                  <div>{r.scene}</div>

                  <div>
                    <span className="latency-cell">
                      <SignalBars latency={lat} />
                      <span className="tabular">
                        {lat !== null ? `${lat} ms` : '--'}
                      </span>
                    </span>
                  </div>

                  <div>
                    {isCur ? (
                      <span className="connected-label">
                        <Check size={13} />
                        <span>已连接</span>
                      </span>
                    ) : (
                      <button
                        type="button"
                        className="table-action-btn"
                        onClick={() => void selectRoute(r.id)}
                      >
                        切换
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </>
  );
};
