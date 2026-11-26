import React, { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowUpDown, Check, Plus, RefreshCw, Search } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { SignalBars } from '@/components/Icons';
import type { RouteSource, RoutingMode } from '@/types/ipc';
import '@/styles/views.css';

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
  const openModal = useAppStore((s) => s.openModal);

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [sortByLatency, setSortByLatency] = useState(false);

  const routes = network?.routes ?? [];
  const connected = network?.connected ?? false;
  const routingMode = network?.routing_mode ?? 'smart_split';
  const activeRoute =
    routes.find((r) => r.id === network?.active_route_id) ?? routes[0] ?? null;

  const filteredRoutes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = routes.filter((r) => {
      if (routeFilter !== 'all' && r.source !== routeFilter) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.city.toLowerCase().includes(q) ||
        r.protocol.toLowerCase().includes(q) ||
        r.scene.toLowerCase().includes(q)
      );
    });
    if (!sortByLatency) return list;
    return [...list].sort((a, b) => {
      const la = a.latency_ms ?? Number.MAX_SAFE_INTEGER;
      const lb = b.latency_ms ?? Number.MAX_SAFE_INTEGER;
      return la - lb;
    });
  }, [routes, routeFilter, searchQuery, sortByLatency]);

  const countBySource = (src: 'all' | RouteSource): number =>
    src === 'all'
      ? routes.length
      : routes.filter((r) => r.source === src).length;

  const virtualizer = useVirtualizer({
    count: filteredRoutes.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 62,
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
            {connected &&
            activeRoute?.latency_ms !== null &&
            activeRoute?.latency_ms !== undefined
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
          <div className="metric-label">分流状态</div>
          <div className="metric-value">
            {connected
              ? routingMode === 'ai_dedicated'
                ? 'AI 专线规则就绪'
                : 'TLS / 分流规则就绪'
              : '本地直连待机'}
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
              role="tab"
              aria-selected={routingMode === m.id}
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

        <div className="route-tools-right">
          <div className="traffic-search-wrap" style={{ maxWidth: 190, minWidth: 130 }}>
            <Search size={12} className="svg-icon" aria-hidden="true" />
            <input
              type="search"
              className="traffic-search-input"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="搜索节点或地区…"
              aria-label="搜索节点"
              spellCheck={false}
              autoComplete="off"
            />
          </div>
          <button
            type="button"
            className={`btn btn-ghost route-sort-btn${sortByLatency ? ' active' : ''}`}
            disabled={routes.length === 0}
            aria-pressed={sortByLatency}
            onClick={() => setSortByLatency((v) => !v)}
          >
            <ArrowUpDown size={13} className="sort-icon" aria-hidden="true" />
            <span>按延迟排序</span>
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={benchRunning || routes.length === 0}
            onClick={() => void benchmarkRoutes(null)}
          >
            <span className={benchRunning ? 'spin' : ''}>
              <RefreshCw size={13} aria-hidden="true" />
            </span>
            <span className="tabular">
              {benchRunning
                ? benchProgress && benchProgress.total > 0
                  ? `测速中 (${benchProgress.done}/${benchProgress.total})`
                  : '测速中…'
                : '一键测速'}
            </span>
          </button>
        </div>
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
          <div className="empty-state-card">
            <div className="empty-state-title">
              {routes.length === 0
                ? '尚未导入任何代理线路'
                : '当前筛选条件下暂无可用线路'}
            </div>
            <div className="empty-state-desc">
              {routes.length === 0
                ? '导入 http(s):// 订阅地址，或直接粘贴 vless:// / vmess:// / trojan:// / ss:// / hy2:// 节点 URI 与 Clash YAML 即可开始使用。'
                : '可以清除关键词与分类筛选，或导入新的订阅节点。'}
            </div>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'center' }}>
              {routes.length > 0 && (
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => {
                    setRouteFilter('all');
                    setSearchQuery('');
                  }}
                >
                  清除筛选
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => openModal('importSub')}
              >
                <Plus size={13} aria-hidden="true" />
                <span>导入订阅或节点</span>
              </button>
            </div>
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
                        <Check size={13} aria-hidden="true" />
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
