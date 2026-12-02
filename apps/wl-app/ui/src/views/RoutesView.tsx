import React, { useMemo, useRef, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowUpDown, Check, Plus, RefreshCw, Search } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { useI18n, type I18nKey } from '@/i18n';
import { SignalBars } from '@/components/Icons';
import type { RouteSource, RoutingMode } from '@/types/ipc';
import '@/styles/views.css';

const ROUTING_MODES: Array<{ id: RoutingMode; labelKey: I18nKey }> = [
  { id: 'smart_split', labelKey: 'routes.mode.smart_split' },
  { id: 'ai_dedicated', labelKey: 'routes.mode.ai_dedicated' },
  { id: 'streaming', labelKey: 'routes.mode.streaming' },
  { id: 'global_proxy', labelKey: 'routes.mode.global_proxy' },
];

const SOURCE_FILTERS: Array<{ id: 'all' | RouteSource; labelKey: I18nKey }> = [
  { id: 'all', labelKey: 'routes.source.all' },
  { id: 'public_edge', labelKey: 'routes.source.public_edge' },
  { id: 'self_hosted', labelKey: 'routes.source.self_hosted' },
  { id: 'subscription', labelKey: 'routes.source.subscription' },
];

function sourceLabelKey(src: RouteSource): I18nKey {
  switch (src) {
    case 'public_edge':
      return 'routes.source.public_edge';
    case 'self_hosted':
      return 'routes.source.self_hosted';
    case 'subscription':
      return 'routes.source.subscription';
  }
}

export const RoutesView: React.FC = () => {
  const network = useAppStore((s) => s.network);
  const routeFilter = useAppStore((s) => s.routeFilter);
  const benchRunning = useAppStore((s) => s.benchRunning);
  const benchProgress = useAppStore((s) => s.benchProgress);
  const benchTimedOutIds = useAppStore((s) => s.benchTimedOutIds);
  const benchPendingIds = useAppStore((s) => s.benchPendingIds);
  const tunElevating = useAppStore((s) => s.tunElevating);
  const proxySwitching = useAppStore((s) => s.proxySwitching);

  const setRoutingMode = useAppStore((s) => s.setRoutingMode);
  const setSystemProxyMode = useAppStore((s) => s.setSystemProxyMode);
  const setTunQuickMode = useAppStore((s) => s.setTunQuickMode);
  const setRouteFilter = useAppStore((s) => s.setRouteFilter);
  const benchmarkRoutes = useAppStore((s) => s.benchmarkRoutes);
  const selectRoute = useAppStore((s) => s.selectRoute);
  const openModal = useAppStore((s) => s.openModal);
  const { t } = useI18n();

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [sortByLatency, setSortByLatency] = useState(false);

  const routes = network?.routes ?? [];
  const connected = network?.connected ?? false;
  const tunActive = connected && Boolean(network?.tun_enabled);
  const systemProxyActive = connected && Boolean(network?.system_proxy_enabled);
  const controlsDisabled = proxySwitching || tunElevating;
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
          <div className="metric-label">{t('routes.currentExit')}</div>
          <div
            className="metric-value"
            title={
              connected
                ? activeRoute?.name ?? t('routes.unconnectedDirect')
                : t('routes.unconnectedDirect')
            }
          >
            <span
              className={`status-dot ${connected ? 'dot-ok' : 'dot-muted'}`}
            />
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
              {connected
                ? activeRoute?.name ?? t('routes.connected')
                : t('routes.unconnectedDirect')}
            </span>
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">{t('routes.latency')}</div>
          <div className="metric-value metric-figure mono tabular">
            {connected && activeRoute
              ? activeRoute.latency_ms !== null &&
                activeRoute.latency_ms !== undefined
                ? `${activeRoute.latency_ms} ms`
                : benchTimedOutIds[activeRoute.id]
                  ? <span className="latency-timeout">Timeout</span>
                  : '--'
              : '--'}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">{t('routes.protocol')}</div>
          <div className="metric-value">
            {connected ? activeRoute?.protocol ?? 'VLESS Reality' : t('routes.modeStandby')}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">{t('routes.routeStatus')}</div>
          <div className="metric-value">
            {connected
              ? routingMode === 'ai_dedicated'
                ? t('routes.aiRuleReady')
                : t('routes.tlsRuleReady')
              : t('routes.localStandby')}
          </div>
        </div>
      </div>

      <div className="telemetry-toolbar">
        <div className="routes-control-strip">
          <div className="routes-switch-item">
            <span className="routes-switch-label">{t('routes.systemProxy')}</span>
            <Switch.Root
              className="radix-switch-root"
              checked={systemProxyActive}
              disabled={controlsDisabled}
              onCheckedChange={(checked) => void setSystemProxyMode(checked)}
              aria-label={t('routes.systemProxy')}
            >
              <Switch.Thumb className="radix-switch-thumb" />
            </Switch.Root>
          </div>
          <span className="routes-toolbar-divider" aria-hidden="true" />
          <div className="routes-switch-item">
            <span className="routes-switch-label">{t('routes.tunMode')}</span>
            <Switch.Root
              className="radix-switch-root"
              checked={tunActive}
              disabled={controlsDisabled}
              onCheckedChange={(checked) => void setTunQuickMode(checked)}
              aria-label={t('routes.tunMode')}
            >
              <Switch.Thumb className="radix-switch-thumb" />
            </Switch.Root>
          </div>
          <span className="routes-toolbar-divider" aria-hidden="true" />
          <div className="routes-kernel-status">
            <span>{t('routes.kernelStatus')}</span>
            <span className="routes-kernel-state">
              <span className={`status-dot ${connected ? 'dot-ok' : 'dot-muted'}`} />
              <span>{connected ? t('routes.kernelRunning') : t('routes.kernelStandby')}</span>
            </span>
          </div>
        </div>
        <div className="routes-policy-strip">
          <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
            {t('routes.policyMode')}
          </span>
          <div className="seg-control" role="tablist" aria-label={t('routes.policyMode')}>
            {ROUTING_MODES.map((m) => (
              <button
                key={m.id}
                type="button"
                role="tab"
                aria-selected={routingMode === m.id}
                className={`seg-btn${routingMode === m.id ? ' active' : ''}`}
                onClick={() => void setRoutingMode(m.id)}
              >
                {t(m.labelKey)}
              </button>
            ))}
          </div>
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
              {t(f.labelKey)} ({countBySource(f.id)})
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
              placeholder={t('routes.searchPlaceholder')}
              aria-label={t('routes.searchPlaceholder')}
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
            <span>{t('routes.sortLatency')}</span>
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={benchRunning || routes.length === 0}
            onClick={() => void benchmarkRoutes(null)}
          >
            <span className={`icon-slot${benchRunning ? ' spin' : ''}`}>
              <RefreshCw size={13} aria-hidden="true" />
            </span>
            <span className="tabular">
              {benchRunning
                ? benchProgress && benchProgress.total > 0
                  ? t('routes.benchmarkProgress', {
                      done: benchProgress.done,
                      total: benchProgress.total,
                    })
                  : t('routes.benchmarking')
                : t('routes.benchmarkAll')}
            </span>
          </button>
        </div>
      </div>

      <div ref={scrollRef} className="virtual-table-scroll">
        <div className="virtual-route-header">
          <div>{t('routes.colRoute')}</div>
          <div>{t('routes.colProto')}</div>
          <div>{t('routes.colScene')}</div>
          <div>{t('routes.colLatency')}</div>
          <div>{t('routes.colAction')}</div>
        </div>

        {filteredRoutes.length === 0 ? (
          <div className="empty-state-card">
            <div className="empty-state-title">
              {routes.length === 0
                ? t('routes.emptyNoneTitle')
                : t('routes.emptyFilterTitle')}
            </div>
            <div className="empty-state-desc">
              {routes.length === 0
                ? t('routes.emptyNoneDesc')
                : t('routes.emptyFilterDesc')}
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
                  {t('routes.clearFilter')}
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => openModal('importSub')}
              >
                <Plus size={13} aria-hidden="true" />
                <span>{t('routes.importOrPaste')}</span>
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
              const isPending = benchRunning && Boolean(benchPendingIds[r.id]);
              const lat = r.latency_ms;
              const isTimeout = lat === null && Boolean(benchTimedOutIds[r.id]);
              const dotClass =
                lat === null
                  ? isTimeout
                    ? 'dot-err'
                    : 'dot-muted'
                  : lat < 250
                    ? 'dot-ok'
                    : lat < 350
                      ? 'dot-info'
                      : lat < 500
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
                        className={`status-dot ${dotClass}`}
                      />
                      <span>{r.name}</span>
                    </div>
                    <div className="route-cell-sub">
                      <span>{r.city || t('routes.globalCity')}</span>
                      <span className="source-pill">{t(sourceLabelKey(r.source))}</span>
                      {r.has_cf_fallback && (
                        <span className="source-pill dual">{t('routes.cfDual')}</span>
                      )}
                    </div>
                  </div>

                  <div className="mono" style={{ fontSize: 12 }}>
                    {r.protocol}
                  </div>

                  <div>{r.scene}</div>

                  <div>
                    {isPending ? (
                      <span className="latency-cell latency-pending">
                        <span className="spin">
                          <RefreshCw size={12} aria-hidden="true" />
                        </span>
                        <span>{t('routes.benchmarking')}</span>
                      </span>
                    ) : (
                      <span className="latency-cell">
                        <SignalBars latency={lat} timedOut={isTimeout} />
                        <span className={`tabular${isTimeout ? ' latency-timeout' : ''}`}>
                          {lat !== null ? `${lat} ms` : isTimeout ? 'Timeout' : '--'}
                        </span>
                      </span>
                    )}
                  </div>

                  <div>
                    {isCur ? (
                      <span className="connected-label">
                        <Check size={13} aria-hidden="true" />
                        <span>{t('routes.connected')}</span>
                      </span>
                    ) : (
                      <button
                        type="button"
                        className="table-action-btn"
                        onClick={() => void selectRoute(r.id)}
                      >
                        {t('routes.switchBtn')}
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
