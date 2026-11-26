import React, { useEffect, useRef, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import * as Tooltip from '@radix-ui/react-tooltip';
import {
  Group,
  Panel,
  type PanelImperativeHandle,
  Separator,
} from 'react-resizable-panels';
import {
  Activity,
  Globe,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRight,
  Plus,
  RefreshCw,
  Search,
  Server,
  Shield,
  Sliders,
} from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { useI18n } from '@/i18n';
import { isTauriRuntime } from '@/api/bridge';
import {
  BrandMark,
  shortcutLabel,
  WinCloseIcon,
  WinMaxIcon,
  WinMinIcon,
} from '@/components/Icons';
import { AiSidecar } from '@/components/AiSidecar';
import { InfoHint } from '@/components/InfoHint';
import { ToastHost } from '@/components/ToastHost';
import type { ActiveView } from '@/types/ipc';

interface LayoutShellProps {
  children: React.ReactNode;
}

export const LayoutShell: React.FC<LayoutShellProps> = ({ children }) => {
  const os = useAppStore((s) => s.os);
  const activeView = useAppStore((s) => s.activeView);
  const network = useAppStore((s) => s.network);
  const servers = useAppStore((s) => s.servers);
  const selectedServerId = useAppStore((s) => s.selectedServerId);
  const sidebarCollapsed = useAppStore((s) => s.sidebarCollapsed);
  const aiOpen = useAppStore((s) => s.aiOpen);
  const diagOpen = useAppStore((s) => s.diagOpen);
  const diagState = useAppStore((s) => s.diagState);
  const syncing = useAppStore((s) => s.syncing);

  const setActiveView = useAppStore((s) => s.setActiveView);
  const toggleSidebarCollapsed = useAppStore((s) => s.toggleSidebarCollapsed);
  const setSelectedServerId = useAppStore((s) => s.setSelectedServerId);
  const setAiScope = useAppStore((s) => s.setAiScope);
  const setConnected = useAppStore((s) => s.setConnected);
  const setAiOpen = useAppStore((s) => s.setAiOpen);
  const toggleAiOpen = useAppStore((s) => s.toggleAiOpen);
  const toggleStageExpanded = useAppStore((s) => s.toggleStageExpanded);
  const setCommandPaletteOpen = useAppStore((s) => s.setCommandPaletteOpen);
  const openModal = useAppStore((s) => s.openModal);
  const runDiagnostics = useAppStore((s) => s.runDiagnostics);
  const setDiagOpen = useAppStore((s) => s.setDiagOpen);
  const triggerSync = useAppStore((s) => s.triggerSync);
  const { t } = useI18n();
  const appVersionLabel = `v${__APP_VERSION__}`;

  const aiPanelRef = useRef<PanelImperativeHandle | null>(null);
  const syncingPanelRef = useRef(false);
  const [isNarrow, setIsNarrow] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.innerWidth <= 960 : false
  );

  useEffect(() => {
    const mq = window.matchMedia('(max-width: 960px)');
    const apply = (matches: boolean) => {
      setIsNarrow(matches);
      if (matches) {
        setAiOpen(false);
      }
    };
    apply(mq.matches);
    const onChange = (e: MediaQueryListEvent) => apply(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, [setAiOpen]);

  useEffect(() => {
    if (isNarrow) return;
    const panel = aiPanelRef.current;
    if (!panel) return;
    syncingPanelRef.current = true;
    if (aiOpen) {
      if (panel.isCollapsed()) {
        panel.expand();
      }
      if (panel.getSize().inPixels < 320) {
        panel.resize(356);
      }
    } else if (!panel.isCollapsed()) {
      panel.collapse();
    }
    const tid = setTimeout(() => {
      syncingPanelRef.current = false;
    }, 50);
    return () => clearTimeout(tid);
  }, [aiOpen, isNarrow]);

  const routes = network?.routes ?? [];
  const connected = network?.connected ?? false;
  const activeRoute =
    routes.find((r) => r.id === network?.active_route_id) ?? routes[0] ?? null;

  const navItems: Array<{
    id: ActiveView;
    label: string;
    icon: React.FC<{ size?: number; strokeWidth?: number }>;
    count?: string;
  }> = [
    { id: 'routes', label: t('shell.navRoutes'), icon: Globe, count: String(routes.length) },
    { id: 'servers', label: t('shell.navServers'), icon: Server, count: String(servers.length) },
    { id: 'traffic', label: t('shell.navTraffic'), icon: Activity },
    { id: 'settings', label: t('shell.navSettings'), icon: Sliders },
  ];

  const headerMeta = (() => {
    switch (activeView) {
      case 'routes':
        return {
          title: t('shell.navRoutes'),
          subtitle: t('shell.subRoutes'),
          btnLabel: t('shell.btnImportSub'),
          btnIcon: Plus,
          spin: false,
          disabled: false,
          onAction: () => openModal('importSub'),
        };
      case 'servers':
        return {
          title: t('shell.navServers'),
          subtitle: t('shell.subServers'),
          btnLabel: t('shell.btnAddServer'),
          btnIcon: Plus,
          spin: false,
          disabled: false,
          onAction: () => openModal('addServer'),
        };
      case 'traffic':
        return {
          title: t('shell.navTraffic'),
          subtitle: t('shell.subTraffic'),
          btnLabel:
            diagState === 'running'
              ? t('shell.btnRunningDiag')
              : diagOpen
                ? t('shell.btnHideDiag')
                : t('shell.btnRunDiag'),
          btnIcon: Shield,
          spin: diagState === 'running',
          disabled: diagState === 'running',
          onAction: () => {
            if (diagOpen && diagState === 'done') {
              setDiagOpen(false);
            } else if (diagState !== 'running') {
              void runDiagnostics();
            }
          },
        };
      case 'settings':
      default:
        return {
          title: t('shell.navSettings'),
          subtitle: t('shell.subSettings'),
          btnLabel: syncing ? t('shell.btnSyncing') : t('shell.btnSyncNow'),
          btnIcon: RefreshCw,
          spin: syncing,
          disabled: syncing,
          onAction: () => void triggerSync(),
        };
    }
  })();

  const PrimaryIcon = headerMeta.btnIcon;

  const handleMinimize = async () => {
    if (isTauriRuntime()) {
      const { getCurrentWindow } = await import('@tauri-apps/api/window');
      await getCurrentWindow().minimize();
    }
  };

  const handleMaximizeOrExpand = async () => {
    if (isTauriRuntime()) {
      const { getCurrentWindow } = await import('@tauri-apps/api/window');
      await getCurrentWindow().toggleMaximize();
    } else {
      toggleStageExpanded();
    }
  };

  const handleCloseWindow = async () => {
    if (isTauriRuntime()) {
      const { getCurrentWindow } = await import('@tauri-apps/api/window');
      await getCurrentWindow().close();
    }
  };

  const centerPane = (
    <div className="center-pane" style={{ height: '100%' }}>
      <header className="workspace-header">
        <div className="ws-title-area">
          <h1 className="ws-title">{headerMeta.title}</h1>
          <InfoHint text={headerMeta.subtitle} side="bottom" />
        </div>
        <div className="ws-actions">
          <button
            type="button"
            className="cmd-trigger"
            aria-label={t('shell.searchCmd')}
            onClick={() => setCommandPaletteOpen(true)}
          >
            <Search size={13} aria-hidden="true" />
            <span>{t('shell.searchCmd')}</span>
            <span className="kbd-hint">{shortcutLabel('K', os)}</span>
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={headerMeta.disabled}
            onClick={headerMeta.onAction}
          >
            <span className={headerMeta.spin ? 'spin' : ''}>
              <PrimaryIcon size={13} aria-hidden="true" />
            </span>
            <span>{headerMeta.btnLabel}</span>
          </button>
          <Tooltip.Root>
            <Tooltip.Trigger asChild>
              <button
                type="button"
                className={`btn btn-ghost${aiOpen ? ' active' : ''}`}
                onClick={toggleAiOpen}
              >
                <PanelRight size={14} aria-hidden="true" />
                <span>{t('shell.aiAssistant')}</span>
              </button>
            </Tooltip.Trigger>
            <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
              {t('shell.aiTooltip')} ({shortcutLabel('I', os)})
              <Tooltip.Arrow className="radix-tooltip-arrow" />
            </Tooltip.Content>
          </Tooltip.Root>
        </div>
      </header>

      <main className="workspace-body">{children}</main>
    </div>
  );

  const hostMonogram = (name: string): string => {
    const clean = name.replace(/[^a-zA-Z0-9\u4e00-\u9fa5]/g, '');
    return (clean.slice(0, 2) || name.slice(0, 2)).toUpperCase();
  };

  return (
    <div className="desktop-window">
      <div className="app-split">
        {/* Pane 1: Full-Height Collapsible Left Navigation Rail */}
        <aside className={`nav-rail${sidebarCollapsed ? ' collapsed' : ''}`}>
          <div className="rail-brand" data-tauri-drag-region>
            {sidebarCollapsed ? (
              <Tooltip.Root>
                <Tooltip.Trigger asChild>
                  <span
                    className="rail-brand-collapsed-trigger"
                    title={`OpenTruth ${appVersionLabel}`}
                  >
                    <BrandMark size={26} />
                  </span>
                </Tooltip.Trigger>
                <Tooltip.Portal>
                  <Tooltip.Content className="radix-tooltip-content" side="right" sideOffset={8}>
                    OpenTruth {appVersionLabel}
                    <Tooltip.Arrow className="radix-tooltip-arrow" />
                  </Tooltip.Content>
                </Tooltip.Portal>
              </Tooltip.Root>
            ) : (
              <>
                <div className="rail-brand-left" data-tauri-drag-region>
                  <div className="traffic-lights" role="group" aria-label="窗口控制">
                    <button
                      type="button"
                      className="tl-dot tl-close"
                      aria-label="关闭窗口"
                      onClick={() => void handleCloseWindow()}
                    />
                    <button
                      type="button"
                      className="tl-dot tl-min"
                      aria-label="最小化窗口"
                      onClick={() => void handleMinimize()}
                    />
                    <button
                      type="button"
                      className="tl-dot tl-max"
                      aria-label="最大化或切换窗口尺寸"
                      onClick={() => void handleMaximizeOrExpand()}
                    />
                  </div>
                  <div className="rail-wordmark">
                    <BrandMark size={24} />
                    <div className="rail-brand-text">
                      <span className="rail-brand-name">OpenTruth</span>
                      <span className="rail-version mono">{appVersionLabel}</span>
                    </div>
                  </div>
                </div>
                <Tooltip.Root>
                  <Tooltip.Trigger asChild>
                    <button
                      type="button"
                      className="rail-mini-btn"
                      aria-label={t('shell.collapseSidebar')}
                      onClick={toggleSidebarCollapsed}
                    >
                      <PanelLeftClose size={15} strokeWidth={1.75} aria-hidden="true" />
                    </button>
                  </Tooltip.Trigger>
                  <Tooltip.Portal>
                    <Tooltip.Content className="radix-tooltip-content" side="right" sideOffset={8}>
                      {t('shell.collapseSidebar')} ({shortcutLabel('B', os)})
                      <Tooltip.Arrow className="radix-tooltip-arrow" />
                    </Tooltip.Content>
                  </Tooltip.Portal>
                </Tooltip.Root>
              </>
            )}
          </div>

          <div className="rail-scroll">
            {sidebarCollapsed && (
              <div className="collapsed-expand-wrap">
                <Tooltip.Root>
                  <Tooltip.Trigger asChild>
                    <button
                      type="button"
                      className="nav-item collapsed-icon-btn"
                      aria-label={t('shell.expandSidebar')}
                      onClick={toggleSidebarCollapsed}
                    >
                      <span className="nav-icon">
                        <PanelLeftOpen size={18} strokeWidth={1.75} aria-hidden="true" />
                      </span>
                    </button>
                  </Tooltip.Trigger>
                  <Tooltip.Portal>
                    <Tooltip.Content className="radix-tooltip-content" side="right" sideOffset={8}>
                      {t('shell.expandSidebar')} ({shortcutLabel('B', os)})
                      <Tooltip.Arrow className="radix-tooltip-arrow" />
                    </Tooltip.Content>
                  </Tooltip.Portal>
                </Tooltip.Root>
              </div>
            )}

            <nav className="nav-group" aria-label="主导航">
              {navItems.map((item) => {
                const Icon = item.icon;
                const isActive = activeView === item.id;
                if (sidebarCollapsed) {
                  return (
                    <Tooltip.Root key={item.id}>
                      <Tooltip.Trigger asChild>
                        <button
                          type="button"
                          className={`nav-item collapsed-icon-btn${isActive ? ' active' : ''}`}
                          aria-label={item.label}
                          onClick={() => setActiveView(item.id)}
                        >
                          <span className="nav-icon">
                            <Icon size={18} strokeWidth={1.75} aria-hidden="true" />
                          </span>
                        </button>
                      </Tooltip.Trigger>
                      <Tooltip.Portal>
                        <Tooltip.Content className="radix-tooltip-content" side="right" sideOffset={8}>
                          {item.label}
                          {item.count !== undefined ? ` (${item.count})` : ''}
                          <Tooltip.Arrow className="radix-tooltip-arrow" />
                        </Tooltip.Content>
                      </Tooltip.Portal>
                    </Tooltip.Root>
                  );
                }
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`nav-item${isActive ? ' active' : ''}`}
                    onClick={() => setActiveView(item.id)}
                  >
                    <span className="nav-item-left">
                      <span className="nav-icon">
                        <Icon size={15} strokeWidth={1.75} aria-hidden="true" />
                      </span>
                      <span>{item.label}</span>
                    </span>
                    {item.count !== undefined && (
                      <span className="nav-count">{item.count}</span>
                    )}
                  </button>
                );
              })}
            </nav>

            <div className="rail-divider" />

            {sidebarCollapsed ? (
              <div className="collapsed-host-list">
                <Tooltip.Root>
                  <Tooltip.Trigger asChild>
                    <button
                      type="button"
                      className="nav-item collapsed-icon-btn"
                      aria-label={t('shell.addServerTip')}
                      onClick={() => openModal('addServer')}
                    >
                      <span className="nav-icon">
                        <Plus size={18} strokeWidth={1.75} aria-hidden="true" />
                      </span>
                    </button>
                  </Tooltip.Trigger>
                  <Tooltip.Portal>
                    <Tooltip.Content className="radix-tooltip-content" side="right" sideOffset={8}>
                      {t('shell.addServerTip')}
                      <Tooltip.Arrow className="radix-tooltip-arrow" />
                    </Tooltip.Content>
                  </Tooltip.Portal>
                </Tooltip.Root>

                {servers.map((srv) => {
                  const isActive =
                    activeView === 'servers' && selectedServerId === srv.id;
                  const dotCls =
                    srv.status === 'ok'
                      ? 'dot-ok'
                      : srv.status === 'warn'
                        ? 'dot-warn'
                        : 'dot-err';
                  return (
                    <Tooltip.Root key={srv.id}>
                      <Tooltip.Trigger asChild>
                        <button
                          type="button"
                          className={`pinned-server collapsed-host-btn${isActive ? ' active' : ''}`}
                          aria-label={srv.name}
                          onClick={() => {
                            setSelectedServerId(srv.id);
                            setAiScope({ type: 'single', server_id: srv.id });
                            setActiveView('servers');
                          }}
                        >
                          <span className={`status-dot ${dotCls}`} />
                          <span>{hostMonogram(srv.name)}</span>
                        </button>
                      </Tooltip.Trigger>
                      <Tooltip.Portal>
                        <Tooltip.Content className="radix-tooltip-content" side="right" sideOffset={8}>
                          {srv.name} · CPU {srv.cpu_pct}%
                          <Tooltip.Arrow className="radix-tooltip-arrow" />
                        </Tooltip.Content>
                      </Tooltip.Portal>
                    </Tooltip.Root>
                  );
                })}
              </div>
            ) : (
              <>
                <div className="rail-section-head">
                  <span>{t('shell.sectionServers')}</span>
                  <Tooltip.Root>
                    <Tooltip.Trigger asChild>
                      <button
                        type="button"
                        className="rail-mini-btn"
                        aria-label={t('shell.addServerTip')}
                        onClick={() => openModal('addServer')}
                      >
                        <Plus size={13} aria-hidden="true" />
                      </button>
                    </Tooltip.Trigger>
                    <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
                      {t('shell.addServerTip')}
                      <Tooltip.Arrow className="radix-tooltip-arrow" />
                    </Tooltip.Content>
                  </Tooltip.Root>
                </div>

                <div>
                  {servers.map((srv) => {
                    const isActive =
                      activeView === 'servers' && selectedServerId === srv.id;
                    const dotCls =
                      srv.status === 'ok'
                        ? 'dot-ok'
                        : srv.status === 'warn'
                          ? 'dot-warn'
                          : 'dot-err';
                    return (
                      <button
                        key={srv.id}
                        type="button"
                        className={`pinned-server${isActive ? ' active' : ''}`}
                        title={`${srv.name} · ${srv.username}@${srv.host}:${srv.port} (load ${srv.load_1m.toFixed(2)})`}
                        onClick={() => {
                          setSelectedServerId(srv.id);
                          setAiScope({ type: 'single', server_id: srv.id });
                          setActiveView('servers');
                        }}
                      >
                        <span className="pinned-left">
                          <span className={`status-dot ${dotCls}`} />
                          <span className="pinned-name">{srv.name}</span>
                        </span>
                        <span className="nav-count">{srv.cpu_pct}%</span>
                      </button>
                    );
                  })}
                </div>
              </>
            )}
          </div>

          {/* Bottom Connection Dock */}
          {sidebarCollapsed ? (
            <Tooltip.Root>
              <Tooltip.Trigger asChild>
                <div className="conn-dock collapsed">
                  <span
                    className={`status-dot ${connected ? 'dot-ok' : 'dot-muted'}`}
                  />
                  <Switch.Root
                    className="radix-switch-root"
                    checked={connected}
                    onCheckedChange={(checked) => void setConnected(checked)}
                    aria-label="全局保护开关"
                  >
                    <Switch.Thumb className="radix-switch-thumb" />
                  </Switch.Root>
                </div>
              </Tooltip.Trigger>
              <Tooltip.Portal>
                <Tooltip.Content className="radix-tooltip-content" side="right" sideOffset={8}>
                  {connected ? t('shell.statusProtected') : t('shell.statusDisconnected')} ·{' '}
                  {connected ? activeRoute?.name ?? t('shell.directStandby') : t('shell.directStandby')}
                  <Tooltip.Arrow className="radix-tooltip-arrow" />
                </Tooltip.Content>
              </Tooltip.Portal>
            </Tooltip.Root>
          ) : (
            <div className="conn-dock">
              <div className="conn-dock-info">
                <div className="dock-status-row">
                  <div className="conn-dock-status">
                    <span
                      className={`status-dot ${
                        connected ? 'dot-ok' : 'dot-muted'
                      }`}
                    />
                    <span>{connected ? t('shell.statusProtected') : t('shell.statusDisconnected')}</span>
                  </div>
                  <span
                    className={`dock-latency tabular${
                      !connected
                        ? ' muted'
                        : (activeRoute?.latency_ms ?? 0) >= 100
                          ? ' warn'
                          : ''
                    }`}
                  >
                    {connected
                      ? `${activeRoute?.latency_ms ?? '--'} ms`
                      : t('shell.standby')}
                  </span>
                </div>
                <div
                  className="conn-dock-meta"
                  title={
                    connected
                      ? activeRoute?.name ?? t('shell.directStandby')
                      : t('shell.directStandby')
                  }
                >
                  {connected
                    ? activeRoute?.name ?? t('shell.directStandby')
                    : t('shell.directStandby')}
                </div>
              </div>

              <Switch.Root
                className="radix-switch-root"
                checked={connected}
                onCheckedChange={(checked) => void setConnected(checked)}
                aria-label="全局保护开关"
              >
                <Switch.Thumb className="radix-switch-thumb" />
              </Switch.Root>
            </div>
          )}
        </aside>

        {/* Right Window Content (Top Frameless Drag & Window Controls + Split Workspace/AI) */}
        <div className="window-main">
          <div className="os-titlebar" data-tauri-drag-region>
            <div className="win-controls">
              <button
                className="win-ctrl"
                type="button"
                aria-label="最小化"
                onClick={() => void handleMinimize()}
              >
                <WinMinIcon />
              </button>
              <button
                className="win-ctrl"
                type="button"
                aria-label="最大化"
                onClick={() => void handleMaximizeOrExpand()}
              >
                <WinMaxIcon />
              </button>
              <button
                className="win-ctrl close"
                type="button"
                aria-label="关闭"
                onClick={() => void handleCloseWindow()}
              >
                <WinCloseIcon />
              </button>
            </div>
            <div className="linux-controls">
              <button
                className="linux-ctrl"
                type="button"
                aria-label="最小化"
                onClick={() => void handleMinimize()}
              >
                <WinMinIcon />
              </button>
              <button
                className="linux-ctrl"
                type="button"
                aria-label="最大化"
                onClick={() => void handleMaximizeOrExpand()}
              >
                <WinMaxIcon />
              </button>
              <button
                className="linux-ctrl close"
                type="button"
                aria-label="关闭"
                onClick={() => void handleCloseWindow()}
              >
                <WinCloseIcon />
              </button>
            </div>
          </div>

          <ToastHost scope="main" />

          <div className="main-split-area">
            {/* Pane 2 + Pane 3: Resizable Center Workspace & Collapsible AI Sidecar */}
            {isNarrow ? (
              <>
                {centerPane}
                {aiOpen && (
                  <>
                    <div
                      className="ai-drawer-backdrop"
                      onClick={() => setAiOpen(false)}
                    />
                    <div className="ai-drawer-panel">
                      <AiSidecar />
                    </div>
                  </>
                )}
              </>
            ) : (
              <Group orientation="horizontal" className="split-panel-group">
                <Panel minSize="45%">
                  {centerPane}
                </Panel>

                <Separator
                  className="resize-handle-v"
                  disabled={!aiOpen}
                  style={!aiOpen ? { width: 0, borderLeft: 'none', pointerEvents: 'none' } : undefined}
                />

                <Panel
                  panelRef={aiPanelRef}
                  collapsible
                  collapsedSize={0}
                  defaultSize={0}
                  minSize={300}
                  maxSize={480}
                  onResize={(panelSize) => {
                    if (!syncingPanelRef.current && panelSize.inPixels === 0 && aiOpen) {
                      setAiOpen(false);
                    }
                  }}
                >
                  {aiOpen && <AiSidecar />}
                </Panel>
              </Group>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
