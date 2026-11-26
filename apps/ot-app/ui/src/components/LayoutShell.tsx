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
  PanelRight,
  Plus,
  RefreshCw,
  Search,
  Server,
  Shield,
  Sliders,
} from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { isTauriRuntime } from '@/api/bridge';
import {
  BrandMark,
  shortcutLabel,
  WinCloseIcon,
  WinMaxIcon,
  WinMinIcon,
} from '@/components/Icons';
import { AiSidecar } from '@/components/AiSidecar';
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
  const aiOpen = useAppStore((s) => s.aiOpen);
  const diagOpen = useAppStore((s) => s.diagOpen);
  const diagState = useAppStore((s) => s.diagState);
  const syncing = useAppStore((s) => s.syncing);

  const setActiveView = useAppStore((s) => s.setActiveView);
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
    icon: React.FC<{ size?: number }>;
    count?: string;
  }> = [
    { id: 'routes', label: '网络与线路', icon: Globe, count: String(routes.length) },
    { id: 'servers', label: '云端主机', icon: Server, count: String(servers.length) },
    { id: 'traffic', label: '流量与规则', icon: Activity },
    { id: 'settings', label: '同步与设置', icon: Sliders },
  ];

  const headerMeta = (() => {
    switch (activeView) {
      case 'routes':
        return {
          title: '网络与线路',
          subtitle: '全球加速通道与自建节点统一调度',
          btnLabel: '导入订阅',
          btnIcon: Plus,
          spin: false,
          disabled: false,
          onAction: () => openModal('importSub'),
        };
      case 'servers':
        return {
          title: '云端主机',
          subtitle: 'SSH 接入的云端服务器状态与编排',
          btnLabel: '接入主机',
          btnIcon: Plus,
          spin: false,
          disabled: false,
          onAction: () => openModal('addServer'),
        };
      case 'traffic':
        return {
          title: '流量与规则',
          subtitle: '实时连接监控、策略覆写与分流规则',
          btnLabel:
            diagState === 'running'
              ? '体检中…'
              : diagOpen
                ? '收起体检'
                : '网络体检',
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
          title: '同步与设置',
          subtitle: '多端云同步、订阅源与 AI 运维权限',
          btnLabel: syncing ? '同步中…' : '立即同步',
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
          <span className="ws-subtitle">{headerMeta.subtitle}</span>
        </div>
        <div className="ws-actions">
          <button
            type="button"
            className="cmd-trigger"
            aria-label="搜索命令或节点"
            onClick={() => setCommandPaletteOpen(true)}
          >
            <Search size={13} aria-hidden="true" />
            <span>搜索命令</span>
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
                <span>AI 助手</span>
              </button>
            </Tooltip.Trigger>
            <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
              显示或收起 AI 助手 ({shortcutLabel('I', os)})
              <Tooltip.Arrow className="radix-tooltip-arrow" />
            </Tooltip.Content>
          </Tooltip.Root>
        </div>
      </header>

      <main className="workspace-body">{children}</main>
      <ToastHost />
    </div>
  );

  return (
    <div className="desktop-window">
      {/* Windows / Linux OS-authentic Titlebar */}
      <div className="os-titlebar" data-tauri-drag-region>
        <div className="os-tb-left">
          {os !== 'linux' && <BrandMark size={14} />}
          <span className="os-tb-title-win">OpenTruth Client</span>
        </div>
        <div className="os-tb-center" data-tauri-drag-region>OpenTruth Client</div>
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

      <div className="app-split">
        {/* Pane 1: Left Navigation Rail */}
        <aside className="nav-rail">
          <div className="rail-brand" data-tauri-drag-region>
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
              <BrandMark size={16} />
              <span>OpenTruth</span>
            </div>
          </div>

          <div className="rail-scroll">
            <nav className="nav-group" aria-label="主导航">
              {navItems.map((item) => {
                const Icon = item.icon;
                const isActive = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`nav-item${isActive ? ' active' : ''}`}
                    onClick={() => setActiveView(item.id)}
                  >
                    <span className="nav-item-left">
                      <span className="nav-icon">
                        <Icon size={15} aria-hidden="true" />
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

            <div className="rail-section-head">
              <span>云端主机</span>
              <Tooltip.Root>
                <Tooltip.Trigger asChild>
                  <button
                    type="button"
                    className="rail-mini-btn"
                    aria-label="接入云端主机"
                    onClick={() => openModal('addServer')}
                  >
                    <Plus size={13} aria-hidden="true" />
                  </button>
                </Tooltip.Trigger>
                <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
                  接入新的云端主机 (SSH)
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
          </div>

          {/* Bottom Connection Dock */}
          <div className="conn-dock">
            <div className="conn-dock-info">
              <div className="dock-status-row">
                <div className="conn-dock-status">
                  <span
                    className={`status-dot ${
                      connected ? 'dot-ok pulse' : 'dot-muted'
                    }`}
                  />
                  <span>{connected ? '已保护' : '未连接'}</span>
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
                    : '待机'}
                </span>
              </div>
              <div
                className="conn-dock-meta"
                title={
                  connected
                    ? activeRoute?.name ?? '系统流量直连待机'
                    : '系统流量直连待机'
                }
              >
                {connected
                  ? activeRoute?.name ?? '系统流量直连待机'
                  : '系统流量直连待机'}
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
        </aside>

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
              defaultSize={356}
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
  );
};
