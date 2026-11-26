import React, { useEffect, useMemo, useState } from 'react';
import * as Tooltip from '@radix-ui/react-tooltip';
import {
  Activity,
  ChevronDown,
  ChevronUp,
  Copy,
  Pencil,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  Server,
  Terminal as TerminalIcon,
  Trash2,
  X,
} from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { useI18n } from '@/i18n';
import { SshTerminal } from '@/components/SshTerminal';
import '@/styles/views.css';

const TripleChevronIcon: React.FC<{ direction: 'up' | 'down' }> = ({
  direction,
}) => (
  <svg
    className={`triple-chevron ${direction === 'up' ? 'is-up' : 'is-down'}`}
    width="14"
    height="14"
    viewBox="0 0 16 16"
    fill="none"
    aria-hidden="true"
  >
    <path
      d="M4.25 3.25L8 6.5L11.75 3.25"
      stroke="currentColor"
      strokeWidth="1.55"
      strokeLinecap="round"
      strokeLinejoin="round"
      opacity="0.42"
    />
    <path
      d="M4.25 6.75L8 10L11.75 6.75"
      stroke="currentColor"
      strokeWidth="1.55"
      strokeLinecap="round"
      strokeLinejoin="round"
      opacity="0.72"
    />
    <path
      d="M4.25 10.25L8 13.5L11.75 10.25"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

export const ServersView: React.FC = () => {
  const activeView = useAppStore((s) => s.activeView);
  const servers = useAppStore((s) => s.servers);
  const selectedServerId = useAppStore((s) => s.selectedServerId);
  const serverSubTab = useAppStore((s) => s.serverSubTab);
  const reloadingServiceKey = useAppStore((s) => s.reloadingServiceKey);
  const refreshingServerId = useAppStore((s) => s.refreshingServerId);

  const setSelectedServerId = useAppStore((s) => s.setSelectedServerId);
  const setServerSubTab = useAppStore((s) => s.setServerSubTab);
  const setAiScope = useAppStore((s) => s.setAiScope);
  const setAiOpen = useAppStore((s) => s.setAiOpen);
  const sendAiPrompt = useAppStore((s) => s.sendAiPrompt);
  const refreshServerTelemetry = useAppStore((s) => s.refreshServerTelemetry);
  const reloadServerService = useAppStore((s) => s.reloadServerService);
  const openModal = useAppStore((s) => s.openModal);
  const openEditServerModal = useAppStore((s) => s.openEditServerModal);
  const openDeleteServerModal = useAppStore((s) => s.openDeleteServerModal);
  const pushToast = useAppStore((s) => s.pushToast);
  const { t } = useI18n();

  const [mountedTerminalIds, setMountedTerminalIds] = useState<string[]>([]);
  const [hostSearch, setHostSearch] = useState('');
  const [listCollapsed, setListCollapsed] = useState(false);
  const [detailExpanded, setDetailExpanded] = useState(false);

  const selectedServer =
    servers.find((s) => s.id === selectedServerId) ?? servers[0] ?? null;

  const filteredServers = useMemo(() => {
    const q = hostSearch.trim().toLowerCase();
    if (!q) return servers;
    return servers.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.host.toLowerCase().includes(q) ||
        s.region.toLowerCase().includes(q) ||
        s.os_name.toLowerCase().includes(q) ||
        s.spec.toLowerCase().includes(q)
    );
  }, [servers, hostSearch]);

  useEffect(() => {
    if (detailExpanded && serverSubTab === 'shell' && selectedServer) {
      setMountedTerminalIds((prev) =>
        prev.includes(selectedServer.id) ? prev : [...prev, selectedServer.id]
      );
    }
  }, [detailExpanded, serverSubTab, selectedServer]);

  const onlineCount = servers.filter((s) => s.status !== 'offline').length;
  const avgLoad =
    servers.length > 0
      ? (
          servers.reduce((acc, s) => acc + s.load_1m, 0) / servers.length
        ).toFixed(2)
      : '0.00';

  const handleCopySsh = async (
    username: string,
    host: string,
    port: number
  ) => {
    const cmd = `ssh ${username}@${host} -p ${port}`;
    try {
      await navigator.clipboard.writeText(cmd);
      pushToast(`已复制 SSH 命令：${cmd}`, 'ok');
    } catch {
      pushToast('复制 SSH 命令失败', 'warn');
    }
  };

  if (!selectedServer) {
    return (
      <div className="empty-state-card">
        <div className="empty-state-title">{t('servers.emptyTitle')}</div>
        <div className="empty-state-desc">{t('servers.emptyDesc')}</div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => openModal('addServer')}
        >
          <Plus size={13} aria-hidden="true" />
          <span>{t('servers.emptyAddBtn')}</span>
        </button>
      </div>
    );
  }

  const memPct = Math.round(
    (selectedServer.mem_used_mb / Math.max(1, selectedServer.mem_total_mb)) * 100
  );
  const diskPct = Math.round(
    (selectedServer.disk_used_gb / Math.max(1, selectedServer.disk_total_gb)) * 100
  );
  const isRefreshing = refreshingServerId === selectedServer.id;
  const activeTerminals = servers.filter((s) => mountedTerminalIds.includes(s.id));

  const selectHost = (serverId: string) => {
    setSelectedServerId(serverId);
    setAiScope({ type: 'single', server_id: serverId });
  };

  const handleHostRowKeyDown = (
    e: React.KeyboardEvent<HTMLDivElement>,
    idx: number,
    serverId: string
  ) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      selectHost(serverId);
    } else if (e.key === 'ArrowDown' && idx + 1 < filteredServers.length) {
      e.preventDefault();
      selectHost(filteredServers[idx + 1].id);
    } else if (e.key === 'ArrowUp' && idx - 1 >= 0) {
      e.preventDefault();
      selectHost(filteredServers[idx - 1].id);
    }
  };

  return (
    <>
      <div
        className={`server-list-panel${
          listCollapsed ? ' list-collapsed' : ''
        }${
          !detailExpanded
            ? ' expanded-list'
            : serverSubTab === 'shell'
              ? ' compact'
              : ''
        }`}
      >
        <div className="server-list-head">
          <div className="server-list-head-left">
            <span className="server-list-heading">
              {t('servers.hostList')} ({filteredServers.length}
              {hostSearch.trim() ? `/${servers.length}` : ''})
            </span>
            <span className="server-list-summary tabular">
              {t('servers.fleetSummary', {
                online: onlineCount,
                total: servers.length,
                load: avgLoad,
              })}
            </span>
          </div>

          <div className="server-list-head-right">
            <div className="server-list-search">
              <Search
                size={12}
                className="server-list-search-icon"
                aria-hidden="true"
              />
              <input
                type="text"
                className="server-list-search-input"
                placeholder={t('servers.searchPlaceholder')}
                aria-label={t('servers.searchPlaceholder')}
                spellCheck={false}
                autoComplete="off"
                value={hostSearch}
                onChange={(e) => {
                  setHostSearch(e.target.value);
                  if (listCollapsed) setListCollapsed(false);
                }}
              />
              {hostSearch && (
                <button
                  type="button"
                  className="server-list-search-clear"
                  aria-label={t('routes.clearFilter')}
                  onClick={() => setHostSearch('')}
                >
                  <X size={11} aria-hidden="true" />
                </button>
              )}
            </div>

            <button
              type="button"
              className="btn btn-ghost btn-compact"
              aria-expanded={!listCollapsed}
              onClick={() => setListCollapsed((v) => !v)}
            >
              {listCollapsed ? (
                <ChevronDown size={12} aria-hidden="true" />
              ) : (
                <ChevronUp size={12} aria-hidden="true" />
              )}
              <span>
                {listCollapsed
                  ? t('servers.expandList', { count: servers.length })
                  : t('servers.collapseList')}
              </span>
            </button>
          </div>
        </div>

        {!listCollapsed && (
          <div
            className="server-list-scroll"
            role="listbox"
            aria-label="云端主机列表"
          >
            {filteredServers.length > 0 ? (
              filteredServers.map((s, idx) => {
                const isSel = s.id === selectedServer.id;
                const dotCls =
                  s.status === 'ok'
                    ? 'dot-ok'
                    : s.status === 'warn'
                      ? 'dot-warn'
                      : 'dot-err';
                const rowMemGb = (s.mem_used_mb / 1024).toFixed(1);
                const rowMemTotalGb = (s.mem_total_mb / 1024).toFixed(0);
                return (
                  <div
                    key={s.id}
                    role="option"
                    aria-selected={isSel}
                    tabIndex={0}
                    data-server-id={s.id}
                    className={`server-list-row${isSel ? ' active' : ''}`}
                    title={`${s.name} · ${s.os_name} (${s.username}@${s.host}:${s.port})`}
                    onClick={() => selectHost(s.id)}
                    onKeyDown={(e) => handleHostRowKeyDown(e, idx, s.id)}
                  >
                    <div className="server-list-cell-main">
                      <span className={`status-dot ${dotCls}`} aria-hidden="true" />
                      <span className="server-list-name">{s.name}</span>
                      {(s.region || s.spec) && (
                        <span className="server-list-spec">
                          {[s.region, s.spec].filter(Boolean).join(' · ')}
                        </span>
                      )}
                    </div>

                    <div className="server-list-endpoint mono">
                      {s.username}@{s.host}:{s.port}
                    </div>

                    <div className="server-list-metrics mono">
                      <span
                        className={`server-list-metric-badge${s.cpu_pct > 65 ? ' warn' : ''}`}
                      >
                        CPU {s.cpu_pct}%
                      </span>
                      <span className="server-list-metric-badge">
                        {rowMemGb}/{rowMemTotalGb}G
                      </span>
                      <span
                        className={`server-list-metric-badge${s.load_1m > 4 ? ' warn' : ''}`}
                      >
                        L {s.load_1m.toFixed(2)}
                      </span>
                    </div>

                    <button
                      type="button"
                      className="server-list-row-ssh"
                      aria-label={`打开 ${s.name} 的 SSH 终端`}
                      onClick={(e) => {
                        e.stopPropagation();
                        selectHost(s.id);
                        setServerSubTab('shell');
                        setDetailExpanded(true);
                      }}
                    >
                      <TerminalIcon size={11} aria-hidden="true" />
                      <span>{t('servers.rowTermBtn')}</span>
                    </button>
                  </div>
                );
              })
            ) : (
              <div className="server-list-empty">
                <span>{t('servers.noMatch', { query: hostSearch })}</span>
                <button
                  type="button"
                  className="btn btn-ghost btn-compact"
                  onClick={() => setHostSearch('')}
                >
                  {t('routes.clearFilter')}
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      <div
        className={`servers-workspace ${
          detailExpanded ? 'is-expanded' : 'is-docked'
        } ${
          detailExpanded && serverSubTab === 'shell' ? 'is-shell' : 'is-services'
        }`}
      >
        <div className="drawer-pull-bar">
          <button
            type="button"
            className="drawer-pull-pill"
            aria-expanded={detailExpanded}
            title={
              detailExpanded
                ? serverSubTab === 'shell'
                  ? t('servers.drawerHideShell')
                  : t('servers.drawerHideServices')
                : t('servers.drawerExpand', { count: selectedServer.services.length })
            }
            onClick={() => setDetailExpanded((v) => !v)}
          >
            <TripleChevronIcon direction={detailExpanded ? 'down' : 'up'} />
            <span>
              {detailExpanded
                ? serverSubTab === 'shell'
                  ? t('servers.drawerHideShell')
                  : t('servers.drawerHideServices')
                : t('servers.drawerExpand', {
                    count: selectedServer.services.length,
                  })}
            </span>
          </button>
        </div>

        <div className="inspector-head-compact">
          <div className="inspector-head-left">
            <h2 className="inspector-title">
              <Server size={15} aria-hidden="true" />
              <span>{selectedServer.name}</span>
            </h2>
            <div className="inspector-meta">
              <span className="inspector-meta-os" title={selectedServer.os_name}>
                {selectedServer.os_name}
              </span>
              <button
                type="button"
                className="ssh-chip"
                title="点击复制 SSH 连接命令"
                onClick={() =>
                  void handleCopySsh(
                    selectedServer.username,
                    selectedServer.host,
                    selectedServer.port
                  )
                }
              >
                <Copy size={11} aria-hidden="true" />
                <span>
                  ssh {selectedServer.username}@{selectedServer.host}:
                  {selectedServer.port}
                </span>
              </button>
              <span className="inspector-meta-load mono tabular">
                load {selectedServer.load_1m.toFixed(2)} · up{' '}
                {selectedServer.uptime_days}d
              </span>
            </div>
          </div>

          <div className="inspector-actions">
            <button
              type="button"
              className="btn btn-primary btn-compact"
              onClick={() => {
                setAiScope({ type: 'single', server_id: selectedServer.id });
                setAiOpen(true);
                void sendAiPrompt(
                  `请全面巡检 ${selectedServer.name} 的 CPU、内存与守护进程运行状况。`
                );
              }}
            >
              <Activity size={13} strokeWidth={1.5} aria-hidden="true" />
              <span>{t('servers.aiInspect')}</span>
            </button>
            <button
              type="button"
              className={`btn btn-ghost btn-compact${detailExpanded && serverSubTab === 'shell' ? ' active' : ''}`}
              onClick={() => {
                if (detailExpanded && serverSubTab === 'shell') {
                  setDetailExpanded(false);
                } else {
                  setServerSubTab('shell');
                  setDetailExpanded(true);
                }
              }}
            >
              <TerminalIcon size={13} strokeWidth={1.5} aria-hidden="true" />
              <span>
                {detailExpanded && serverSubTab === 'shell'
                  ? t('servers.hideSsh')
                  : t('servers.openSsh')}
              </span>
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-compact"
              disabled={isRefreshing}
              onClick={() => void refreshServerTelemetry(selectedServer.id)}
            >
              <span className={isRefreshing ? 'spin' : ''}>
                <RefreshCw size={12} aria-hidden="true" />
              </span>
              <span>
                {isRefreshing
                  ? t('servers.refreshing')
                  : t('servers.refreshTelemetry')}
              </span>
            </button>

            <Tooltip.Root>
              <Tooltip.Trigger asChild>
                <button
                  type="button"
                  className="btn btn-ghost btn-icon-compact"
                  aria-label={t('servers.edit')}
                  onClick={() => openEditServerModal(selectedServer)}
                >
                  <Pencil size={12} aria-hidden="true" />
                  <span className="inspector-action-label">{t('servers.edit')}</span>
                </button>
              </Tooltip.Trigger>
              <Tooltip.Portal>
                <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
                  {t('servers.edit')}
                  <Tooltip.Arrow className="radix-tooltip-arrow" />
                </Tooltip.Content>
              </Tooltip.Portal>
            </Tooltip.Root>

            <Tooltip.Root>
              <Tooltip.Trigger asChild>
                <button
                  type="button"
                  className="btn btn-danger-ghost btn-icon-compact"
                  aria-label={t('servers.delete')}
                  onClick={() => openDeleteServerModal(selectedServer)}
                >
                  <Trash2 size={12} aria-hidden="true" />
                  <span className="inspector-action-label">{t('servers.delete')}</span>
                </button>
              </Tooltip.Trigger>
              <Tooltip.Portal>
                <Tooltip.Content className="radix-tooltip-content" sideOffset={5}>
                  {t('servers.delete')}
                  <Tooltip.Arrow className="radix-tooltip-arrow" />
                </Tooltip.Content>
              </Tooltip.Portal>
            </Tooltip.Root>
          </div>
        </div>

        <div className="meter-strip">
          <div className="meter-strip-cell">
            <div className="meter-strip-head">
              <span className="meter-label">CPU</span>
              <span className="meter-val mono tabular">
                {selectedServer.cpu_pct}%
              </span>
            </div>
            <div className="meter-track">
              <div
                className={`meter-fill${selectedServer.cpu_pct > 65 ? ' warn' : ''}`}
                style={{ width: `${Math.min(100, selectedServer.cpu_pct)}%` }}
              />
            </div>
          </div>
          <div className="meter-strip-cell">
            <div className="meter-strip-head">
              <span className="meter-label">{t('servers.mem')}</span>
              <span className="meter-val mono tabular">
                {(selectedServer.mem_used_mb / 1024).toFixed(1)} /{' '}
                {(selectedServer.mem_total_mb / 1024).toFixed(1)} GB
              </span>
            </div>
            <div className="meter-track">
              <div
                className={`meter-fill${memPct > 70 ? ' warn' : ''}`}
                style={{ width: `${Math.min(100, memPct)}%` }}
              />
            </div>
          </div>
          <div className="meter-strip-cell">
            <div className="meter-strip-head">
              <span className="meter-label">{t('servers.disk')}</span>
              <span className="meter-val mono tabular">
                {selectedServer.disk_used_gb} / {selectedServer.disk_total_gb}{' '}
                GB
              </span>
            </div>
            <div className="meter-track">
              <div
                className={`meter-fill${diskPct > 75 ? ' warn' : ''}`}
                style={{ width: `${Math.min(100, diskPct)}%` }}
              />
            </div>
          </div>
        </div>

        <div
          className="server-detail-body"
          style={{ display: detailExpanded ? 'flex' : 'none' }}
        >
            <div className="server-subtabs">
              <div className="tab-strip">
                <button
                  type="button"
                  className={`tab-link${serverSubTab === 'services' ? ' active' : ''}`}
                  onClick={() => setServerSubTab('services')}
                >
                  {t('servers.runningServices', { count: selectedServer.services.length })}
                </button>
                <button
                  type="button"
                  className={`tab-link${serverSubTab === 'shell' ? ' active' : ''}`}
                  onClick={() => setServerSubTab('shell')}
                >
                  {t('servers.sshTerminal')}
                </button>
              </div>
              <span className="server-subtabs-hint">
                {serverSubTab === 'shell'
                  ? t('servers.hintShell')
                  : t('servers.hintServices')}
              </span>
            </div>

            <div
              className="server-terminal-stage"
              style={{ display: serverSubTab === 'shell' ? 'flex' : 'none' }}
            >
              {activeTerminals.map((srv) => {
                const isVis =
                  activeView === 'servers' &&
                  detailExpanded &&
                  serverSubTab === 'shell' &&
                  srv.id === selectedServer.id;
                return (
                  <div
                    key={srv.id}
                    className="server-terminal-slot"
                    style={{ display: isVis ? 'flex' : 'none' }}
                  >
                    <SshTerminal server={srv} visible={isVis} />
                  </div>
                );
              })}
            </div>

            <div
              className="server-services-stage"
              style={{ display: serverSubTab === 'services' ? 'block' : 'none' }}
            >
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: '28%', paddingLeft: 0 }}>{t('servers.colProc')}</th>
                    <th style={{ width: '16%' }}>{t('servers.colPort')}</th>
                    <th style={{ width: '16%' }}>{t('servers.colUptime')}</th>
                    <th style={{ width: '14%' }}>{t('servers.colStatus')}</th>
                    <th style={{ width: '26%', paddingRight: 0, textAlign: 'right' }}>
                      {t('servers.colAction')}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {selectedServer.services.length > 0 ? (
                    selectedServer.services.map((svc) => {
                      const dotCls =
                        svc.status === 'ok'
                          ? 'dot-ok'
                          : svc.status === 'warn'
                            ? 'dot-warn'
                            : 'dot-err';
                      const txtColor =
                        svc.status === 'ok'
                          ? 'var(--ok)'
                          : svc.status === 'warn'
                            ? 'var(--warn)'
                            : 'var(--err)';
                      const svcReloadKey = `${selectedServer.id}:${svc.name}`;
                      const isSvcReloading = reloadingServiceKey === svcReloadKey;
                      return (
                        <tr key={svc.name} className="data-row">
                          <td style={{ paddingLeft: 0 }}>
                            <div className="row-main">
                              <span className={`status-dot ${dotCls}`} />
                              <span className="mono" style={{ fontSize: 12.5 }}>
                                {svc.name}
                              </span>
                            </div>
                          </td>
                          <td className="mono tabular" style={{ fontSize: 12 }}>
                            {svc.listen_port}
                          </td>
                          <td className="tabular">{svc.uptime_label}</td>
                          <td style={{ color: txtColor, fontWeight: 500 }}>
                            {svc.status_text}
                          </td>
                          <td style={{ paddingRight: 0, textAlign: 'right' }}>
                            <div style={{ display: 'inline-flex', gap: 6 }}>
                              <button
                                type="button"
                                className="table-action-btn"
                                disabled={isSvcReloading}
                                onClick={() =>
                                  void reloadServerService(selectedServer.id, svc.name)
                                }
                              >
                                <span className={isSvcReloading ? 'spin' : ''}>
                                  <RotateCw size={11} aria-hidden="true" />
                                </span>
                                <span>
                                  {isSvcReloading
                                    ? t('servers.reloading')
                                    : t('servers.reload')}
                                </span>
                              </button>
                              <button
                                type="button"
                                className="table-action-btn"
                                onClick={() => {
                                  setAiScope({
                                    type: 'single',
                                    server_id: selectedServer.id,
                                  });
                                  setAiOpen(true);
                                  const logPrompt =
                                    svc.listen_port === 'container'
                                      ? `请查看 ${selectedServer.name} 上 Docker 容器「${svc.name}」的最近日志（该服务为 Docker 容器，请优先使用 docker logs --tail 80 ${svc.name}，切勿使用 journalctl/systemctl）并分析异常原因。`
                                      : `请查看 ${selectedServer.name} 上服务「${svc.name}」（监听 ${svc.listen_port}）的最近错误与启动日志（优先使用 journalctl -u ${svc.name} -n 80 --no-pager）并分析异常原因。`;
                                  void sendAiPrompt(logPrompt);
                                }}
                              >
                                {t('servers.viewLogs')}
                              </button>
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
                          padding: '20px 12px',
                        }}
                      >
                        {t('servers.noServices')}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
        </div>
      </div>
    </>
  );
};
