import React, { useEffect, useState } from 'react';
import * as Tooltip from '@radix-ui/react-tooltip';
import {
  Activity,
  Copy,
  Pencil,
  Plus,
  RefreshCw,
  RotateCw,
  Server,
  Terminal as TerminalIcon,
  Trash2,
} from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { useI18n } from '@/i18n';
import { SshTerminal } from '@/components/SshTerminal';
import '@/styles/views.css';

export const ServersView: React.FC = () => {
  const activeView = useAppStore((s) => s.activeView);
  const servers = useAppStore((s) => s.servers);
  const selectedServerId = useAppStore((s) => s.selectedServerId);
  const serverSubTab = useAppStore((s) => s.serverSubTab);
  const reloadingServiceKey = useAppStore((s) => s.reloadingServiceKey);
  const refreshingServerId = useAppStore((s) => s.refreshingServerId);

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

  const selectedServer =
    servers.find((s) => s.id === selectedServerId) ?? servers[0] ?? null;

  useEffect(() => {
    if (serverSubTab === 'shell' && selectedServer) {
      setMountedTerminalIds((prev) =>
        prev.includes(selectedServer.id) ? prev : [...prev, selectedServer.id]
      );
    }
  }, [serverSubTab, selectedServer]);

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
  const activeTerminals = mountedTerminalIds
    .map((id) => servers.find((s) => s.id === id))
    .filter((s): s is (typeof servers)[number] => s !== undefined);

  return (
    <div
      className={`servers-workspace ${
        serverSubTab === 'shell' ? 'is-shell' : 'is-services'
      }`}
    >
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
                  {selectedServer.username}@{selectedServer.host}:{selectedServer.port}
                </span>
              </button>
              <span className="inspector-meta-load mono tabular">
                <span>load {selectedServer.load_1m.toFixed(2)}</span>
                <span className="inspector-meta-sep" aria-hidden="true">·</span>
                <span>up {selectedServer.uptime_days}d</span>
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
              className={`btn btn-ghost btn-compact${serverSubTab === 'shell' ? ' active' : ''}`}
              onClick={() =>
                setServerSubTab(serverSubTab === 'shell' ? 'services' : 'shell')
              }
            >
              <TerminalIcon size={13} strokeWidth={1.5} aria-hidden="true" />
              <span>
                {serverSubTab === 'shell'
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
              <span className={`icon-slot${isRefreshing ? ' spin' : ''}`}>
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

        <div className="server-detail-body">
          <div className="server-subtabs">
            <div className="tab-strip">
              <Tooltip.Root>
                <Tooltip.Trigger asChild>
                  <button
                    type="button"
                    className={`tab-link${serverSubTab === 'services' ? ' active' : ''}`}
                    onClick={() => setServerSubTab('services')}
                  >
                    {t('servers.runningServices', { count: selectedServer.services.length })}
                  </button>
                </Tooltip.Trigger>
                <Tooltip.Portal>
                  <Tooltip.Content className="radix-tooltip-content" side="bottom" sideOffset={6}>
                    {t('servers.hintServices')}
                    <Tooltip.Arrow className="radix-tooltip-arrow" />
                  </Tooltip.Content>
                </Tooltip.Portal>
              </Tooltip.Root>
              <Tooltip.Root>
                <Tooltip.Trigger asChild>
                  <button
                    type="button"
                    className={`tab-link${serverSubTab === 'shell' ? ' active' : ''}`}
                    onClick={() => setServerSubTab('shell')}
                  >
                    {t('servers.sshTerminal')}
                  </button>
                </Tooltip.Trigger>
                <Tooltip.Portal>
                  <Tooltip.Content className="radix-tooltip-content" side="bottom" sideOffset={6}>
                    {t('servers.hintShell')}
                    <Tooltip.Arrow className="radix-tooltip-arrow" />
                  </Tooltip.Content>
                </Tooltip.Portal>
              </Tooltip.Root>
            </div>
          </div>

            <div
              className="server-terminal-stage"
              style={{ display: serverSubTab === 'shell' ? 'flex' : 'none' }}
            >
              {activeTerminals.map((srv) => {
                const isVis =
                  activeView === 'servers' &&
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
                                <span className={`icon-slot${isSvcReloading ? ' spin' : ''}`}>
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
  );
};
