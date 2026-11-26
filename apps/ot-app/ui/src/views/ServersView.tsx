import React, { useEffect, useState } from 'react';
import {
  Copy,
  Pencil,
  Plus,
  RefreshCw,
  RotateCw,
  Server,
  Sparkles,
  Terminal as TerminalIcon,
  Trash2,
} from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { SshTerminal } from '@/components/SshTerminal';

export const ServersView: React.FC = () => {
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

  const onlineCount = servers.filter((s) => s.status !== 'offline').length;
  const avgLoad =
    servers.length > 0
      ? (
          servers.reduce((acc, s) => acc + s.load_1m, 0) / servers.length
        ).toFixed(2)
      : '0.00';
  const totalServices = servers.reduce((acc, s) => acc + s.services.length, 0);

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
        <div className="empty-state-title">暂无已接入的云端主机</div>
        <div className="empty-state-desc">
          通过 SSH TOFU 公钥指纹核验接入服务器，即可查看实时遥测、管理守护进程并协同 AI 排错。
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => openModal('addServer')}
        >
          <Plus size={13} />
          <span>接入云端主机</span>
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

  return (
    <>
      <div className="telemetry-grid">
        <div className="metric-cell">
          <div className="metric-label">主机舰队</div>
          <div className="metric-value tabular">
            <span className="status-dot dot-ok pulse" />
            <span>
              在线 {onlineCount} / {servers.length}
            </span>
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">平均负载</div>
          <div className="metric-value mono tabular">{avgLoad}</div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">受管服务</div>
          <div className="metric-value mono tabular">{totalServices}</div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">安全核验</div>
          <div className="metric-value">TOFU + 钥匙串</div>
        </div>
      </div>

      <div className="servers-table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: '21%' }}>主机名</th>
              <th style={{ width: '31%' }}>区域与规格</th>
              <th style={{ width: '19%' }}>公网地址</th>
              <th style={{ width: '17%' }}>CPU / 内存</th>
              <th style={{ width: '12%' }}>状态</th>
            </tr>
          </thead>
          <tbody>
            {servers.map((s) => {
              const isSel = s.id === selectedServer.id;
              const srvMemPct = Math.round(
                (s.mem_used_mb / Math.max(1, s.mem_total_mb)) * 100
              );
              const dotCls =
                s.status === 'ok'
                  ? 'dot-ok'
                  : s.status === 'warn'
                    ? 'dot-warn'
                    : 'dot-err';
              const statusText =
                s.status === 'ok'
                  ? '在线'
                  : s.status === 'warn'
                    ? '高负载'
                    : '离线';
              const statusColor =
                s.status === 'ok'
                  ? 'var(--ok)'
                  : s.status === 'warn'
                    ? 'var(--warn)'
                    : 'var(--err)';

              return (
                <tr
                  key={s.id}
                  className={`data-row${isSel ? ' active' : ''}`}
                  style={{ cursor: 'pointer' }}
                  onClick={() => {
                    setSelectedServerId(s.id);
                    setAiScope({ type: 'single', server_id: s.id });
                  }}
                >
                  <td>
                    <div className="row-main">
                      <span className={`status-dot ${dotCls}`} />
                      <span className="row-main-text">{s.name}</span>
                    </div>
                  </td>
                  <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {s.region} {s.spec}
                  </td>
                  <td className="mono" style={{ fontSize: 12 }}>
                    {s.host}
                  </td>
                  <td className="mono tabular" style={{ fontSize: 12 }}>
                    {s.cpu_pct}% / {srvMemPct}%
                  </td>
                  <td>
                    <span style={{ color: statusColor, fontWeight: 500 }}>
                      {statusText}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <div className="inspector-section">
        <div className="inspector-head">
          <div>
            <h2 className="inspector-title">
              <Server size={15} />
              <span>{selectedServer.name}</span>
            </h2>
            <div className="inspector-meta">
              <span>{selectedServer.os_name}</span>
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
                <Copy size={11} />
                <span>
                  ssh {selectedServer.username}@{selectedServer.host}:
                  {selectedServer.port}
                </span>
              </button>
              <span className="mono tabular">
                load {selectedServer.load_1m.toFixed(2)} · up{' '}
                {selectedServer.uptime_days}d
              </span>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                setAiScope({ type: 'single', server_id: selectedServer.id });
                setAiOpen(true);
                void sendAiPrompt(
                  `请全面巡检 ${selectedServer.name} 的 CPU、内存与守护进程运行状况。`
                );
              }}
            >
              <Sparkles size={13} />
              <span>AI 巡检</span>
            </button>
            <button
              type="button"
              className={`btn btn-ghost${serverSubTab === 'shell' ? ' active' : ''}`}
              onClick={() =>
                setServerSubTab(serverSubTab === 'shell' ? 'services' : 'shell')
              }
            >
              <TerminalIcon size={13} />
              <span>
                {serverSubTab === 'shell' ? '收起 SSH 终端' : '打开 SSH 终端'}
              </span>
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              disabled={isRefreshing}
              onClick={() => void refreshServerTelemetry(selectedServer.id)}
            >
              <span className={isRefreshing ? 'spin' : ''}>
                <RefreshCw size={13} />
              </span>
              <span>{isRefreshing ? '刷新中...' : '刷新遥测'}</span>
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => openEditServerModal(selectedServer)}
            >
              <Pencil size={13} />
              <span>编辑主机</span>
            </button>
            <button
              type="button"
              className="btn btn-danger-ghost"
              onClick={() => openDeleteServerModal(selectedServer)}
            >
              <Trash2 size={13} />
              <span>删除</span>
            </button>
          </div>
        </div>

        <div className="meter-grid">
          <div>
            <div className="meter-top">
              <span className="meter-label">CPU 使用率</span>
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
          <div>
            <div className="meter-top">
              <span className="meter-label">内存占用</span>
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
          <div>
            <div className="meter-top">
              <span className="meter-label">磁盘空间</span>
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

        <div className="filter-bar" style={{ padding: 0, marginBottom: 10 }}>
          <div className="tab-strip">
            <button
              type="button"
              className={`tab-link${serverSubTab === 'services' ? ' active' : ''}`}
              onClick={() => setServerSubTab('services')}
            >
              运行服务 ({selectedServer.services.length})
            </button>
            <button
              type="button"
              className={`tab-link${serverSubTab === 'shell' ? ' active' : ''}`}
              onClick={() => setServerSubTab('shell')}
            >
              SSH 终端
            </button>
          </div>
          <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
            {serverSubTab === 'shell'
              ? '交互式 PTY 会话保活（切 Tab 不断连 · 输出可预填至 AI）'
              : '支持按具体服务行安全重载或拉取日志'}
          </span>
        </div>

        {activeTerminals.map((srv) => {
          const isVis = serverSubTab === 'shell' && srv.id === selectedServer.id;
          return (
            <div key={srv.id} style={{ display: isVis ? 'block' : 'none' }}>
              <SshTerminal server={srv} visible={isVis} />
            </div>
          );
        })}

        <div style={{ display: serverSubTab === 'services' ? 'block' : 'none' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '28%', paddingLeft: 0 }}>进程名称</th>
                <th style={{ width: '16%' }}>监听端口</th>
                <th style={{ width: '16%' }}>运行时长</th>
                <th style={{ width: '14%' }}>状态</th>
                <th style={{ width: '26%', paddingRight: 0, textAlign: 'right' }}>
                  操作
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
                      <td className="mono" style={{ fontSize: 12 }}>
                        {svc.listen_port}
                      </td>
                      <td>{svc.uptime_label}</td>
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
                              <RotateCw size={11} />
                            </span>
                            <span>{isSvcReloading ? '重载中' : '重载'}</span>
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
                              void sendAiPrompt(
                                `查看 ${selectedServer.name} 上 ${svc.name} 服务最近错误与启动日志并分析异常原因。`
                              );
                            }}
                          >
                            查日志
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
                    当前主机未检测到受管 systemd / Docker 服务，可点击「刷新遥测」或打开 SSH 终端排查。
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
};
