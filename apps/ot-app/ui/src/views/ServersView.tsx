import React from 'react';
import { Copy, RefreshCw, Server, Sparkles, Terminal as TerminalIcon } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { SshTerminal } from '@/components/SshTerminal';

export const ServersView: React.FC = () => {
  const servers = useAppStore((s) => s.servers);
  const selectedServerId = useAppStore((s) => s.selectedServerId);
  const serverSubTab = useAppStore((s) => s.serverSubTab);
  const reloadingHostId = useAppStore((s) => s.reloadingHostId);

  const setSelectedServerId = useAppStore((s) => s.setSelectedServerId);
  const setServerSubTab = useAppStore((s) => s.setServerSubTab);
  const setAiScope = useAppStore((s) => s.setAiScope);
  const setAiOpen = useAppStore((s) => s.setAiOpen);
  const sendAiPrompt = useAppStore((s) => s.sendAiPrompt);
  const reloadServerService = useAppStore((s) => s.reloadServerService);
  const pushToast = useAppStore((s) => s.pushToast);

  const selectedServer =
    servers.find((s) => s.id === selectedServerId) ?? servers[0] ?? null;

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
      <div style={{ padding: 32, textAlign: 'center', color: 'var(--ink-muted)' }}>
        暂无已接入的云端主机，点击右上角「接入主机」添加节点。
      </div>
    );
  }

  const memPct = Math.round(
    (selectedServer.mem_used_mb / Math.max(1, selectedServer.mem_total_mb)) * 100
  );
  const diskPct = Math.round(
    (selectedServer.disk_used_gb / Math.max(1, selectedServer.disk_total_gb)) * 100
  );
  const isReloading = reloadingHostId === selectedServer.id;
  const primaryService = selectedServer.services[0]?.name ?? 'xray-core';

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

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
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
              <span>AI 巡检此主机</span>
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
              disabled={isReloading}
              onClick={() =>
                void reloadServerService(selectedServer.id, primaryService)
              }
            >
              <span className={isReloading ? 'spin' : ''}>
                <RefreshCw size={13} />
              </span>
              <span>{isReloading ? '重载中...' : '重载代理服务'}</span>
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
              运行服务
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
              ? '交互式 @xterm/xterm PTY（Ctrl+L 清屏 / Ctrl+C 中断 / 输出可交由 AI 分析）'
              : '点击查日志将在 AI 助手中拉取最近日志'}
          </span>
        </div>

        {serverSubTab === 'shell' ? (
          <SshTerminal server={selectedServer} />
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '32%', paddingLeft: 0 }}>进程名称</th>
                <th style={{ width: '20%' }}>监听端口</th>
                <th style={{ width: '18%' }}>运行时长</th>
                <th style={{ width: '16%' }}>状态</th>
                <th style={{ width: '14%', paddingRight: 0 }}>日志</th>
              </tr>
            </thead>
            <tbody>
              {selectedServer.services.map((svc) => {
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
                    <td style={{ paddingRight: 0 }}>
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
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
};
