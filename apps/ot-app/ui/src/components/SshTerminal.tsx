import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { Copy, Sparkles } from 'lucide-react';
import { bridge, encodeBase64Utf8, SHELL_SNIPPETS } from '@/api/bridge';
import { useAppStore } from '@/store/useAppStore';
import type { ServerOverview } from '@/types/ipc';

interface SshTerminalProps {
  server: ServerOverview;
  visible?: boolean;
}

const SSH_CLOSED_SENTINEL = '[opentruth:ssh-closed]';

export const SshTerminal: React.FC<SshTerminalProps> = ({
  server,
  visible = true,
}) => {
  const pushToast = useAppStore((s) => s.pushToast);
  const setActivePtySessionId = useAppStore((s) => s.setActivePtySessionId);
  const setAiScope = useAppStore((s) => s.setAiScope);
  const setAiOpen = useAppStore((s) => s.setAiOpen);
  const setAiDraftPrompt = useAppStore((s) => s.setAiDraftPrompt);
  const setAiAttachedTerminalCtx = useAppStore((s) => s.setAiAttachedTerminalCtx);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const sessionIdRef = useRef<string | null>(null);
  const sentinelTailRef = useRef<string>('');

  const [connected, setConnected] = useState(false);
  const [reconnectSeq, setReconnectSeq] = useState(0);

  const openSession = useCallback(async () => {
    const term = termRef.current;
    const fitAddon = fitRef.current;
    if (!term || !fitAddon) return;

    if (sessionIdRef.current) {
      const oldId = sessionIdRef.current;
      sessionIdRef.current = null;
      await bridge.ssh_pty_close(oldId).catch(() => undefined);
    }

    fitAddon.fit();
    const cols = Math.max(40, term.cols || 80);
    const rows = Math.max(10, term.rows || 18);
    sentinelTailRef.current = '';
    const decoder = new TextDecoder();

    try {
      const sid = await bridge.ssh_pty_open(server.id, cols, rows, (bytes) => {
        const textChunk = decoder.decode(bytes, { stream: true });
        const combined = sentinelTailRef.current + textChunk;
        sentinelTailRef.current = combined.slice(-64);
        if (combined.includes(SSH_CLOSED_SENTINEL)) {
          sessionIdRef.current = null;
          setActivePtySessionId(null);
          setConnected(false);
        }
        term.write(bytes);
      });
      sessionIdRef.current = sid;
      setActivePtySessionId(sid);
      setConnected(true);
      term.focus();
    } catch (err) {
      setConnected(false);
      pushToast(err instanceof Error ? err.message : '打开 SSH PTY 失败', 'err');
    }
  }, [server.id, pushToast, setActivePtySessionId]);

  useEffect(() => {
    if (!visible) return;
    const raf = requestAnimationFrame(() => {
      const term = termRef.current;
      const fitAddon = fitRef.current;
      if (term && fitAddon) {
        try {
          fitAddon.fit();
          const sid = sessionIdRef.current;
          if (sid) {
            void bridge.ssh_pty_resize(sid, term.cols, term.rows).catch(() => undefined);
          }
          term.focus();
        } catch {
          // ignore fit error
        }
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [visible]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 12.5,
      lineHeight: 1.45,
      fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      theme: {
        background: '#0D1117',
        foreground: '#E5E9F0',
        cursor: '#5286FF',
        selectionBackground: 'rgba(82, 134, 255, 0.3)',
        black: '#0D1117',
        red: '#F87171',
        green: '#4ADE80',
        yellow: '#FBBF24',
        blue: '#60A5FA',
        magenta: '#C084FC',
        cyan: '#22D3EE',
        white: '#E5E9F0',
        brightBlack: '#64748B',
      },
      scrollback: 2000,
    });

    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(el);
    fitAddon.fit();

    termRef.current = term;
    fitRef.current = fitAddon;

    const dataSub = term.onData((data) => {
      const sid = sessionIdRef.current;
      if (!sid) return;
      void bridge.ssh_pty_write(sid, encodeBase64Utf8(data)).catch(() => undefined);
    });

    const ro = new ResizeObserver(() => {
      try {
        fitAddon.fit();
        const sid = sessionIdRef.current;
        if (sid) {
          void bridge.ssh_pty_resize(sid, term.cols, term.rows).catch(() => undefined);
        }
      } catch {
        // ignore resize errors during unmount
      }
    });
    ro.observe(el);

    void openSession();

    return () => {
      ro.disconnect();
      dataSub.dispose();
      const sid = sessionIdRef.current;
      sessionIdRef.current = null;
      setActivePtySessionId(null);
      if (sid) {
        void bridge.ssh_pty_close(sid).catch(() => undefined);
      }
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [server.id, reconnectSeq, openSession, setActivePtySessionId]);

  const handleRunChip = (cmd: string) => {
    const sid = sessionIdRef.current;
    if (!sid) {
      pushToast('SSH 会话未连接，请先点击重连', 'warn');
      return;
    }
    void bridge.ssh_pty_write(sid, encodeBase64Utf8(`${cmd}\r`)).catch(() => undefined);
    termRef.current?.focus();
  };

  const handleClear = () => {
    const sid = sessionIdRef.current;
    if (!sid) return;
    void bridge.ssh_pty_write(sid, encodeBase64Utf8('\x0c')).catch(() => undefined);
    termRef.current?.focus();
  };

  const handleToggleConnection = async () => {
    if (connected && sessionIdRef.current) {
      const sid = sessionIdRef.current;
      sessionIdRef.current = null;
      setActivePtySessionId(null);
      setConnected(false);
      await bridge.ssh_pty_close(sid).catch(() => undefined);
      termRef.current?.write('\r\n\x1b[90mSSH session disconnected by user.\x1b[0m\r\n');
      pushToast(`已断开 ${server.name} SSH 会话`, 'info');
    } else {
      termRef.current?.reset();
      setReconnectSeq((n) => n + 1);
      pushToast(`正在重新连接 ${server.name}...`, 'ok');
    }
  };

  const handleCopyOutput = async () => {
    const sid = sessionIdRef.current;
    if (!sid) {
      pushToast('暂无活跃 PTY 会话', 'info');
      return;
    }
    try {
      const text = await bridge.ssh_pty_capture_context(sid, 80);
      if (!text.trim()) {
        pushToast('终端缓冲区暂无输出', 'info');
        return;
      }
      await navigator.clipboard.writeText(text);
      pushToast('已复制脱敏终端输出', 'ok');
    } catch {
      pushToast('复制终端输出失败', 'warn');
    }
  };

  const handleSendToAi = async () => {
    const sid = sessionIdRef.current;
    let ctx: string | null = null;
    if (sid) {
      try {
        ctx = await bridge.ssh_pty_capture_context(sid, 80);
      } catch {
        ctx = null;
      }
    }
    setAiScope({ type: 'single', server_id: server.id });
    setAiOpen(true);
    const prompt = ctx?.trim()
      ? `请结合我在 ${server.name} SSH 终端采集的最近输出，诊断主机资源与运行状态并给出排查建议。`
      : `请结合 ${server.name} 当前资源（CPU ${server.cpu_pct}%）协助排查潜在故障。`;
    setAiAttachedTerminalCtx(ctx && ctx.trim() ? ctx : null);
    setAiDraftPrompt(prompt);
    pushToast('已将终端上下文预填至 AI 输入框，请确认后发送', 'info');
  };

  return (
    <div className="term-panel">
      <div className="term-bar">
        <div className="term-bar-left">
          <span className={`status-dot ${connected ? 'dot-ok pulse' : 'dot-muted'}`} />
          <span className="mono term-bar-host">
            {server.username}@{server.name} ({server.host}:{server.port})
          </span>
          <span style={{ color: '#8B95A7' }}>{connected ? 'Ed25519' : '已断开'}</span>
        </div>
        <div className="term-bar-actions">
          <button
            className="term-btn term-btn-ai"
            type="button"
            onClick={() => void handleSendToAi()}
          >
            <Sparkles size={11} />
            <span>发给 AI 分析</span>
          </button>
          <button
            className="term-btn"
            type="button"
            onClick={() => void handleCopyOutput()}
          >
            <Copy size={11} />
            <span>复制输出</span>
          </button>
          <button className="term-btn" type="button" onClick={handleClear}>
            清屏
          </button>
          <button
            className="term-btn"
            type="button"
            onClick={() => void handleToggleConnection()}
          >
            {connected ? '断开' : '重连'}
          </button>
        </div>
      </div>
      <div className="term-quickbar">
        {SHELL_SNIPPETS.map((cmd) => (
          <button
            key={cmd}
            className="term-chip"
            type="button"
            onClick={() => handleRunChip(cmd)}
          >
            {cmd}
          </button>
        ))}
      </div>
      <div
        ref={containerRef}
        className="xterm-shell-body"
        onClick={() => termRef.current?.focus()}
      />
    </div>
  );
};
