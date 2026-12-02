import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Terminal, type ITheme } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { Copy, TerminalSquare } from 'lucide-react';
import { bridge, encodeBase64Utf8, SHELL_SNIPPETS } from '@/api/bridge';
import { useAppStore } from '@/store/useAppStore';
import { useI18n } from '@/i18n';
import { AppErrorException, formatAppError, type ServerOverview, type SshAuthMethod } from '@/types/ipc';

type ServerWithOptionalAuth = ServerOverview & {
  auth_method?: SshAuthMethod | string | null;
};

function formatAuthLabel(server: ServerWithOptionalAuth): string {
  const auth = server.auth_method;
  if (!auth) return 'SSH 会话';
  if (typeof auth === 'string') {
    if (auth === 'managed_ed25519') return 'SSH 私钥';
    if (auth === 'password') return '密码认证';
    if (auth === 'ssh_agent') return 'SSH Agent';
    return auth;
  }
  if ('managed_ed25519' in auth) return 'SSH 私钥';
  if ('password' in auth) return '密码认证';
  return 'SSH 会话';
}

interface SshTerminalProps {
  server: ServerOverview;
  visible?: boolean;
}

const SSH_CLOSED_SENTINEL = '[wayline:ssh-closed]';

function resolveXtermTheme(): ITheme {
  const styles = getComputedStyle(document.documentElement);
  const readVar = (name: string, fallback: string) => {
    const val = styles.getPropertyValue(name).trim();
    return val || fallback;
  };
  const bg = readVar('--xterm-bg', '#09090B');
  const fg = readVar('--xterm-fg', '#E4E4E7');
  const cursor = readVar('--xterm-cursor', '#3B82F6');
  const selectionBackground = readVar('--accent-ring', 'rgba(59, 130, 246, 0.3)');
  const err = readVar('--err', '#F87171');
  const ok = readVar('--ok', '#22C55E');
  const warn = readVar('--warn', '#F59E0B');
  const accent = readVar('--accent', '#3B82F6');
  const brightBlack = readVar('--term-ink-muted', '#71717A');

  return {
    background: bg,
    foreground: fg,
    cursor,
    selectionBackground,
    black: bg,
    red: err,
    green: ok,
    yellow: warn,
    blue: accent,
    magenta: '#C084FC',
    cyan: '#22D3EE',
    white: fg,
    brightBlack,
  };
}

export const SshTerminal: React.FC<SshTerminalProps> = ({
  server,
  visible = true,
}) => {
  const { t, locale } = useI18n();
  const theme = useAppStore((s) => s.theme);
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
  const mountedRef = useRef(true);
  const openAttemptRef = useRef(0);

  const [connected, setConnected] = useState(false);
  const [connecting, setConnecting] = useState(false);

  const openSession = useCallback(
    async (isReconnect = false) => {
      const term = termRef.current;
      const fitAddon = fitRef.current;
      if (!term || !fitAddon) return;

      const attemptId = ++openAttemptRef.current;
      setConnecting(true);

      if (sessionIdRef.current) {
        const oldId = sessionIdRef.current;
        sessionIdRef.current = null;
        await bridge.ssh_pty_close(oldId).catch(() => undefined);
      }

      if (isReconnect) {
        term.write(
          `\r\n\x1b[90m正在连接 ${server.username}@${server.host}:${server.port}…\x1b[0m\r\n`
        );
      }

      let closedDuringOpen = false;
      try {
        try {
          fitAddon.fit();
        } catch {
          // ignore fit errors if container is hidden or animating
        }
        const cols = Math.max(40, term.cols || 80);
        const rows = Math.max(10, term.rows || 18);
        sentinelTailRef.current = '';
        const decoder = new TextDecoder();

        const sid = await bridge.ssh_pty_open(
          server.id,
          cols,
          rows,
          (bytes) => {
            if (!mountedRef.current || openAttemptRef.current !== attemptId) {
              return;
            }
            const textChunk = decoder.decode(bytes, { stream: true });
            const combined = sentinelTailRef.current + textChunk;
            sentinelTailRef.current = combined.slice(-64);
            if (combined.includes(SSH_CLOSED_SENTINEL)) {
              closedDuringOpen = true;
              if (sessionIdRef.current) {
                sessionIdRef.current = null;
                setActivePtySessionId(null);
              }
              setConnected(false);
            }
            term.write(bytes);
          },
          isReconnect
        );

        if (!mountedRef.current || openAttemptRef.current !== attemptId || closedDuringOpen) {
          void bridge.ssh_pty_close(sid).catch(() => undefined);
          if (mountedRef.current && openAttemptRef.current === attemptId && closedDuringOpen) {
            setConnected(false);
          }
          return;
        }

        sessionIdRef.current = sid;
        setActivePtySessionId(sid);
        setConnected(true);
        term.focus();
      } catch (err) {
        if (!mountedRef.current || openAttemptRef.current !== attemptId) {
          return;
        }
        const msg =
          err instanceof AppErrorException
            ? formatAppError(err.appError)
            : err instanceof Error
              ? err.message
              : String(err) || '打开 SSH PTY 失败';
        setConnected(false);
        term.write(`\r\n\x1b[31m连接失败: ${msg}\x1b[0m\r\n`);
        pushToast(msg, 'err');
      } finally {
        if (mountedRef.current && openAttemptRef.current === attemptId) {
          setConnecting(false);
        }
      }
    },
    [server.id, server.username, server.host, server.port, pushToast, setActivePtySessionId]
  );

  useEffect(() => {
    if (!visible) return;
    const raf = requestAnimationFrame(() => {
      const el = containerRef.current;
      const term = termRef.current;
      const fitAddon = fitRef.current;
      if (el && term && fitAddon && el.clientWidth > 0 && el.clientHeight > 0) {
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
      theme: resolveXtermTheme(),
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
      if (el.clientWidth === 0 || el.clientHeight === 0) return;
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

    mountedRef.current = true;
    void openSession(false);

    return () => {
      mountedRef.current = false;
      openAttemptRef.current += 1;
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
  }, [server.id, openSession, setActivePtySessionId]);

  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    term.options.theme = resolveXtermTheme();
  }, [theme]);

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
    if (connecting) return;
    if (connected && sessionIdRef.current) {
      const sid = sessionIdRef.current;
      sessionIdRef.current = null;
      setActivePtySessionId(null);
      setConnected(false);
      await bridge.ssh_pty_close(sid).catch(() => undefined);
      termRef.current?.write('\r\n\x1b[90mSSH session disconnected by user.\x1b[0m\r\n');
      pushToast(`已断开 ${server.name} SSH 会话`, 'info');
    } else {
      await openSession(true);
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
    pushToast('已将终端上下文预填至 AI 输入框，请确认后发送', 'info', 'ai');
  };

  return (
    <div className="term-panel">
      <div className="term-bar">
        <div className="term-bar-left">
          <span className={`status-dot ${connected ? 'dot-ok' : 'dot-muted'}`} />
          <span className="mono term-bar-host">
            {server.username}@{server.name} ({server.host}:{server.port})
          </span>
          <span className="term-bar-algo">
            {connected ? formatAuthLabel(server) : t('terminal.disconnected')}
          </span>
        </div>
        <div className="term-bar-actions">
          <button
            className="term-btn term-btn-ai"
            type="button"
            onClick={() => void handleSendToAi()}
          >
            <TerminalSquare size={12} strokeWidth={1.5} aria-hidden="true" />
            <span>{t('terminal.btnAi')}</span>
          </button>
          <button
            className="term-btn"
            type="button"
            onClick={() => void handleCopyOutput()}
          >
            <Copy size={11} aria-hidden="true" />
            <span>{t('terminal.btnCopy')}</span>
          </button>
          <button className="term-btn" type="button" onClick={handleClear}>
            {t('terminal.btnClear')}
          </button>
          <button
            className="term-btn"
            type="button"
            disabled={connecting}
            onClick={() => void handleToggleConnection()}
          >
            {connecting
              ? locale === 'en_us'
                ? 'Connecting…'
                : '连接中…'
              : connected
                ? t('terminal.btnDisconnect')
                : t('terminal.btnReconnect')}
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
