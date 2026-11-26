import React, { useEffect, useState } from 'react';
import { Maximize2, Minimize2, Moon, Sun } from 'lucide-react';
import { bridge, isTauriRuntime } from '@/api/bridge';
import { useAppStore } from '@/store/useAppStore';
import { useI18n } from '@/i18n';
import { BrandMark } from '@/components/Icons';
import { LayoutShell } from '@/components/LayoutShell';
import { CommandPalette } from '@/components/CommandPalette';
import { Modals } from '@/components/Modals';
import { RoutesView } from '@/views/RoutesView';
import { ServersView } from '@/views/ServersView';
import { TrafficView } from '@/views/TrafficView';
import { SettingsView } from '@/views/SettingsView';
import type { OsPlatform } from '@/types/ipc';

const OS_OPTIONS: Array<{ id: OsPlatform; label: string }> = [
  { id: 'macos', label: 'macOS' },
  { id: 'windows', label: 'Windows' },
  { id: 'linux', label: 'Linux' },
];

let trafficSubChain: Promise<void> = Promise.resolve();

export const App: React.FC = () => {
  const os = useAppStore((s) => s.os);
  const theme = useAppStore((s) => s.theme);
  const themePreference = useAppStore((s) => s.themePreference);
  const stageExpanded = useAppStore((s) => s.stageExpanded);
  const activeView = useAppStore((s) => s.activeView);
  const trafficPaused = useAppStore((s) => s.trafficPaused);
  const commandPaletteOpen = useAppStore((s) => s.commandPaletteOpen);
  const activeModal = useAppStore((s) => s.activeModal);
  const initialized = useAppStore((s) => s.initialized);
  const telemetryAutoRefresh = useAppStore(
    (s) => s.settings?.telemetry_auto_refresh ?? false
  );
  const telemetryIntervalSec = useAppStore(
    (s) => s.settings?.telemetry_refresh_interval_secs ?? 60
  );

  const bootstrap = useAppStore((s) => s.bootstrap);
  const initEventListeners = useAppStore((s) => s.initEventListeners);
  const startTrafficSubscription = useAppStore(
    (s) => s.startTrafficSubscription
  );
  const refreshAllServersTelemetrySilent = useAppStore(
    (s) => s.refreshAllServersTelemetrySilent
  );
  const syncSystemTheme = useAppStore((s) => s.syncSystemTheme);
  const syncSystemLanguage = useAppStore((s) => s.syncSystemLanguage);
  const { locale, languagePreference, t } = useI18n();
  const setOs = useAppStore((s) => s.setOs);
  const toggleTheme = useAppStore((s) => s.toggleTheme);
  const toggleStageExpanded = useAppStore((s) => s.toggleStageExpanded);
  const toggleSidebarCollapsed = useAppStore((s) => s.toggleSidebarCollapsed);
  const toggleAiOpen = useAppStore((s) => s.toggleAiOpen);
  const setCommandPaletteOpen = useAppStore((s) => s.setCommandPaletteOpen);

  const isTauri = isTauriRuntime();
  const [hasVisitedServers, setHasVisitedServers] = useState(
    () => activeView === 'servers'
  );

  useEffect(() => {
    if (activeView === 'servers') {
      setHasVisitedServers(true);
    }
  }, [activeView]);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;

    void initEventListeners().then((fn) => {
      if (active) {
        unlisten = fn;
      } else {
        fn();
      }
    });

    return () => {
      active = false;
      if (unlisten) {
        unlisten();
      }
    };
  }, [initEventListeners]);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    if (themePreference !== 'system' || typeof window === 'undefined' || !window.matchMedia) {
      return;
    }
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => syncSystemTheme();
    syncSystemTheme();
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, [themePreference, syncSystemTheme]);

  useEffect(() => {
    document.documentElement.setAttribute('data-os', os);
  }, [os]);

  useEffect(() => {
    document.documentElement.lang = locale === 'en_us' ? 'en' : 'zh-CN';
  }, [locale]);

  useEffect(() => {
    if (languagePreference !== 'system' || typeof window === 'undefined') {
      return;
    }
    const onLangChange = () => syncSystemLanguage();
    syncSystemLanguage();
    window.addEventListener('languagechange', onLangChange);
    return () => window.removeEventListener('languagechange', onLangChange);
  }, [languagePreference, syncSystemLanguage]);

  useEffect(() => {
    let active = true;
    let unsub: (() => void) | undefined;

    trafficSubChain = trafficSubChain
      .then(async () => {
        if (!active) return;
        const fn = await startTrafficSubscription();
        if (active) {
          unsub = fn;
        } else {
          fn();
        }
      })
      .catch(() => undefined);

    return () => {
      active = false;
      trafficSubChain = trafficSubChain
        .then(async () => {
          if (unsub) {
            const fn = unsub;
            unsub = undefined;
            fn();
          }
        })
        .catch(() => undefined);
    };
  }, [startTrafficSubscription]);

  useEffect(() => {
    const onVisibilityChange = () => {
      const visible = document.visibilityState === 'visible';
      void bridge
        .traffic_set_ui_visibility(visible, trafficPaused)
        .catch(() => undefined);
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [trafficPaused]);

  useEffect(() => {
    if (!initialized || !telemetryAutoRefresh) return;
    const intervalMs = Math.max(15, telemetryIntervalSec || 60) * 1000;
    const timer = window.setInterval(() => {
      void refreshAllServersTelemetrySilent();
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [initialized, telemetryAutoRefresh, telemetryIntervalSec, refreshAllServersTelemetrySilent]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandPaletteOpen(!commandPaletteOpen);
        return;
      }

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'i') {
        e.preventDefault();
        toggleAiOpen();
        return;
      }

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'b') {
        e.preventDefault();
        toggleSidebarCollapsed();
        return;
      }

      const target = e.target as HTMLElement | null;
      const tag = target?.tagName ?? '';
      const isEditable =
        tag === 'INPUT' ||
        tag === 'TEXTAREA' ||
        tag === 'SELECT' ||
        Boolean(target?.isContentEditable) ||
        Boolean(target?.classList?.contains('xterm-helper-textarea'));

      if (
        !isEditable &&
        !e.metaKey &&
        !e.ctrlKey &&
        !e.altKey &&
        e.key.toLowerCase() === 'f' &&
        !commandPaletteOpen &&
        activeModal === null
      ) {
        e.preventDefault();
        toggleStageExpanded();
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    commandPaletteOpen,
    activeModal,
    setCommandPaletteOpen,
    toggleAiOpen,
    toggleSidebarCollapsed,
    toggleStageExpanded,
  ]);

  const shellClass = [
    'stage-shell',
    stageExpanded ? 'expanded' : '',
    isTauri ? 'tauri-native' : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={shellClass}>
      {!isTauri && (
        <div className="preview-bar">
          <div className="preview-brand">
            <BrandMark size={18} />
            <span className="preview-brand-name">OpenTruth Client</span>
            <span className="preview-brand-sub">Tauri v2 · React 19</span>
          </div>

          <div className="os-switch" role="group" aria-label="系统预览切换">
            {OS_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                className={`os-btn${os === opt.id ? ' active' : ''}`}
                onClick={() => setOs(opt.id)}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="preview-actions">
            <span className="runtime-pill">
              <span className="status-dot dot-ok" />
              <span>Browser Preview</span>
            </span>
            <button
              type="button"
              className={`theme-btn${stageExpanded ? ' active' : ''}`}
              onClick={toggleStageExpanded}
            >
              {stageExpanded ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
              <span>{stageExpanded ? t('preview.restoreViewport') : t('preview.expandViewport')}</span>
            </button>
            <button
              type="button"
              className="theme-btn"
              onClick={toggleTheme}
            >
              {theme === 'dark' ? <Sun size={13} /> : <Moon size={13} />}
              <span>{theme === 'dark' ? t('preview.lightMode') : t('preview.darkMode')}</span>
            </button>
          </div>
        </div>
      )}

      <div className="stage-canvas">
        <LayoutShell>
          {activeView === 'routes' && <RoutesView />}
          {hasVisitedServers && (
            <div
              style={{
                display: activeView === 'servers' ? 'flex' : 'none',
                flex: 1,
                minHeight: 0,
                flexDirection: 'column',
              }}
            >
              <ServersView />
            </div>
          )}
          {activeView === 'traffic' && <TrafficView />}
          {activeView === 'settings' && <SettingsView />}
        </LayoutShell>
      </div>

      <CommandPalette />
      <Modals />
    </div>
  );
};

export default App;
