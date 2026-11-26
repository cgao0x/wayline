import React, { useEffect, useState } from 'react';
import '@/styles/ai-modals.css';
import * as Dialog from '@radix-ui/react-dialog';
import { Command } from 'cmdk';
import { useAppStore } from '@/store/useAppStore';
import { shortcutLabel } from '@/components/Icons';
import { useI18n } from '@/i18n';

export const CommandPalette: React.FC = () => {
  const { t, locale } = useI18n();
  const open = useAppStore((s) => s.commandPaletteOpen);
  const setOpen = useAppStore((s) => s.setCommandPaletteOpen);
  const os = useAppStore((s) => s.os);
  const network = useAppStore((s) => s.network);
  const servers = useAppStore((s) => s.servers);
  const aiOpen = useAppStore((s) => s.aiOpen);
  const stageExpanded = useAppStore((s) => s.stageExpanded);

  const setConnected = useAppStore((s) => s.setConnected);
  const selectRoute = useAppStore((s) => s.selectRoute);
  const toggleAiOpen = useAppStore((s) => s.toggleAiOpen);
  const openModal = useAppStore((s) => s.openModal);
  const toggleTheme = useAppStore((s) => s.toggleTheme);
  const toggleStageExpanded = useAppStore((s) => s.toggleStageExpanded);
  const setActiveView = useAppStore((s) => s.setActiveView);
  const setSelectedServerId = useAppStore((s) => s.setSelectedServerId);
  const setServerSubTab = useAppStore((s) => s.setServerSubTab);
  const setAiScope = useAppStore((s) => s.setAiScope);

  const [search, setSearch] = useState('');

  useEffect(() => {
    if (open) {
      setSearch('');
    }
  }, [open]);

  const connected = network?.connected ?? false;
  const routes = network?.routes ?? [];

  const runAndClose = (fn: () => void) => {
    setOpen(false);
    fn();
  };

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Portal>
        <Dialog.Overlay className="radix-dialog-overlay" />
        <Dialog.Content
          className="radix-dialog-content cmd-dialog"
          aria-describedby={undefined}
        >
          <Dialog.Title className="sr-only">
            {t('cmd.title')}
          </Dialog.Title>
          <Command label={t('cmd.title')} loop>
            <Command.Input
              className="cmd-palette-input"
              placeholder={t('cmd.placeholder')}
              spellCheck={false}
              autoComplete="off"
              value={search}
              onValueChange={setSearch}
              autoFocus
            />
            <Command.List className="cmd-list">
              <Command.Empty className="cmd-empty">
                {locale === 'en_us'
                  ? `No commands or nodes matching "${search}"`
                  : `未找到与「${search}」匹配的命令或节点`}
              </Command.Empty>

              <Command.Group heading={t('cmd.groupQuick')}>
                <Command.Item
                  value={connected ? 'Disconnect global tunnel 连接控制' : 'Connect preferred route 连接控制'}
                  onSelect={() => runAndClose(() => void setConnected(!connected))}
                >
                  <span>
                    {connected
                      ? locale === 'en_us'
                        ? 'Disconnect Global Tunnel'
                        : '断开全局连接'
                      : locale === 'en_us'
                        ? 'Connect Preferred Route'
                        : '连接当前首选线路'}
                  </span>
                  <span className="cmd-item-sub">
                    {locale === 'en_us' ? 'Connection' : '连接控制'}
                  </span>
                </Command.Item>
                <Command.Item
                  value={`${aiOpen ? 'Hide' : 'Show'} AI Copilot sidebar`}
                  onSelect={() => runAndClose(() => toggleAiOpen())}
                >
                  <span>
                    {aiOpen
                      ? locale === 'en_us'
                        ? 'Hide AI Copilot Sidebar'
                        : '收起 AI 助手侧栏'
                      : locale === 'en_us'
                        ? 'Open AI Copilot Sidebar'
                        : '展开 AI 助手侧栏'}
                  </span>
                  <span className="cmd-item-sub">{shortcutLabel('I', os)}</span>
                </Command.Item>
                <Command.Item
                  value="Import subscription URL 线路管理"
                  onSelect={() => runAndClose(() => openModal('importSub'))}
                >
                  <span>{locale === 'en_us' ? 'Import Subscription URL' : '导入外部订阅链接'}</span>
                  <span className="cmd-item-sub">
                    {locale === 'en_us' ? 'Routes' : '线路管理'}
                  </span>
                </Command.Item>
                <Command.Item
                  value="Add cloud server SSH 主机管理"
                  onSelect={() => runAndClose(() => openModal('addServer'))}
                >
                  <span>
                    {locale === 'en_us' ? 'Add Cloud Server (SSH)' : '接入新的云端主机 (SSH)'}
                  </span>
                  <span className="cmd-item-sub">
                    {locale === 'en_us' ? 'Servers' : '主机管理'}
                  </span>
                </Command.Item>
                <Command.Item
                  value="Toggle dark light theme 外观"
                  onSelect={() => runAndClose(() => toggleTheme())}
                >
                  <span>{locale === 'en_us' ? 'Toggle Light / Dark Theme' : '切换界面深浅主题'}</span>
                  <span className="cmd-item-sub">
                    {locale === 'en_us' ? 'Appearance' : '外观'}
                  </span>
                </Command.Item>
                <Command.Item
                  value={`${stageExpanded ? 'Restore' : 'Expand'} viewport F`}
                  onSelect={() => runAndClose(() => toggleStageExpanded())}
                >
                  <span>
                    {stageExpanded
                      ? locale === 'en_us'
                        ? 'Restore Viewport Size'
                        : '还原预览窗口大小'
                      : locale === 'en_us'
                        ? 'Expand Full Viewport'
                        : '展开全视口工作台'}
                  </span>
                  <span className="cmd-item-sub">F</span>
                </Command.Item>
              </Command.Group>

              <Command.Group heading={t('cmd.groupRoutes')}>
                {routes.map((r) => (
                  <Command.Item
                    key={r.id}
                    value={`Switch route ${r.name} ${r.city} ${r.protocol}`}
                    onSelect={() =>
                      runAndClose(() => {
                        setActiveView('routes');
                        void selectRoute(r.id);
                      })
                    }
                  >
                    <span>
                      {locale === 'en_us' ? `Switch Route: ${r.name}` : `切换出口: ${r.name}`}
                    </span>
                    <span className="cmd-item-sub">
                      {r.protocol} ({r.latency_ms ?? '--'} ms)
                    </span>
                  </Command.Item>
                ))}
              </Command.Group>

              <Command.Group heading={t('cmd.groupServers')}>
                {servers.map((s) => (
                  <Command.Item
                    key={s.id}
                    value={`SSH terminal ${s.name} ${s.host} ${s.region}`}
                    onSelect={() =>
                      runAndClose(() => {
                        setSelectedServerId(s.id);
                        setAiScope({ type: 'single', server_id: s.id });
                        setActiveView('servers');
                        setServerSubTab('shell');
                      })
                    }
                  >
                    <span>
                      {locale === 'en_us' ? `SSH Shell: ${s.name}` : `SSH 登录终端: ${s.name}`}
                    </span>
                    <span className="cmd-item-sub">
                      {s.username}@{s.host}:{s.port}
                    </span>
                  </Command.Item>
                ))}
              </Command.Group>
            </Command.List>
            <div className="cmd-foot">
              <span>{t('cmd.footSelect')}</span>
              <span>{t('cmd.footRun')}</span>
              <span>{t('cmd.footClose')}</span>
            </div>
          </Command>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
};
