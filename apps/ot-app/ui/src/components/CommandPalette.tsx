import React, { useEffect, useState } from 'react';
import '@/styles/ai-modals.css';
import * as Dialog from '@radix-ui/react-dialog';
import { Command } from 'cmdk';
import { useAppStore } from '@/store/useAppStore';
import { shortcutLabel } from '@/components/Icons';

export const CommandPalette: React.FC = () => {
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
            快捷命令面板
          </Dialog.Title>
          <Command label="快捷命令面板" loop>
            <Command.Input
              className="cmd-palette-input"
              placeholder="输入命令、切换线路或跳转主机终端…"
              spellCheck={false}
              autoComplete="off"
              value={search}
              onValueChange={setSearch}
              autoFocus
            />
            <Command.List className="cmd-list">
              <Command.Empty className="cmd-empty">
                未找到与「{search}」匹配的命令或节点
              </Command.Empty>

              <Command.Group heading="快速操作">
                <Command.Item
                  value={connected ? '断开全局连接 连接控制' : '连接当前首选线路 连接控制'}
                  onSelect={() => runAndClose(() => void setConnected(!connected))}
                >
                  <span>{connected ? '断开全局连接' : '连接当前首选线路'}</span>
                  <span className="cmd-item-sub">连接控制</span>
                </Command.Item>
                <Command.Item
                  value={`${aiOpen ? '收起' : '展开'} AI 助手侧栏`}
                  onSelect={() => runAndClose(() => toggleAiOpen())}
                >
                  <span>{aiOpen ? '收起 AI 助手侧栏' : '展开 AI 助手侧栏'}</span>
                  <span className="cmd-item-sub">{shortcutLabel('I', os)}</span>
                </Command.Item>
                <Command.Item
                  value="导入外部订阅链接 线路管理"
                  onSelect={() => runAndClose(() => openModal('importSub'))}
                >
                  <span>导入外部订阅链接</span>
                  <span className="cmd-item-sub">线路管理</span>
                </Command.Item>
                <Command.Item
                  value="接入新的云端主机 SSH 主机管理"
                  onSelect={() => runAndClose(() => openModal('addServer'))}
                >
                  <span>接入新的云端主机 (SSH)</span>
                  <span className="cmd-item-sub">主机管理</span>
                </Command.Item>
                <Command.Item
                  value="切换界面深浅主题 外观"
                  onSelect={() => runAndClose(() => toggleTheme())}
                >
                  <span>切换界面深浅主题</span>
                  <span className="cmd-item-sub">外观</span>
                </Command.Item>
                <Command.Item
                  value={`${stageExpanded ? '还原预览窗口大小' : '展开全视口工作台'} F`}
                  onSelect={() => runAndClose(() => toggleStageExpanded())}
                >
                  <span>{stageExpanded ? '还原预览窗口大小' : '展开全视口工作台'}</span>
                  <span className="cmd-item-sub">F</span>
                </Command.Item>
              </Command.Group>

              <Command.Group heading="切换出口线路">
                {routes.map((r) => (
                  <Command.Item
                    key={r.id}
                    value={`切换出口 ${r.name} ${r.city} ${r.protocol}`}
                    onSelect={() =>
                      runAndClose(() => {
                        setActiveView('routes');
                        void selectRoute(r.id);
                      })
                    }
                  >
                    <span>切换出口: {r.name}</span>
                    <span className="cmd-item-sub">
                      {r.protocol} ({r.latency_ms ?? '--'} ms)
                    </span>
                  </Command.Item>
                ))}
              </Command.Group>

              <Command.Group heading="云端主机终端">
                {servers.map((s) => (
                  <Command.Item
                    key={s.id}
                    value={`SSH 登录终端 ${s.name} ${s.host} ${s.region}`}
                    onSelect={() =>
                      runAndClose(() => {
                        setSelectedServerId(s.id);
                        setAiScope({ type: 'single', server_id: s.id });
                        setActiveView('servers');
                        setServerSubTab('shell');
                      })
                    }
                  >
                    <span>SSH 登录终端: {s.name}</span>
                    <span className="cmd-item-sub">
                      {s.username}@{s.host}:{s.port}
                    </span>
                  </Command.Item>
                ))}
              </Command.Group>
            </Command.List>
            <div className="cmd-foot">
              <span>↑↓ 选择</span>
              <span>Enter 执行</span>
              <span>Esc 关闭</span>
            </div>
          </Command>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
};
