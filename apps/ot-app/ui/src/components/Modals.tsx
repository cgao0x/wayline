import React, { useEffect, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Select from '@radix-ui/react-select';
import { Check, ChevronDown, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import type { HostKeyChallenge } from '@/types/ipc';

const PROTOCOLS = ['VLESS Reality', 'Hysteria2', 'Trojan TLS', 'AnyTLS'] as const;

export const Modals: React.FC = () => {
  const activeModal = useAppStore((s) => s.activeModal);
  const closeModal = useAppStore((s) => s.closeModal);
  const importSubscription = useAppStore((s) => s.importSubscription);
  const verifyHostKey = useAppStore((s) => s.verifyHostKey);
  const addServer = useAppStore((s) => s.addServer);
  const setActiveView = useAppStore((s) => s.setActiveView);
  const setAiScope = useAppStore((s) => s.setAiScope);
  const pushToast = useAppStore((s) => s.pushToast);

  // Import Subscription / Nodes Form State
  const [subName, setSubName] = useState('');
  const [subUrl, setSubUrl] = useState('');
  const [subProto, setSubProto] = useState<string>('VLESS Reality');
  const [subSubmitting, setSubSubmitting] = useState(false);

  // Add Server 2-Step TOFU State
  const [step, setStep] = useState<'form' | 'verify'>('form');
  const [hostName, setHostName] = useState('');
  const [hostAddr, setHostAddr] = useState('');
  const [hostPort, setHostPort] = useState('22');
  const [hostUser, setHostUser] = useState('root');
  const [hostRegion, setHostRegion] = useState('');
  const [hostSpec, setHostSpec] = useState('');
  const [authKind, setAuthKind] = useState<'password' | 'managed_ed25519' | 'ssh_agent'>('password');
  const [secretMaterial, setSecretMaterial] = useState('');
  const [challenge, setChallenge] = useState<HostKeyChallenge | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [addingHost, setAddingHost] = useState(false);

  useEffect(() => {
    if (activeModal === 'addServer') {
      setStep('form');
      setChallenge(null);
      setVerifying(false);
      setAddingHost(false);
      setSecretMaterial('');
    } else if (activeModal === 'importSub') {
      setSubSubmitting(false);
    }
  }, [activeModal]);

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (subSubmitting) return;
    setSubSubmitting(true);
    try {
      await importSubscription(subName, subUrl, subProto);
      setSubName('');
      setSubUrl('');
      closeModal();
      setActiveView('routes');
    } catch {
      // toast already handled by store
    } finally {
      setSubSubmitting(false);
    }
  };

  const handleVerifyStep = async (e: React.FormEvent) => {
    e.preventDefault();
    if (verifying) return;
    const portNum = Number.parseInt(hostPort, 10);
    if (!hostName.trim() || !hostAddr.trim() || Number.isNaN(portNum)) {
      pushToast('请填写完整的主机别名、IP/域名与端口', 'warn');
      return;
    }
    if (authKind !== 'ssh_agent' && !secretMaterial.trim()) {
      pushToast(
        authKind === 'password' ? '请填写 SSH 登录密码' : '请粘贴 SSH 私钥内容或本地私钥文件路径',
        'warn'
      );
      return;
    }
    setVerifying(true);
    try {
      const res = await verifyHostKey(hostAddr.trim(), portNum);
      setChallenge(res);
      setStep('verify');
    } catch {
      // toast handled by store
    } finally {
      setVerifying(false);
    }
  };

  const handleConfirmTrust = async () => {
    if (!challenge || addingHost) return;
    setAddingHost(true);
    try {
      const portNum = Number.parseInt(hostPort, 10) || 22;
      const srv = await addServer({
        name: hostName.trim(),
        host: hostAddr.trim(),
        port: portNum,
        username: hostUser.trim() || 'root',
        region: hostRegion.trim() || '节点',
        spec: hostSpec.trim() || 'Linux SSH',
        auth:
          authKind === 'ssh_agent'
            ? 'ssh_agent'
            : authKind === 'password'
              ? { password: { key_ref_id: '' } }
              : { managed_ed25519: { key_ref_id: '' } },
        trusted_fp: challenge.sha256_fingerprint,
        algorithm: challenge.algorithm,
        secret_material: authKind === 'ssh_agent' ? null : secretMaterial,
      });
      setHostName('');
      setHostAddr('');
      setHostRegion('');
      setHostSpec('');
      setSecretMaterial('');
      setAiScope({ type: 'single', server_id: srv.id });
      closeModal();
      setActiveView('servers');
    } catch {
      // toast handled by store
    } finally {
      setAddingHost(false);
    }
  };

  return (
    <>
      {/* Import Subscription / Node Modal */}
      <Dialog.Root
        open={activeModal === 'importSub'}
        onOpenChange={(open) => {
          if (!open) closeModal();
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="radix-dialog-overlay" />
          <Dialog.Content className="radix-dialog-content" aria-describedby={undefined}>
            <div className="modal-head">
              <Dialog.Title style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>
                导入订阅链接或节点 URI
              </Dialog.Title>
              <Dialog.Close asChild>
                <button className="icon-close-btn" type="button" aria-label="关闭">
                  <X size={15} />
                </button>
              </Dialog.Close>
            </div>
            <form onSubmit={handleImportSubmit}>
              <div className="modal-body">
                <div>
                  <label className="field-label" htmlFor="subNameInput">
                    线路集名称
                  </label>
                  <input
                    id="subNameInput"
                    className="field-input"
                    value={subName}
                    onChange={(e) => setSubName(e.target.value)}
                    placeholder="例如：我的机场订阅 / 自建节点"
                    required
                  />
                </div>
                <div>
                  <label className="field-label" htmlFor="subUrlInput">
                    订阅地址 (http/https) 或直接粘贴节点链接 / Clash YAML
                  </label>
                  <textarea
                    id="subUrlInput"
                    className="field-input mono"
                    rows={3}
                    style={{ resize: 'vertical', paddingTop: 8, paddingBottom: 8 }}
                    value={subUrl}
                    onChange={(e) => setSubUrl(e.target.value)}
                    placeholder="支持 https://... 订阅链接，或直接粘贴 vless:// / vmess:// / trojan:// / ss:// / hy2://（每行一条）"
                    required
                  />
                </div>
                <div>
                  <label className="field-label">优先传输协议</label>
                  <Select.Root value={subProto} onValueChange={setSubProto}>
                    <Select.Trigger className="radix-select-trigger field-trigger">
                      <Select.Value />
                      <Select.Icon>
                        <ChevronDown size={13} />
                      </Select.Icon>
                    </Select.Trigger>
                    <Select.Portal>
                      <Select.Content className="radix-select-content" position="popper" sideOffset={4}>
                        <Select.Viewport className="radix-select-viewport">
                          {PROTOCOLS.map((p) => (
                            <Select.Item key={p} value={p} className="radix-select-item">
                              <Select.ItemText>{p}</Select.ItemText>
                              <Select.ItemIndicator className="radix-select-item-indicator">
                                <Check size={12} />
                              </Select.ItemIndicator>
                            </Select.Item>
                          ))}
                        </Select.Viewport>
                      </Select.Content>
                    </Select.Portal>
                  </Select.Root>
                </div>
              </div>
              <div className="modal-foot">
                <Dialog.Close asChild>
                  <button className="btn btn-ghost" type="button">
                    取消
                  </button>
                </Dialog.Close>
                <button className="btn btn-primary" type="submit" disabled={subSubmitting}>
                  {subSubmitting ? '解析中...' : '解析并导入'}
                </button>
              </div>
            </form>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      {/* Add Server Modal (2-Step TOFU Verification) */}
      <Dialog.Root
        open={activeModal === 'addServer'}
        onOpenChange={(open) => {
          if (!open) closeModal();
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="radix-dialog-overlay" />
          <Dialog.Content className="radix-dialog-content" aria-describedby={undefined}>
            <div className="modal-head">
              <Dialog.Title style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>
                {step === 'form'
                  ? '接入云端主机 (SSH TOFU 预检)'
                  : '确认 SSH 主机公钥指纹 (TOFU)'}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button className="icon-close-btn" type="button" aria-label="关闭">
                  <X size={15} />
                </button>
              </Dialog.Close>
            </div>

            {step === 'form' ? (
              <form onSubmit={handleVerifyStep}>
                <div className="modal-body">
                  <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 0.7fr', gap: 10 }}>
                    <div>
                      <label className="field-label" htmlFor="hostNameInput">
                        主机别名
                      </label>
                      <input
                        id="hostNameInput"
                        className="field-input"
                        value={hostName}
                        onChange={(e) => setHostName(e.target.value)}
                        placeholder="HK-BGP-Relay"
                        required
                      />
                    </div>
                    <div>
                      <label className="field-label" htmlFor="hostRegionInput">
                        所在区域
                      </label>
                      <input
                        id="hostRegionInput"
                        className="field-input"
                        value={hostRegion}
                        onChange={(e) => setHostRegion(e.target.value)}
                        placeholder="香港"
                      />
                    </div>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 0.5fr', gap: 10 }}>
                    <div>
                      <label className="field-label" htmlFor="hostIpInput">
                        公网 IP / 域名
                      </label>
                      <input
                        id="hostIpInput"
                        className="field-input mono"
                        value={hostAddr}
                        onChange={(e) => setHostAddr(e.target.value)}
                        placeholder="203.0.113.88"
                        required
                      />
                    </div>
                    <div>
                      <label className="field-label" htmlFor="hostPortInput">
                        SSH 端口
                      </label>
                      <input
                        id="hostPortInput"
                        className="field-input mono"
                        value={hostPort}
                        onChange={(e) => setHostPort(e.target.value)}
                        required
                      />
                    </div>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '0.8fr 1.2fr', gap: 10 }}>
                    <div>
                      <label className="field-label" htmlFor="hostUserInput">
                        登录用户
                      </label>
                      <input
                        id="hostUserInput"
                        className="field-input mono"
                        value={hostUser}
                        onChange={(e) => setHostUser(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="field-label" htmlFor="hostSpecInput">
                        配置规格
                      </label>
                      <input
                        id="hostSpecInput"
                        className="field-input"
                        value={hostSpec}
                        onChange={(e) => setHostSpec(e.target.value)}
                        placeholder="2 vCPU / 4 GB"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="field-label">SSH 鉴权方式</label>
                    <Select.Root
                      value={authKind}
                      onValueChange={(v) =>
                        setAuthKind(v as 'password' | 'managed_ed25519' | 'ssh_agent')
                      }
                    >
                      <Select.Trigger className="radix-select-trigger field-trigger">
                        <Select.Value />
                        <Select.Icon>
                          <ChevronDown size={13} />
                        </Select.Icon>
                      </Select.Trigger>
                      <Select.Portal>
                        <Select.Content className="radix-select-content" position="popper" sideOffset={4}>
                          <Select.Viewport className="radix-select-viewport">
                            <Select.Item value="password" className="radix-select-item">
                              <Select.ItemText>SSH 密码认证（存入系统钥匙串）</Select.ItemText>
                              <Select.ItemIndicator className="radix-select-item-indicator">
                                <Check size={12} />
                              </Select.ItemIndicator>
                            </Select.Item>
                            <Select.Item value="managed_ed25519" className="radix-select-item">
                              <Select.ItemText>私钥内容 / 本地私钥路径（Ed25519/RSA）</Select.ItemText>
                              <Select.ItemIndicator className="radix-select-item-indicator">
                                <Check size={12} />
                              </Select.ItemIndicator>
                            </Select.Item>
                            <Select.Item value="ssh_agent" className="radix-select-item">
                              <Select.ItemText>本地 SSH Agent（仅 macOS/Linux）</Select.ItemText>
                              <Select.ItemIndicator className="radix-select-item-indicator">
                                <Check size={12} />
                              </Select.ItemIndicator>
                            </Select.Item>
                          </Select.Viewport>
                        </Select.Content>
                      </Select.Portal>
                    </Select.Root>
                  </div>
                  {authKind === 'password' && (
                    <div>
                      <label className="field-label" htmlFor="sshSecretPwInput">
                        SSH 登录密码
                      </label>
                      <input
                        id="sshSecretPwInput"
                        type="password"
                        className="field-input mono"
                        value={secretMaterial}
                        onChange={(e) => setSecretMaterial(e.target.value)}
                        placeholder="输入服务器密码（仅加密保存至 OS Keyring）"
                        required
                      />
                    </div>
                  )}
                  {authKind === 'managed_ed25519' && (
                    <div>
                      <label className="field-label" htmlFor="sshSecretKeyInput">
                        私钥 PEM 内容或本地路径（如 ~/.ssh/id_ed25519）
                      </label>
                      <textarea
                        id="sshSecretKeyInput"
                        rows={3}
                        className="field-input mono"
                        style={{ resize: 'vertical', paddingTop: 8, paddingBottom: 8 }}
                        value={secretMaterial}
                        onChange={(e) => setSecretMaterial(e.target.value)}
                        placeholder="-----BEGIN OPENSSH PRIVATE KEY----- 或 ~/.ssh/id_ed25519"
                        required
                      />
                    </div>
                  )}
                </div>
                <div className="modal-foot">
                  <Dialog.Close asChild>
                    <button className="btn btn-ghost" type="button">
                      取消
                    </button>
                  </Dialog.Close>
                  <button className="btn btn-primary" type="submit" disabled={verifying}>
                    {verifying ? '握手中...' : '验证主机指纹 (TOFU)'}
                  </button>
                </div>
              </form>
            ) : (
              <div>
                <div className="modal-body">
                  {challenge?.mismatch ? (
                    <div className="tofu-warn-banner">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600, marginBottom: 4 }}>
                        <ShieldAlert size={14} />
                        <span>警告：主机公钥指纹与 known_hosts 记录不匹配</span>
                      </div>
                      <div>
                        原指纹：{challenge.previous_fingerprint}
                      </div>
                    </div>
                  ) : (
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 8,
                        fontSize: 12.5,
                        color: 'var(--ink-secondary)',
                      }}
                    >
                      <ShieldCheck size={16} style={{ color: 'var(--ok)', flexShrink: 0 }} />
                      <span>
                        已从 <strong>{challenge?.host}:{challenge?.port}</strong> 拉取服务端公钥，请核对 SHA-256 指纹后确认信任：
                      </span>
                    </div>
                  )}

                  <div>
                    <div className="field-label">算法与目标</div>
                    <div className="mono" style={{ fontSize: 12, color: 'var(--ink-primary)' }}>
                      {challenge?.algorithm} · {hostUser}@{challenge?.host}:{challenge?.port}
                    </div>
                  </div>

                  <div>
                    <div className="field-label">SHA-256 主机密钥指纹</div>
                    <div className="tofu-fp-box">{challenge?.sha256_fingerprint}</div>
                  </div>
                </div>
                <div className="modal-foot">
                  <button
                    className="btn btn-ghost"
                    type="button"
                    onClick={() => setStep('form')}
                    disabled={addingHost}
                  >
                    返回修改
                  </button>
                  <button
                    className="btn btn-primary"
                    type="button"
                    onClick={() => void handleConfirmTrust()}
                    disabled={addingHost}
                  >
                    {addingHost ? '正在接入...' : '信任指纹并接入主机'}
                  </button>
                </div>
              </div>
            )}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  );
};
