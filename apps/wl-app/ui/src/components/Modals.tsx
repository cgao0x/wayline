import React, { useEffect, useState } from 'react';
import '@/styles/ai-modals.css';
import * as Dialog from '@radix-ui/react-dialog';
import * as Select from '@radix-ui/react-select';
import { Check, ChevronDown, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { useI18n } from '@/i18n';
import type { HostKeyChallenge } from '@/types/ipc';
import { AppErrorException, formatAppError } from '@/types/ipc';

const PROTOCOLS = ['VLESS Reality', 'Hysteria2', 'Trojan TLS', 'AnyTLS'] as const;

export const Modals: React.FC = () => {
  const { t, locale } = useI18n();
  const activeModal = useAppStore((s) => s.activeModal);
  const editingServer = useAppStore((s) => s.editingServer);
  const deletingServer = useAppStore((s) => s.deletingServer);
  const closeModal = useAppStore((s) => s.closeModal);
  const importSubscription = useAppStore((s) => s.importSubscription);
  const verifyHostKey = useAppStore((s) => s.verifyHostKey);
  const addServer = useAppStore((s) => s.addServer);
  const updateServer = useAppStore((s) => s.updateServer);
  const removeServer = useAppStore((s) => s.removeServer);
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
  const [keyPassphrase, setKeyPassphrase] = useState('');
  const [challenge, setChallenge] = useState<HostKeyChallenge | null>(null);
  const [mismatchConfirmed, setMismatchConfirmed] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [addingHost, setAddingHost] = useState(false);

  // Edit Server State
  const [editName, setEditName] = useState('');
  const [editRegion, setEditRegion] = useState('');
  const [editSpec, setEditSpec] = useState('');
  const [editHost, setEditHost] = useState('');
  const [editPort, setEditPort] = useState('22');
  const [editUser, setEditUser] = useState('root');
  const [editError, setEditError] = useState<string | null>(null);
  const [savingEdit, setSavingEdit] = useState(false);
  const [deletingHost, setDeletingHost] = useState(false);

  useEffect(() => {
    if (activeModal === 'addServer') {
      setStep('form');
      setChallenge(null);
      setMismatchConfirmed(false);
      setVerifying(false);
      setAddingHost(false);
      setSecretMaterial('');
      setKeyPassphrase('');
    } else if (activeModal === 'importSub') {
      setSubSubmitting(false);
    } else if (activeModal === 'editServer' && editingServer) {
      setEditName(editingServer.name);
      setEditRegion(editingServer.region);
      setEditSpec(editingServer.spec);
      setEditHost(editingServer.host);
      setEditPort(String(editingServer.port));
      setEditUser(editingServer.username);
      setEditError(null);
      setSavingEdit(false);
    } else if (activeModal === 'deleteServer') {
      setDeletingHost(false);
    }
  }, [activeModal, editingServer]);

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
    setMismatchConfirmed(false);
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
    if (challenge.mismatch && !mismatchConfirmed) return;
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
        passphrase:
          authKind === 'managed_ed25519' && keyPassphrase.trim()
            ? keyPassphrase
            : null,
      });
      setHostName('');
      setHostAddr('');
      setHostRegion('');
      setHostSpec('');
      setSecretMaterial('');
      setKeyPassphrase('');
      setAiScope({ type: 'single', server_id: srv.id });
      closeModal();
      setActiveView('servers');
    } catch {
      // toast handled by store
    } finally {
      setAddingHost(false);
    }
  };

  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingServer || savingEdit) return;
    setEditError(null);
    const portNum = Number.parseInt(editPort, 10);
    if (!editName.trim() || !editHost.trim() || Number.isNaN(portNum) || portNum < 1 || portNum > 65535) {
      const msg = '请填写有效的主机别名、地址与端口 (1-65535)';
      setEditError(msg);
      pushToast(msg, 'warn');
      return;
    }
    setSavingEdit(true);
    try {
      await updateServer({
        server_id: editingServer.id,
        name: editName.trim(),
        region: editRegion.trim() || editingServer.region,
        spec: editSpec.trim() || editingServer.spec,
        host: editHost.trim(),
        port: portNum,
        username: editUser.trim() || 'root',
      });
      closeModal();
    } catch (err) {
      const msg =
        err instanceof AppErrorException
          ? formatAppError(err.appError)
          : err instanceof Error
            ? err.message
            : String(err);
      setEditError(msg);
    } finally {
      setSavingEdit(false);
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deletingServer || deletingHost) return;
    setDeletingHost(true);
    try {
      await removeServer(deletingServer.id);
      closeModal();
    } finally {
      setDeletingHost(false);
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
              <Dialog.Title className="modal-title">
                {t('modal.importTitle')}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button className="icon-close-btn" type="button" aria-label={t('modal.close')}>
                  <X size={15} aria-hidden="true" />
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
                    autoComplete="off"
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
                    className="field-input field-textarea mono"
                    rows={4}
                    spellCheck={false}
                    autoComplete="off"
                    value={subUrl}
                    onChange={(e) => setSubUrl(e.target.value)}
                    placeholder="支持 https://… 订阅链接，或直接粘贴 vless:// / vmess:// / trojan:// / ss:// / hy2://（每行一条）或 Clash YAML"
                    required
                  />
                </div>
                <div>
                  <label className="field-label" htmlFor="subProtoTrigger">
                    优先传输协议
                  </label>
                  <Select.Root value={subProto} onValueChange={setSubProto}>
                    <Select.Trigger id="subProtoTrigger" className="radix-select-trigger field-trigger">
                      <Select.Value />
                      <Select.Icon>
                        <ChevronDown size={13} aria-hidden="true" />
                      </Select.Icon>
                    </Select.Trigger>
                    <Select.Portal>
                      <Select.Content className="radix-select-content" position="popper" sideOffset={4}>
                        <Select.Viewport className="radix-select-viewport">
                          {PROTOCOLS.map((p) => (
                            <Select.Item key={p} value={p} className="radix-select-item">
                              <Select.ItemText>{p}</Select.ItemText>
                              <Select.ItemIndicator className="radix-select-item-indicator">
                                <Check size={12} aria-hidden="true" />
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
                    {t('modal.cancel')}
                  </button>
                </Dialog.Close>
                <button className="btn btn-primary" type="submit" disabled={subSubmitting}>
                  {subSubmitting
                    ? locale === 'en_us'
                      ? 'Parsing…'
                      : '解析中…'
                    : t('modal.importBtn')}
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
              <Dialog.Title className="modal-title">
                {step === 'form'
                  ? t('modal.addServerTitle')
                  : t('modal.verifyTofuTitle')}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button className="icon-close-btn" type="button" aria-label={t('modal.close')}>
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>

            {step === 'form' ? (
              <form onSubmit={handleVerifyStep}>
                <div className="modal-body">
                  <div className="modal-grid-row-alias">
                    <div>
                      <label className="field-label" htmlFor="hostNameInput">
                        主机别名
                      </label>
                      <input
                        id="hostNameInput"
                        className="field-input"
                        spellCheck={false}
                        autoComplete="off"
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
                        autoComplete="off"
                        value={hostRegion}
                        onChange={(e) => setHostRegion(e.target.value)}
                        placeholder="香港"
                      />
                    </div>
                  </div>
                  <div className="modal-grid-row-endpoint">
                    <div>
                      <label className="field-label" htmlFor="hostIpInput">
                        公网 IP / 域名
                      </label>
                      <input
                        id="hostIpInput"
                        className="field-input mono"
                        spellCheck={false}
                        autoComplete="off"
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
                        inputMode="numeric"
                        spellCheck={false}
                        autoComplete="off"
                        value={hostPort}
                        onChange={(e) => setHostPort(e.target.value)}
                        required
                      />
                    </div>
                  </div>
                  <div className="modal-grid-row-auth">
                    <div>
                      <label className="field-label" htmlFor="hostUserInput">
                        登录用户
                      </label>
                      <input
                        id="hostUserInput"
                        className="field-input mono"
                        spellCheck={false}
                        autoComplete="off"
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
                        autoComplete="off"
                        value={hostSpec}
                        onChange={(e) => setHostSpec(e.target.value)}
                        placeholder="2 vCPU / 4 GB"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="field-label" htmlFor="sshAuthKindTrigger">
                      SSH 鉴权方式
                    </label>
                    <Select.Root
                      value={authKind}
                      onValueChange={(v) =>
                        setAuthKind(v as 'password' | 'managed_ed25519' | 'ssh_agent')
                      }
                    >
                      <Select.Trigger id="sshAuthKindTrigger" className="radix-select-trigger field-trigger">
                        <Select.Value />
                        <Select.Icon>
                          <ChevronDown size={13} aria-hidden="true" />
                        </Select.Icon>
                      </Select.Trigger>
                      <Select.Portal>
                        <Select.Content className="radix-select-content" position="popper" sideOffset={4}>
                          <Select.Viewport className="radix-select-viewport">
                            <Select.Item value="password" className="radix-select-item">
                              <Select.ItemText>SSH 密码认证（存入系统钥匙串）</Select.ItemText>
                              <Select.ItemIndicator className="radix-select-item-indicator">
                                <Check size={12} aria-hidden="true" />
                              </Select.ItemIndicator>
                            </Select.Item>
                            <Select.Item value="managed_ed25519" className="radix-select-item">
                              <Select.ItemText>私钥内容 / 本地私钥路径（Ed25519/RSA）</Select.ItemText>
                              <Select.ItemIndicator className="radix-select-item-indicator">
                                <Check size={12} aria-hidden="true" />
                              </Select.ItemIndicator>
                            </Select.Item>
                            <Select.Item value="ssh_agent" className="radix-select-item">
                              <Select.ItemText>本地 SSH Agent（仅 macOS/Linux）</Select.ItemText>
                              <Select.ItemIndicator className="radix-select-item-indicator">
                                <Check size={12} aria-hidden="true" />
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
                        spellCheck={false}
                        autoComplete="off"
                        value={secretMaterial}
                        onChange={(e) => setSecretMaterial(e.target.value)}
                        placeholder="输入服务器密码（仅加密保存至 OS Keyring）"
                        required
                      />
                    </div>
                  )}
                  {authKind === 'managed_ed25519' && (
                    <>
                      <div>
                        <label className="field-label" htmlFor="sshSecretKeyInput">
                          私钥 PEM 内容或本地路径（如 ~/.ssh/id_ed25519）
                        </label>
                        <textarea
                          id="sshSecretKeyInput"
                          rows={3}
                          className="field-input field-textarea compact mono"
                          spellCheck={false}
                          autoComplete="off"
                          value={secretMaterial}
                          onChange={(e) => setSecretMaterial(e.target.value)}
                          placeholder="-----BEGIN OPENSSH PRIVATE KEY----- 或 ~/.ssh/id_ed25519"
                          required
                        />
                      </div>
                      <div>
                        <label className="field-label" htmlFor="sshKeyPassphraseInput">
                          私钥口令（Passphrase，无加密请留空）
                        </label>
                        <input
                          id="sshKeyPassphraseInput"
                          type="password"
                          className="field-input mono"
                          spellCheck={false}
                          autoComplete="off"
                          value={keyPassphrase}
                          onChange={(e) => setKeyPassphrase(e.target.value)}
                          placeholder="若私钥未设置口令保护请留空"
                        />
                      </div>
                    </>
                  )}
                </div>
                <div className="modal-foot">
                  <Dialog.Close asChild>
                    <button className="btn btn-ghost" type="button">
                      取消
                    </button>
                  </Dialog.Close>
                  <button className="btn btn-primary" type="submit" disabled={verifying}>
                    {verifying ? '握手中…' : '验证主机指纹 (TOFU)'}
                  </button>
                </div>
              </form>
            ) : (
              <div>
                <div className="modal-body">
                  {challenge?.mismatch ? (
                    <>
                      <div className="tofu-warn-banner">
                        <div className="tofu-warn-title">
                          <ShieldAlert size={14} aria-hidden="true" />
                          <span>警告：主机公钥指纹与 known_hosts 记录不匹配</span>
                        </div>
                        <div>
                          原指纹：{challenge.previous_fingerprint}
                        </div>
                      </div>
                      <label className="tofu-confirm-check">
                        <input
                          type="checkbox"
                          checked={mismatchConfirmed}
                          onChange={(e) => setMismatchConfirmed(e.target.checked)}
                        />
                        <span>我确认已知晓指纹变化风险，仍强制信任并覆盖</span>
                      </label>
                    </>
                  ) : (
                    <div className="tofu-verify-lead">
                      <ShieldCheck size={16} className="tofu-verify-icon" aria-hidden="true" />
                      <span>
                        已从 <strong>{challenge?.host}:{challenge?.port}</strong> 拉取服务端公钥，请核对 SHA-256 指纹后确认信任：
                      </span>
                    </div>
                  )}

                  <div>
                    <div className="field-label">算法与目标</div>
                    <div className="mono tofu-target-meta">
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
                    onClick={() => {
                      setMismatchConfirmed(false);
                      setStep('form');
                    }}
                    disabled={addingHost}
                  >
                    返回修改
                  </button>
                  <button
                    className="btn btn-primary"
                    type="button"
                    onClick={() => void handleConfirmTrust()}
                    disabled={addingHost || (Boolean(challenge?.mismatch) && !mismatchConfirmed)}
                  >
                    {addingHost ? '正在接入…' : '信任指纹并接入主机'}
                  </button>
                </div>
              </div>
            )}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      {/* Edit Server Modal */}
      <Dialog.Root
        open={activeModal === 'editServer'}
        onOpenChange={(open) => {
          if (!open) closeModal();
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="radix-dialog-overlay" />
          <Dialog.Content className="radix-dialog-content" aria-describedby={undefined}>
            <div className="modal-head">
              <Dialog.Title className="modal-title">
                {t('modal.editServerTitle')}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button className="icon-close-btn" type="button" aria-label={t('modal.close')}>
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            <form onSubmit={handleEditSubmit} noValidate>
              <div className="modal-body">
                {editError && (
                  <div className="tofu-warn-banner" role="alert">
                    {editError}
                  </div>
                )}
                <div className="modal-grid-row-alias">
                  <div>
                    <label className="field-label" htmlFor="editHostName">
                      主机别名
                    </label>
                    <input
                      id="editHostName"
                      className="field-input"
                      spellCheck={false}
                      autoComplete="off"
                      value={editName}
                      onChange={(e) => setEditName(e.target.value)}
                      required
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="editHostRegion">
                      所在区域
                    </label>
                    <input
                      id="editHostRegion"
                      className="field-input"
                      autoComplete="off"
                      value={editRegion}
                      onChange={(e) => setEditRegion(e.target.value)}
                    />
                  </div>
                </div>
                <div className="modal-grid-row-endpoint">
                  <div>
                    <label className="field-label" htmlFor="editHostAddr">
                      公网 IP / 域名
                    </label>
                    <input
                      id="editHostAddr"
                      className="field-input mono"
                      spellCheck={false}
                      autoComplete="off"
                      value={editHost}
                      onChange={(e) => setEditHost(e.target.value)}
                      required
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="editHostPort">
                      SSH 端口
                    </label>
                    <input
                      id="editHostPort"
                      className="field-input mono"
                      inputMode="numeric"
                      spellCheck={false}
                      autoComplete="off"
                      value={editPort}
                      onChange={(e) => setEditPort(e.target.value)}
                      required
                    />
                  </div>
                </div>
                <div className="modal-grid-row-auth">
                  <div>
                    <label className="field-label" htmlFor="editHostUser">
                      登录用户
                    </label>
                    <input
                      id="editHostUser"
                      className="field-input mono"
                      spellCheck={false}
                      autoComplete="off"
                      value={editUser}
                      onChange={(e) => setEditUser(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="editHostSpec">
                      配置规格
                    </label>
                    <input
                      id="editHostSpec"
                      className="field-input"
                      autoComplete="off"
                      value={editSpec}
                      onChange={(e) => setEditSpec(e.target.value)}
                    />
                  </div>
                </div>
              </div>
              <div className="modal-foot">
                <Dialog.Close asChild>
                  <button className="btn btn-ghost" type="button" disabled={savingEdit}>
                    取消
                  </button>
                </Dialog.Close>
                <button className="btn btn-primary" type="submit" disabled={savingEdit}>
                  {savingEdit ? '保存中…' : '保存修改'}
                </button>
              </div>
            </form>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      {/* Delete Server Confirm Modal */}
      <Dialog.Root
        open={activeModal === 'deleteServer'}
        onOpenChange={(open) => {
          if (!open) closeModal();
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="radix-dialog-overlay" />
          <Dialog.Content className="radix-dialog-content" aria-describedby={undefined}>
            <div className="modal-head">
              <Dialog.Title className="modal-title">
                {t('modal.deleteServerTitle')}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button className="icon-close-btn" type="button" aria-label={t('modal.close')}>
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            <div className="modal-body">
              <div className="tofu-warn-banner">
                {locale === 'en_us' ? (
                  <>
                    Remove host <strong>{deletingServer?.name}</strong> ({deletingServer?.host}:{deletingServer?.port})?
                    This will also clean up saved SSH credentials from OS keyring and linked custom routes.
                  </>
                ) : (
                  <>
                    确定要移除主机 <strong>{deletingServer?.name}</strong> ({deletingServer?.host}:{deletingServer?.port}) 吗？
                    该操作将同步清理系统钥匙串中保存的 SSH 凭据及关联的自建路由记录。
                  </>
                )}
              </div>
            </div>
            <div className="modal-foot">
              <Dialog.Close asChild>
                <button className="btn btn-ghost" type="button" disabled={deletingHost}>
                  {t('modal.cancel')}
                </button>
              </Dialog.Close>
              <button
                className="btn btn-danger-solid"
                type="button"
                disabled={deletingHost}
                onClick={() => void handleDeleteConfirm()}
              >
                {deletingHost
                  ? locale === 'en_us'
                    ? 'Removing…'
                    : '移除中…'
                  : locale === 'en_us'
                    ? 'Delete Server'
                    : '确认删除主机'}
              </button>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  );
};
