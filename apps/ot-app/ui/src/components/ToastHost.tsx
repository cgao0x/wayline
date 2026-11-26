import React from 'react';
import { AlertCircle, AlertTriangle, Check, Info, X } from 'lucide-react';
import { type ToastScope, useAppStore } from '@/store/useAppStore';

export const ToastHost: React.FC<{ scope?: ToastScope }> = ({ scope = 'main' }) => {
  const toasts = useAppStore((s) => s.toasts);
  const dismissToast = useAppStore((s) => s.dismissToast);
  const maxVisible = scope === 'main' ? -1 : -2;
  const visibleToasts = toasts.filter((t) => t.scope === scope).slice(maxVisible);

  if (visibleToasts.length === 0) return null;

  return (
    <div
      className={`toast-host toast-host-${scope}`}
      data-testid={`toast-host-${scope}`}
      aria-live="polite"
    >
      {visibleToasts.map((t) => {
        const Icon =
          t.tone === 'ok'
            ? Check
            : t.tone === 'warn'
              ? AlertTriangle
              : t.tone === 'err'
                ? AlertCircle
                : Info;
        return (
          <div key={t.id} className={`toast-msg toast-${t.tone}`}>
            <span className="toast-icon-badge" aria-hidden="true">
              <Icon size={14} strokeWidth={1.5} className="svg-icon" />
            </span>
            <span className="toast-text">{t.text}</span>
            <button
              type="button"
              className="toast-dismiss"
              aria-label="关闭通知"
              onClick={() => dismissToast(t.id)}
            >
              <X size={12} aria-hidden="true" />
            </button>
          </div>
        );
      })}
    </div>
  );
};
