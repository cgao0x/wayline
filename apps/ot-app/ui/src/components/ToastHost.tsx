import React from 'react';
import { AlertCircle, AlertTriangle, Check, Sparkles } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';

export const ToastHost: React.FC = () => {
  const toasts = useAppStore((s) => s.toasts);
  const visibleToasts = toasts.slice(-2);

  if (visibleToasts.length === 0) return null;

  return (
    <div className="toast-host" aria-live="polite">
      {visibleToasts.map((t) => {
        const Icon =
          t.tone === 'ok'
            ? Check
            : t.tone === 'warn'
              ? AlertTriangle
              : t.tone === 'err'
                ? AlertCircle
                : Sparkles;
        return (
          <div key={t.id} className={`toast-msg toast-${t.tone}`}>
            <Icon size={14} className="svg-icon" />
            <span>{t.text}</span>
          </div>
        );
      })}
    </div>
  );
};
