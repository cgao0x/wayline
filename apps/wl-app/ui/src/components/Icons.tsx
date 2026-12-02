export function BrandMark({ size = 24 }: { size?: number }) {
  return (
    <svg
      className="svg-icon brand-mark"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <rect
        x="1.5"
        y="1.5"
        width="21"
        height="21"
        rx="6"
        fill="var(--brand-tile-bg)"
        stroke="var(--brand-tile-border)"
        strokeWidth="1"
      />
      <circle
        cx="12"
        cy="12"
        r="6.1"
        stroke="var(--brand-ring)"
        strokeWidth="2.35"
      />
      <circle cx="12" cy="12" r="2.75" fill="var(--brand-core)" />
    </svg>
  );
}

export function SignalBars({
  latency,
  timedOut = false,
}: {
  latency: number | null;
  timedOut?: boolean;
}) {
  const bars =
    latency === null ? 0 : latency < 250 ? 4 : latency < 350 ? 3 : latency < 500 ? 2 : 1;
  const activeColor =
    latency === null
      ? 'var(--ink-muted)'
      : latency < 250
        ? 'var(--ok)'
        : latency < 350
          ? 'var(--info)'
          : latency < 500
            ? 'var(--warn)'
            : 'var(--err)';
  const inactiveColor =
    latency === null && timedOut
      ? 'rgba(220, 38, 38, 0.25)'
      : 'var(--border-strong)';

  return (
    <svg
      className="svg-icon"
      width="14"
      height="12"
      viewBox="0 0 14 12"
      fill="none"
      aria-hidden="true"
    >
      {[
        { x: 1, y: 8, h: 3, idx: 1 },
        { x: 4.5, y: 6, h: 5, idx: 2 },
        { x: 8, y: 3.5, h: 7.5, idx: 3 },
        { x: 11.5, y: 1, h: 10, idx: 4 },
      ].map((b) => (
        <rect
          key={b.idx}
          x={b.x}
          y={b.y}
          width="2"
          height={b.h}
          rx="0.7"
          fill={b.idx <= bars ? activeColor : inactiveColor}
        />
      ))}
    </svg>
  );
}

export function WinMinIcon() {
  return (
    <svg viewBox="0 0 10 10" width="10" height="10" fill="none" aria-hidden="true">
      <path d="M1.5 5H8.5" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
    </svg>
  );
}

export function WinMaxIcon() {
  return (
    <svg viewBox="0 0 10 10" width="10" height="10" fill="none" aria-hidden="true">
      <rect
        x="1.5"
        y="1.5"
        width="7"
        height="7"
        rx="0.8"
        stroke="currentColor"
        strokeWidth="1.15"
      />
    </svg>
  );
}

export function WinCloseIcon() {
  return (
    <svg viewBox="0 0 10 10" width="10" height="10" fill="none" aria-hidden="true">
      <path
        d="M2 2L8 8M8 2L2 8"
        stroke="currentColor"
        strokeWidth="1.2"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function shortcutLabel(key: string, os: 'macos' | 'windows' | 'linux'): string {
  return os === 'macos' ? `⌘${key}` : `Ctrl+${key}`;
}
