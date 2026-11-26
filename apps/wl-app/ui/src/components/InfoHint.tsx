import React from 'react';
import * as Tooltip from '@radix-ui/react-tooltip';
import { Info } from 'lucide-react';

interface InfoHintProps {
  text: string;
  side?: 'top' | 'right' | 'bottom' | 'left';
}

export const InfoHint: React.FC<InfoHintProps> = ({ text, side = 'top' }) => (
  <Tooltip.Root>
    <Tooltip.Trigger asChild>
      <button
        type="button"
        className="info-hint-trigger"
        aria-label={text}
      >
        <Info size={13} strokeWidth={1.5} aria-hidden="true" />
      </button>
    </Tooltip.Trigger>
    <Tooltip.Portal>
      <Tooltip.Content
        className="radix-tooltip-content"
        side={side}
        sideOffset={6}
      >
        {text}
        <Tooltip.Arrow className="radix-tooltip-arrow" />
      </Tooltip.Content>
    </Tooltip.Portal>
  </Tooltip.Root>
);
