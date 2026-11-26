import React from 'react';
import { createRoot } from 'react-dom/client';
import * as Tooltip from '@radix-ui/react-tooltip';
import '@/styles/global.css';
import { App } from '@/App';

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('Root element #root not found');
}

createRoot(rootEl).render(
  <React.StrictMode>
    <Tooltip.Provider delayDuration={160}>
      <App />
    </Tooltip.Provider>
  </React.StrictMode>
);
