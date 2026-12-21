import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { InstallScreen } from '@/components/install-page';
import { TooltipProvider } from '@/components/ui/tooltip';

for (const phase of ['installing', 'done'] as const) {
  for (const fileKey of [true, false]) test(`installation without an organisation, ${phase}, separate key=${fileKey}`, async () => {
    const install = {phase, fileKey, organization: null, disks: [], strong: true, percent: 90};
    const view = render(<TooltipProvider><InstallScreen install={install}/></TooltipProvider>);
    try {
      await act(async () => {});
      const action = phase === 'installing' ? 'Ne retirez pas' : 'Retirez';
      assert.ok(document.body.textContent?.includes(action + (fileKey ? ' les clés USB' : ' la clé USB')));
    } finally { view.unmount(); }
  });
}
