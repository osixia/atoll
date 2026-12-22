import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { InstallScreen } from '@/components/install-page';
import { TooltipProvider } from '@/components/ui/tooltip';

// Done with the strongest protection, the computer restarts on Osixia
// Atoll and the keys may stay; without, it turns off once they are out.
for (const phase of ['installing', 'done'] as const) {
  for (const strong of [true, false]) for (const fileKey of [true, false]) test(`installation without an organisation, ${phase}, strong=${strong}, separate key=${fileKey}`, async () => {
    const install = {phase, fileKey, organization: null, disks: [], strong, percent: 90};
    const view = render(<TooltipProvider><InstallScreen install={install}/></TooltipProvider>);
    try {
      await act(async () => {});
      const action = phase === 'installing' ? 'Ne retirez pas' : strong ? 'Vous pouvez retirer' : 'Retirez';
      assert.ok(document.body.textContent?.includes(action + (fileKey ? ' les clés USB' : ' la clé USB')));
      if (phase === 'done') assert.ok(document.body.textContent?.includes(strong ? 'L’ordinateur redémarre dans' : 'L’ordinateur s’éteint dans'));
    } finally { view.unmount(); }
  });
}
