import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { InstallScreen, minutesWords } from '@/components/install-page';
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

test('the protected disk an organisation asks for says how far it is and how long is left', async () => {
  const organization = {name: 'Exemple', logo: '', support: '', hours: '', phone: '', email: ''};
  const install = {phase: 'installing' as const, organization, disks: [], strong: true, percent: 0, protectPercent: 34, protectMinutes: 23};
  const view = render(<TooltipProvider><InstallScreen install={install}/></TooltipProvider>);
  try {
    await act(async () => {});
    assert.ok(document.body.textContent?.includes('Protection du disque… 34 %, encore 25 minutes environ'));
    assert.ok(document.body.textContent?.includes('Plus le disque est grand, plus cette étape est longue.'));
  } finally { view.unmount(); }
});

test('the time left is rounded in everyday words', () => {
  for (const [minutes, words] of [[1, 'une minute environ'], [7, '7 minutes environ'], [23, '25 minutes environ'], [58, '1 heure environ'], [71, '1 heure 15 environ'], [120, '2 heures environ']] as const) assert.equal(minutesWords(minutes), words);
});
