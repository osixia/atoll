import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { InstallScreen, minutesWords, type InstallView } from '@/components/install-page';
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

// With an organisation file, the computer without the strongest protection
// says so while it is installed and at the end, asking nothing; the
// protected disk only when the organisation asks for it.
const title = 'Cet ordinateur ne permet pas la protection la plus forte';
const asks = 'Votre organisation demande un disque protégé contre les modifications : celui-ci ne l’est pas.';
const lagoon = {name: 'Exemple', logo: '', support: '', hours: '', phone: '', email: ''};
async function shown(install: Partial<InstallView>) {
  const view = render(<TooltipProvider><InstallScreen install={{phase: 'installing', organization: lagoon, disks: [], strong: false, percent: 50, ...install}}/></TooltipProvider>);
  try {
    await act(async () => {});
    return {text: document.body.textContent ?? '', alerts: document.querySelectorAll('[data-slot=alert]').length, labels: [...document.querySelectorAll('[aria-label]')].map(e => e.getAttribute('aria-label') ?? '')};
  } finally { view.unmount(); }
}
for (const phase of ['installing', 'done'] as const) for (const authenticatedDiskMissing of [true, false]) test(`the weaker protection with an organisation, ${phase}, protected disk asked=${authenticatedDiskMissing}`, async () => {
  const {text, alerts, labels} = await shown({phase, authenticatedDiskMissing});
  assert.equal(alerts, 1);
  assert.ok(text.includes(title) && text.includes('l’espace de chaque personne reste protégé par son code de déverrouillage'));
  assert.equal(text.includes(asks), authenticatedDiskMissing);
  assert.equal(text.includes('il faut effacer cet ordinateur, puis réinstaller Osixia Atoll'), phase === 'done');
  assert.equal(text.includes('est installé quand même'), phase === 'done');
  // Time to read it before the computer turns off.
  assert.equal(text.includes('dans 60 s.'), phase === 'done');
  assert.equal(labels.some(l => l.includes('dans 60 secondes')), phase === 'done');
});

for (const [name, install] of Object.entries({
  'the strongest protection, going on': {strong: true}, 'the strongest protection, done': {strong: true, phase: 'done'},
  'a repair': {phase: 'done', repaired: true}, 'a repair without an organisation': {phase: 'done', repaired: true, organization: null},
  'no organisation, going on': {organization: null}, 'no organisation, done': {organization: null, phase: 'done'},
} satisfies Record<string, Partial<InstallView>>)) test(`no warning of a weaker protection: ${name}`, async () => {
  const {text, alerts} = await shown(install);
  assert.equal(alerts, 0);
  assert.ok(!text.includes('dans 60 s.'));
  assert.ok(!text.includes(title));
});

test('without an organisation, the weaker protection is said before beginning', async () => {
  const {text, alerts} = await shown({phase: 'questions', organization: null, start: 2});
  assert.equal(alerts, 1);
  assert.ok(text.includes(`${title}Osixia Atoll s’installe quand même`) && text.includes('Un ordinateur plus récent, ou un réglage de son démarrage, permet de faire mieux.'));
  assert.ok(!text.includes(asks));
});

test('the time left is rounded in everyday words', () => {
  for (const [minutes, words] of [[1, 'une minute environ'], [7, '7 minutes environ'], [23, '25 minutes environ'], [58, '1 heure environ'], [71, '1 heure 15 environ'], [120, '2 heures environ']] as const) assert.equal(minutesWords(minutes), words);
});
