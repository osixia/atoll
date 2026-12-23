import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { IsolationSections } from '@/components/pages/protection';
import { TooltipProvider } from '@/components/ui/tooltip';
import { type Holding, type State } from '@/bridge';

// What a change of protection cuts, asked about before it (ARCHITECTURE.md 11.6.5).
const functions = ['network', 'usb', 'bluetooth'] as const;
const key = {id: 'usb-1', name: 'Clé de Lucie', label: 'Clé de Lucie', kind: 'storage', bus: 'usb', attached: 'work', allowed: ['work'], refusal: '', last: ''};

function page(extra = {}, holding: Partial<Holding> = {}) {
  const holdings = functions.map(f => ({function: f, holder: 'computer', vmPossible: true, computerPossible: true, whyNotVM: '',
    locked: false, trialUntil: 0, trialFrom: '', changing: false, failure: '', ...holding}));
  const state = {holdings, devices: [], environments: [{id: 'work', name: 'Travail'}], admin: {available: true, protected: false, open: true},
    vault: {available: true, exists: true}, ...extra} as unknown as State;
  return <TooltipProvider><IsolationSections state={state} busy={false} run={action => action()} editable/></TooltipProvider>;
}

// Shows the page in the state extra, the calls to the agent kept.
async function shown(extra: object, check: (view: ReturnType<typeof render>, calls: string[][]) => Promise<void>) {
  const calls: string[][] = [];
  const before = window.go;
  window.go = {desktop: {API: {TryGroup: async (...args: string[]) => { calls.push(args); }}}} as unknown as typeof window.go;
  const view = render(page(extra));
  try { await check(view, calls); }
  finally { view.unmount(); window.go = before; }
}
const press = async (group: string) => act(async () => document.querySelector<HTMLElement>(`#protection-${group}`)!.click());
const dialogs = () => [...document.querySelectorAll('[role="dialog"], [role="alertdialog"]')];
const question = () => dialogs()[0]?.textContent ?? '';
const answer = async (label: string) => act(async () => [...dialogs()[0].querySelectorAll('button')].find(b => b.textContent === label)!.click());

test('nothing under way: no question', () => shown({}, async (_, calls) => {
  await press('network');
  assert.equal(dialogs().length, 0);
  assert.deepEqual(calls, [['network', 'vm']]);
}));

test('the microphone alone is asked about for both groups', async () => {
  for (const group of ['network', 'devices']) {
    await shown({microphoneUsedBy: ['Travail']}, async (_, calls) => {
      await press(group);
      assert.match(question(), /Travail utilise le micro, un appel sera peut-être coupé\./);
      assert.doesNotMatch(question(), /périphériques|copie/);
      assert.equal(calls.length, 0);
      await answer('Continuer');
      assert.equal(dialogs().length, 0);
      assert.deepEqual(calls, [[group, 'vm']]);
    });
  }
});

test('several islets on the microphone are named together', () => shown({microphoneUsedBy: ['Travail', 'Internet']}, async () => {
  await press('network');
  assert.match(question(), /Travail et Internet utilisent le micro/i);
}));

test('a copy from a key is asked about for the devices only', () => shown({keyCopy: true}, async (_, calls) => {
  await press('devices');
  assert.match(question(), /copie depuis une clé USB, la copie sera interrompue/);
  assert.doesNotMatch(question(), /micro/);
  await answer('Annuler');
  assert.equal(calls.length, 0);
  await press('network');
  assert.equal(dialogs().length, 0);
  assert.deepEqual(calls, [['network', 'vm']]);
}));

test('devices alone keep their question', () => shown({devices: [key]}, async () => {
  await press('devices');
  assert.match(question(), /Débrancher ces périphériques un instant/);
  assert.match(question(), /Clé de Lucie/);
}));

test('devices and the microphone make one question', () => shown({devices: [key], microphoneUsedBy: ['Travail']}, async (_, calls) => {
  await press('devices');
  assert.equal(dialogs().length, 1);
  assert.match(question(), /Travail utilise le micro/);
  assert.match(question(), /Clé de Lucie/);
  assert.match(question(), /reviennent d’eux-mêmes/);
  await answer('Continuer');
  assert.equal(dialogs().length, 0);
  assert.deepEqual(calls, [['devices', 'vm']]);
}));

test('what ends while the question shows leaves it', () => shown({devices: [key], microphoneUsedBy: ['Travail']}, async (view, calls) => {
  await press('devices');
  view.rerender(page({devices: [key]}));
  assert.doesNotMatch(question(), /micro/);
  assert.match(question(), /Débrancher ces périphériques un instant/);
  view.rerender(page());
  assert.match(question(), /Plus rien ne sera interrompu/);
  assert.equal(calls.length, 0);
  await answer('Continuer');
  assert.deepEqual(calls, [['devices', 'vm']]);
}));

test('cancelled, nothing changes', () => shown({microphoneUsedBy: ['Travail']}, async (_, calls) => {
  await press('network');
  await answer('Annuler');
  assert.equal(dialogs().length, 0);
  assert.equal(calls.length, 0);
}));

test('a group changed by other means ends the question', () => shown({microphoneUsedBy: ['Travail']}, async (view, calls) => {
  await press('network');
  view.rerender(page({microphoneUsedBy: ['Travail']}, {holder: 'vm'}));
  assert.equal(dialogs().length, 0);
  assert.equal(calls.length, 0);
}));
