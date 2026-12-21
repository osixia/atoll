import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { ProtectionPage } from '@/components/pages/protection';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type Holding, type State } from '@/bridge';

const isolated: Holding[] = (['network', 'usb', 'bluetooth'] as const).map(f => ({
  function: f, holder: 'vm', vmPossible: true, computerPossible: true, whyNotVM: '',
  locked: false, fallen: false, trialUntil: 0, trialFrom: '', changing: false, failure: '',
}));

function page(changes: Partial<Record<Holding['function'], Partial<Holding>>>, extra = {}) {
  const holdings = isolated.map(h => ({...h, ...changes[h.function]}));
  const state = {holdings, devices: [], admin: {available: true, protected: true, open: false},
    vault: {available: true, exists: true}, ...extra} as unknown as State;
  return <TooltipProvider><ProtectionPage state={state} busy={false} run={action => action()}/></TooltipProvider>;
}

test('protection explains only the functions handled by the computer', () => {
  const local = {holder: 'computer'} as const;
  const view = render(page({}));
  const text = () => view.container.textContent ?? '';
  try {
    assert.doesNotMatch(text(), /Pas isolés de cet ordinateur/);
    view.rerender(page({usb: local, bluetooth: local}));
    assert.match(text(), /Pas isolés de cet ordinateur/);
    assert.match(text(), /Les périphériques/);
    assert.match(text(), /Décidé par l’administrateur/);
    view.rerender(page({usb: local}, {locked: {isolation: 'all'}}));
    assert.match(text(), /Périphériques USB/);
    assert.doesNotMatch(text(), /Les périphériques|Bluetooth/);
    assert.match(text(), /Décidé par votre organisation/);
    view.rerender(page({network: local}, {admin: {available: true, protected: false}}));
    assert.match(text(), /Se règle dans Administration/);
    const whyNotVM = 'Aucune carte de cet ordinateur ne peut lui être confiée.';
    view.rerender(page({network: {...local, vmPossible: false, whyNotVM}}));
    assert.ok(text().includes(whyNotVM));
  } finally { view.unmount(); }
});

test('retry targets the stopped protection and disappears during the transition', async () => {
  const calls: string[] = [];
  window.go = {desktop: {API: {RetryHolder: async (name: string) => { calls.push(name); }} as unknown as ReturnType<typeof api>}};
  const local = {holder: 'computer'} as const;
  const view = render(page({usb: local, bluetooth: {...local, fallen: true}}));
  const retry = () => [...view.container.querySelectorAll('button')].find(b => b.textContent === 'Réessayer');
  try {
    assert.match(view.container.textContent ?? '', /La protection s’est arrêtée/);
    await act(async () => { retry()!.click(); });
    assert.deepEqual(calls, ['bluetooth']);
    view.rerender(page({usb: local, bluetooth: {...local, changing: true}}));
    assert.match(view.container.textContent ?? '', /Changement en cours…/);
    assert.equal(retry(), undefined);
  } finally { view.unmount(); delete window.go; }
});
