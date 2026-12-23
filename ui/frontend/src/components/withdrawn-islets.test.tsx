import '@/test/dom';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { act } from 'react';
import { render } from '@/test/dom';
import type { api, State } from '@/bridge';
import { ArchipelagoLock } from '@/components/admin-rules';
import { TooltipProvider } from '@/components/ui/tooltip';
import { WithdrawnIslets } from '@/components/withdrawn-islets';

const run = async (action: () => Promise<void>) => action();
const button = (name: string) => [...document.querySelectorAll('button')].find(b => b.textContent === name);
const click = (b: Element) => act(async () => { (b as HTMLButtonElement).click(); });
const calls: unknown[][] = [];
const bridge = () => {
  calls.length = 0;
  window.go = {desktop: {API: {
    FixArchipelago: async (...args: unknown[]) => { calls.push(args); },
    SeeWithdrawnIslet: async (id: string) => { calls.push([id]); },
  } as unknown as ReturnType<typeof api>}};
};

test('an islet the policy erased is said, with who decided it, until it is seen', async () => {
  bridge();
  const withdrawnIslets = [{id: 'a', name: 'Bureau', organization: true, removed: true}, {id: 'b', name: 'Internet', organization: false, removed: false}];
  const view = render(<WithdrawnIslets state={{withdrawnIslets} as unknown as State} busy={false} run={run}/>);
  try {
    const text = document.body.textContent ?? '';
    assert.match(text, /« Bureau » a été retiré par votre organisation/);
    assert.match(text, /« Internet » est en cours de retrait/);
    assert.match(text, /par l’administrateur et ne s’ouvre plus/);
    assert.equal(document.querySelectorAll('button').length, 1, 'only what is done is dismissed');
    await click(button('Compris')!);
    assert.deepEqual(calls, [['a']]);
  } finally {
    view.unmount();
  }
});

test('opening an archipelago asks first when it erases islets, and only then', async () => {
  bridge();
  const state = (erased?: string[]) => ({admin: {available: true, protected: false}, adminShown: true, environments: [{id: 'a', name: 'Bureau'}],
    groupPolicies: {travail: {nameImposed: true, cohabitationImposed: true, fixed: true, erased}}}) as unknown as State;
  const view = (erased?: string[]) => render(<TooltipProvider><ArchipelagoLock state={state(erased)} group="travail" busy={false} run={run}/></TooltipProvider>);
  let shown = view();
  try {
    await click(document.querySelector('button')!);
    assert.deepEqual(calls, [['travail', false, false]]);
    shown.unmount();
    calls.length = 0;
    shown = view(['a']);
    await click(document.querySelector('button')!);
    assert.ok(button('Effacer'));
    assert.match(document.body.textContent ?? '', /Effacer « Bureau » \?/);
    assert.match(document.body.textContent ?? '', /tout de suite, avec tous ses fichiers et ses sauvegardes/);
    assert.equal(button('Effacer')!.dataset.variant, 'destructive');
    await click(button('Annuler')!);
    assert.equal(button('Effacer'), undefined);
    assert.equal(calls.length, 0, 'nothing done without the confirmation');
    await click(document.querySelector('button')!);
    assert.ok(button('Effacer'));
    await click(button('Effacer')!);
    assert.deepEqual(calls, [['travail', false, true]]);
  } finally {
    shown.unmount();
  }
});
