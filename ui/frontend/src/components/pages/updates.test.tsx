import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, State } from '@/bridge';
import { PendingUpdates, UpdatesPage } from './updates';

const run = (action: () => Promise<void>) => action();
const button = (text: string) => [...document.querySelectorAll('button')].find(b => b.textContent === text);
const offer = {
  devices: [], environments: [],
  systemUpdate: {version: '2026.12.16', prepareAllowed: true},
  isletUpdates: {checked: true, updates: [], plan: {decision: 'ask', deferrable: true, deferredUntil: 100000}},
} as unknown as State;

test('a system update alone can be deferred and retried, then shows ready without offering activation', async () => {
  const calls: string[] = [];
  window.go = {desktop: {API: {
    DeferIsletUpdates: async () => { calls.push('later'); },
    DownloadUpdatesNow: async () => { calls.push('now'); },
  } as unknown as ReturnType<typeof api>}};
  const page = (change = {}, state = offer) => <PendingUpdates state={{...state, systemUpdate: {...state.systemUpdate!, ...change}}} busy={false} run={run}/>;
  const view = render(page());
  try {
    assert.match(view.container.textContent ?? '', /Osixia Atoll/);
    await act(async () => button('Plus tard')!.click());
    await act(async () => button('Télécharger maintenant')!.click());
    view.rerender(page({error: 'Connexion perdue.'}, {...offer, isletUpdates: {...offer.isletUpdates!,
      plan: {decision: 'download', deferrable: false, deferredUntil: 0, overdue: false}}}));
    await act(async () => button('Réessayer')!.click());
    assert.deepEqual(calls, ['later', 'now', 'now']);
    view.rerender(page({downloading: true}));
    assert.ok(view.container.querySelector('[role=status]'));
    assert.equal(button('Plus tard'), undefined);
    view.rerender(page({ready: true}));
    assert.match(view.container.textContent ?? '', /prête/);
    assert.doesNotMatch(view.container.textContent ?? '', /redémarr|Aucune mise à jour/);
    assert.equal(button('Télécharger maintenant'), undefined);
  } finally { view.unmount(); delete window.go; }
});

test('preparing a key respects the policy and requires choosing between two destinations', async () => {
  const calls: string[] = [];
  window.go = {desktop: {API: {
    PrepareSystemUpdateKey: async (id: string) => { calls.push(id); },
  } as unknown as ReturnType<typeof api>}};
  const devices = ['usb-a', 'usbvm-a', 'usbvm-b'].map(id => ({id, name: id, kind: 'storage', connected: true, bus: 'usb'}));
  const page = (prepareAllowed: boolean) => <TooltipProvider><UpdatesPage state={{...offer, devices, systemUpdate: {...offer.systemUpdate!, prepareAllowed}} as State} busy={false} run={run}/></TooltipProvider>;
  const view = render(page(false));
  try {
    assert.ok(button('Préparer une clé')!.disabled);
    assert.ok(!button('Utiliser une clé')!.disabled);
    view.rerender(page(true));
    await act(async () => button('Préparer une clé')!.click());
    assert.ok(button('Préparer la clé')!.disabled);
    await act(async () => document.querySelectorAll<HTMLButtonElement>('[role=radio]')[1].click());
    await act(async () => button('Préparer la clé')!.click());
    assert.deepEqual(calls, ['usbvm-b']);
    assert.match(document.body.textContent ?? '', /La clé est prête/);
  } finally { view.unmount(); delete window.go; }
});

test('checking a key uses the chosen file and keeps failures inside the dialog', async () => {
  const calls: string[] = [];
  const file = {busId: 'key', path: 'part/system.iso', name: 'system.iso', size: 1e9, device: 'Clé USB'};
  window.go = {desktop: {API: {
    USBFiles: async () => ({files: [file], unreadable: []}),
    UseSystemUpdateKey: async (chosen: typeof file) => {
      calls.push(chosen.path);
      if (calls.length === 1) throw new Error('Clé absente.');
    },
  } as unknown as ReturnType<typeof api>}};
  const view = render(<TooltipProvider><UpdatesPage state={offer} busy={false} run={run}/></TooltipProvider>);
  try {
    await act(async () => button('Utiliser une clé')!.click());
    await act(async () => document.querySelector<HTMLButtonElement>('[role=radio]')!.click());
    await act(async () => button('Préparer la mise à jour')!.click());
    assert.match(document.querySelector('[role=dialog] [role=alert]')?.textContent ?? '', /Clé absente/);
    await act(async () => button('Réessayer')!.click());
    assert.deepEqual(calls, [file.path, file.path]);
    assert.match(document.body.textContent ?? '', /Mise à jour préparée/);
  } finally { view.unmount(); delete window.go; }
});

test('a borrowed key is returned only after the background update finishes', async () => {
  const calls: string[] = [];
  let finish!: () => void;
  const transfer = new Promise<void>(resolve => { finish = resolve; });
  const state = {...offer, environmentColors: {}, devices: [
    {id: 'usbvm-a', name: 'Clé USB', kind: 'storage', connected: true, attached: 'work'},
  ]} as State;
  window.go = {desktop: {API: {
    USBFiles: async () => ({files: [{busId: 'a', path: 'part/system.iso', name: 'system.iso', size: 1e9, device: 'Clé USB'}], unreadable: []}),
    UseDeviceHere: async (id: string) => { calls.push('take ' + id); },
    GiveDeviceBack: async (id: string) => { calls.push('return ' + id); },
    UseSystemUpdateKey: () => transfer,
  } as unknown as ReturnType<typeof api>}};
  const page = (state: State) => <TooltipProvider><UpdatesPage state={state} busy={false} run={run}/></TooltipProvider>;
  const view = render(page(state));
  try {
    await act(async () => button('Utiliser une clé')!.click());
    await act(async () => button('L’utiliser ici')!.click());
    await act(async () => button('Confirmer')!.click());
    view.rerender(page(offer));
    await act(async () => document.querySelector<HTMLButtonElement>('[role=radio]')!.click());
    await act(async () => button('Préparer la mise à jour')!.click());
    await act(async () => button('Continuer en arrière-plan')!.click());
    assert.deepEqual(calls, ['take usbvm-a']);
    await act(async () => finish());
    assert.deepEqual(calls, ['take usbvm-a', 'return usbvm-a']);
  } finally { finish(); view.unmount(); delete window.go; }
});
