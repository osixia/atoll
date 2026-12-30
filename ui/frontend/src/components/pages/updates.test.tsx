import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, State } from '@/bridge';
import { ShutdownDialog } from '@/components/shutdown-dialog';
import { PendingUpdates, UpdatesPage, updatesNotice } from './updates';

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

test('the choice is on the row of the only update, and on its own when there are several', () => {
  const islet = {id: 'a', name: 'Travail', color: '#2563eb', icon: 'briefcase'};
  const page = (system: object | null, plan = {}) => <PendingUpdates detail busy={false} run={run} state={{...offer, environments: [islet], systemUpdate: system,
    isletUpdates: {...offer.isletUpdates!, updates: [{id: 'a', name: 'Travail', version: '2', size: 0}], plan: {decision: 'ask', deferrable: true, deferredUntil: 0, ...plan}}} as unknown as State}/>;
  const row = () => button('Télécharger maintenant')!.closest('[data-slot=item]')!.textContent ?? '';
  const view = render(page(null));
  try {
    assert.match(row(), /Travail/);
    assert.equal([...document.querySelectorAll('button')].filter(b => b.textContent === 'Télécharger maintenant').length, 1);
    view.rerender(page({version: '2026.12.16'}));
    assert.doesNotMatch(row(), /Travail|Osixia/);
    view.rerender(page(null, {deferredUntil: 100000}));
    assert.match(row(), /Téléchargement prévu/);
  } finally { view.unmount(); }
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

test('system transfers distinguish downloads, USB reads and acknowledged writes', () => {
  const page = (change: Partial<NonNullable<State['systemUpdate']>>) =>
    <UpdatesPage state={{...offer, systemUpdate: {...offer.systemUpdate!, ...change}}} busy={false} run={run}/>;
  const view = render(page({downloading: true, readBytes: 12500000}));
  try {
    assert.match(view.container.textContent ?? '', /Téléchargement · 12,5 Mo/);
    view.rerender(page({downloading: true, usb: true, readBytes: 3200000}));
    assert.match(view.container.textContent ?? '', /Lecture de la clé · 3,2 Mo/);
    view.rerender(page({writing: true, usb: true, readBytes: 8000000}));
    assert.match(view.container.textContent ?? '', /Téléchargement · 8 Mo/);
    view.rerender(page({writing: true, readBytes: 8000000, keyBytes: 2300000}));
    assert.match(view.container.textContent ?? '', /Copie sur la clé · 2,3 Mo/);
    view.rerender(page({}));
    assert.doesNotMatch(view.container.textContent ?? '', /2,3 Mo/);
  } finally { view.unmount(); }
});

test('shutdown with an update ready only says it takes effect at the next start', async () => {
  const calls: unknown[] = [];
  window.go = {desktop: {API: {
    Shutdown: async (...args: unknown[]) => {calls.push(args);},
  } as unknown as ReturnType<typeof api>}};
  const page = (prepared?: string) => <TooltipProvider><ShutdownDialog open mode="full" onOpenChange={() => {}} busy={false} run={run}
    state={{...offer, systemUpdate: {...offer.systemUpdate!, prepared}}}/></TooltipProvider>;
  const choice = (title: string) => [...document.querySelectorAll('button')].find(b => b.textContent?.startsWith(title));
  const view = render(page());
  try {
    assert.doesNotMatch(document.body.textContent ?? '', /prochain démarrage/);
    view.rerender(page('2'));
    assert.match(document.body.textContent ?? '', /La nouvelle version sera utilisée au prochain démarrage\./);
    assert.equal(choice('Mettre à jour'), undefined);
    await act(async () => choice('Éteindre')!.click());
    await act(async () => choice('Redémarrer')!.click());
    assert.deepEqual(calls, [[false, false], [true, false]]);
    assert.ok(choice('Verrouiller'));
  } finally { view.unmount(); delete window.go; }
});

test('cleanup is visible only in administration and needs confirmation of the current selection', async () => {
  const calls: string[] = [];
  let checks = 0;
  let finish!: (bytes: number) => void;
  const cleaning = new Promise<number>(resolve => { finish = resolve; });
  window.go = {desktop: {API: {
    PreviewIsletCleanup: async () => ({bytes: 2e9, token: String(++checks)}),
    CleanIsletImages: async (token: string) => {
      calls.push(token);
      if (calls.length === 1) throw new Error('Les fichiers ont changé.');
      return cleaning;
    },
  } as unknown as ReturnType<typeof api>}};
  const page = (open: boolean) => <TooltipProvider><UpdatesPage state={{...offer,
    admin: {available: true, protected: true, open, until: 0, retryAfter: 0}}} busy={false} run={run}/></TooltipProvider>;
  const view = render(page(false));
  try {
    assert.equal(checks, 0);
    await act(async () => view.rerender(page(true)));
    assert.match(view.container.textContent ?? '', /2 Go à libérer/);
    await act(async () => button('Nettoyer…')!.click());
    assert.match(document.querySelector('[role=dialog]')?.textContent ?? '', /pour tout le monde/);
    await act(async () => button('Annuler')!.click());
    assert.deepEqual(calls, []);
    await act(async () => button('Nettoyer…')!.click());
    await act(async () => view.rerender(page(false)));
    assert.equal(button('Nettoyer'), undefined);
    await act(async () => view.rerender(page(true)));
    await act(async () => button('Nettoyer…')!.click());
    await act(async () => button('Nettoyer')!.click());
    assert.match(view.container.textContent ?? '', /Les fichiers ont changé/);
    await act(async () => button('Réessayer')!.click());
    assert.deepEqual(calls, ['2']);
    await act(async () => button('Nettoyer…')!.click());
    await act(async () => button('Nettoyer')!.click());
    assert.match(view.container.textContent ?? '', /Nettoyage en cours/);
    await act(async () => finish(1.5e9));
    assert.deepEqual(calls, ['2', '3']);
    assert.match(view.container.textContent ?? '', /1,5 Go libérés/);
    assert.equal(button('Nettoyer…'), undefined);
  } finally { finish(0); view.unmount(); delete window.go; }
});

test('in the administrator mode, the preparation of keys is forbidden in the policy of the person', async () => {
  const calls: [string, boolean][] = [];
  window.go = {desktop: {API: {
    SetPolicyRule: async (rule: string, allowed: boolean) => { calls.push([rule, allowed]); },
    PreviewIsletCleanup: () => new Promise(() => {}),
  } as unknown as ReturnType<typeof api>}};
  const state = {...offer, admin: {available: true, protected: false}, adminShown: true} as unknown as State;
  const view = render(<TooltipProvider><UpdatesPage state={state} busy={false} run={run}/></TooltipProvider>);
  try {
    assert.match(view.container.textContent ?? '', /Autoriser la préparation de clés de mise à jour/);
    const switches = document.querySelectorAll<HTMLButtonElement>('[role=switch]');
    assert.equal(switches.length, 1);
    assert.ok(!switches[0].disabled);
    await act(async () => switches[0].click());
    assert.deepEqual(calls, [['prepareUpdateKey', false]]);
  } finally { view.unmount(); delete window.go; }
});

test('an islet whose reset is forbidden cannot be made again, unless the policy imposes it', () => {
  const used = (renewImposed: boolean) => ({...offer.isletUpdates!, used: [{id: 'maison', name: 'Maison', version: '2', renewImposed}]});
  const page = (change: object, renewImposed = false) => <PendingUpdates state={{...offer, admin: {protected: false, open: false, retryAfter: 0}, environments: [{id: 'maison', name: 'Maison', state: 'stopped', color: 'blue'}], isletUpdates: used(renewImposed), ...change} as unknown as State} busy={false} run={run}/>;
  const shown = () => view.container.querySelectorAll('button').length;
  const view = render(page({}));
  try {
    const allowed = shown();
    for (const refusal of [{resetRefused: ['maison']}, {isletChangesRefused: true}]) {
      view.rerender(page(refusal));
      assert.equal(shown(), allowed - 1);
      assert.match(view.container.textContent ?? '', /réinitialiser est interdit/);
    }
    view.rerender(page({resetRefused: ['maison']}, true));
    assert.equal(shown(), allowed);
    assert.match(view.container.textContent ?? '', /Sera remis à neuf/);
  } finally { view.unmount(); }
});

test('the source of the updates is said when the organisation chose it, without anything to change', () => {
  const page = (source?: string, locked: State['locked'] = {updateSource: 'all'}) => <TooltipProvider><UpdatesPage state={{...offer, locked, systemUpdate: {...offer.systemUpdate!, source}} as State} busy={false} run={run}/></TooltipProvider>;
  const view = render(page());
  try {
    assert.doesNotMatch(view.container.textContent ?? '', /Origine des mises à jour/);
    view.rerender(page('miroir.example.org'));
    assert.match(view.container.textContent ?? '', /Origine des mises à jour.*miroir\.example\.org.*par votre organisation/);
    // Of the organisation file, without the MDM.
    view.rerender(page('miroir.example.org', {}));
    assert.match(view.container.textContent ?? '', /miroir\.example\.org.*par l’administrateur/);
  } finally { view.unmount(); }
});

test('the card of « Cet ordinateur » says what the updates ask, the most pressing first', () => {
  const islet = (id: string, more = {}) => ({id, name: id, version: '2', size: 1, ...more});
  const cases: [string, string | undefined, object, object, object?][] = [
    ['Vérification en attente', undefined, {}, {}],
    ['Aucune mise à jour trouvée', undefined, {checkedAt: 1}, {}],
    ['Recherche des mises à jour…', undefined, {checkedAt: 1, checking: true}, {}],
    ['1 mise à jour disponible', undefined, {version: '2'}, {}],
    ['2 mises à jour disponibles', undefined, {version: '2'}, {updates: [islet('a')]}],
    ['1 mise à jour disponible', undefined, {}, {used: [islet('a')]}],
    ['Aucune mise à jour trouvée', undefined, {}, {checked: true, used: [islet('a')]}, {resetRefused: ['a']}],
    ['Téléchargement en cours…', undefined, {version: '2', downloading: true}, {}],
    ['Redémarrer pour mettre à jour', 'restart', {version: '2', ready: true}, {}],
    ['Redémarrer pour changer de version', 'restart', {returning: '1'}, {}],
    ['Problème de mise à jour', 'warning', {version: '2', error: 'x'}, {}],
    ['Problème de mise à jour', 'warning', {failed: '2'}, {}],
    ['Problème de mise à jour', 'warning', {}, {error: 'x'}],
    ['Redémarrer pour mettre à jour', 'restart', {ready: true, restartNeeded: true, error: 'x'}, {}],
    ['Îlot bientôt remis à neuf', 'warning', {error: 'x'}, {used: [islet('a', {renewImposed: true})]}],
  ];
  for (const [text, alert, system, islets, more] of cases) {
    const notice = updatesNotice({systemUpdate: system, isletUpdates: {updates: [], used: [], ...islets}, ...more} as unknown as State);
    assert.deepEqual([notice.text, notice.alert], [text, alert]);
  }
});
