import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { TooltipProvider } from '@/components/ui/tooltip';
import { EnvironmentOrigin, EnvironmentPage, EnvironmentUses, IsletGraphics3D, LocalNetwork } from '@/components/pages/environment';

const id = 'islet-00000001';
const base = {
  environments: [{id, name: 'Travail', state: 'running', color: '', imported: true} as EnvironmentStatus],
  admin: {available: true, protected: true, open: false}, isletPolicies: {[id]: {nameable: false, forbidden: [], imposed: [], devices: {}}},
  environmentBackups: {}, environmentSecureBoot: {[id]: true}, guestServices: {}, answeringIslets: [id], silentIslets: [],
} as unknown as State;
const page = (extra: object) => <TooltipProvider><EnvironmentPage id={id} state={{...base, ...extra} as State} busy={false} run={action => action()} navigate={() => {}}/></TooltipProvider>;
const text = () => document.body.textContent ?? '';
const button = (label: string) => [...document.querySelectorAll('button')].find(b => b.textContent === label);

test('an islet that does not answer says what it lacks, its former version only when kept', () => {
  const view = render(page({}));
  try {
    assert.doesNotMatch(text(), /ne répond pas|démarrage vérifié/);
    view.rerender(page({silentIslets: [id]}));
    assert.match(text(), /Travail ne répond pas/);
    assert.match(text(), /sans réseau ni périphériques/);
    assert.match(text(), /démarrage vérifié/);
    assert.doesNotMatch(text(), /ancienne version/);
    view.rerender(page({silentIslets: [id], isletUpdates: {previous: [{id}]}}));
    assert.match(text(), /revenir à son ancienne version/);
  } finally { view.unmount(); }
});

test('an islet says what it could not be given, only on its own page', () => {
  const view = render(page({networklessIslets: ['islet-00000002'], isletDeviceFailures: [{islet: 'islet-00000002', name: 'Clé bleue'}]}));
  try {
    assert.doesNotMatch(text(), /n’a pas pu/);
    view.rerender(page({networklessIslets: [id], isletDeviceFailures: [{islet: id, name: 'Clé bleue'}, {islet: id, name: 'Caméra'}]}));
    assert.match(text(), /Le réseau de Travail n’a pas pu être branché/);
    assert.match(text(), /« Clé bleue » n’a pas pu être donné à Travail/);
    assert.match(text(), /« Caméra » n’a pas pu être donné à Travail/);
  } finally { view.unmount(); }
});

test('only the administrator stops waiting for an islet, after a confirmation', async () => {
  const calls: string[] = [];
  window.go = {desktop: {API: {ForgetGuestService: async (id: string) => { calls.push(id); }} as unknown as ReturnType<typeof api>}};
  const view = render(page({}));
  try {
    assert.equal(button('Ne plus attendre'), undefined);
    const open = {admin: {available: true, protected: true, open: true, until: Date.now() + 600_000}};
    view.rerender(page({...open, answeringIslets: []}));
    assert.equal(button('Ne plus attendre'), undefined);
    view.rerender(page(open));
    act(() => button('Ne plus attendre')!.click());
    assert.match(document.querySelector('[role="dialog"]')?.textContent ?? '', /menu de démarrage verra alors le réseau et les clés USB/);
    act(() => button('Annuler')!.click());
    assert.deepEqual(calls, []);
    act(() => button('Ne plus attendre')!.click());
    await act(async () => button('Confirmer')!.click());
    assert.deepEqual(calls, [id]);
  } finally { view.unmount(); delete window.go; }
});

test('the administrator allows or forbids to reset and to remove one islet, each apart, told when its file forbids it', async () => {
  const calls: unknown[] = [];
  window.go = {desktop: {API: {Backups: async () => null, SetIsletRule: async (...rule: unknown[]) => { calls.push(rule); }} as unknown as ReturnType<typeof api>}};
  const nameable = (forbidden: string[]) => ({environments: [{id, name: 'Travail', state: 'off', color: '', imported: true, backupable: true}],
    admin: {available: true, protected: true, open: true, until: Date.now() + 600_000}, isletPolicies: {[id]: {nameable: true, forbidden, imposed: [], devices: {}}}});
  const toggle = (rule: string) => document.getElementById(`${id}-${rule}`) as HTMLButtonElement | null;
  const view = render(page({}));
  try {
    assert.equal(toggle('resets'), null);
    view.rerender(page(nameable(['removals'])));
    assert.equal(toggle('resets')?.getAttribute('aria-checked'), 'true');
    assert.equal(toggle('removals')?.getAttribute('aria-checked'), 'false');
    await act(async () => toggle('resets')!.click());
    await act(async () => toggle('removals')!.click());
    assert.deepEqual(calls, [[id, 'resets', false], [id, 'removals', true]]);
    assert.doesNotMatch(text(), /Le fichier de Travail/);
    // Its file forbids it: off, until the administrator allows it here.
    const byFile = {...nameable([]), isletPolicies: {[id]: {nameable: true, forbidden: [], byFile: ['removals'], imposed: [], devices: {}}}};
    view.rerender(page(byFile));
    assert.equal(toggle('removals')?.getAttribute('aria-checked'), 'false');
    assert.equal(toggle('resets')?.getAttribute('aria-checked'), 'true');
    assert.match(text(), /Le fichier de Travail l’interdit tant que vous ne l’autorisez pas ici/);
    await act(async () => toggle('removals')!.click());
    assert.deepEqual(calls[2], [id, 'removals', true]);
    view.rerender(page({...byFile, locked: {islets: 'all'}}));
    assert.equal(toggle('removals')?.disabled, true);
    assert.match(text(), /ce réglage est fixé par votre organisation/);
    view.rerender(page(nameable([])));
    assert.equal(toggle('removals')?.getAttribute('aria-checked'), 'true');
    assert.doesNotMatch(text(), /Le fichier de Travail/);
    // Refused to every islet: off and greyed, its own file aside.
    view.rerender(page({...byFile, isletRemovalsRefused: true}));
    assert.equal(toggle('removals')?.getAttribute('aria-checked'), 'false');
    assert.equal(toggle('removals')?.disabled, true);
    assert.equal(toggle('resets')?.disabled, false);
    assert.match(text(), /Interdit pour tous les îlots par l’administrateur/);
    assert.doesNotMatch(text(), /Le fichier de Travail/);
  } finally { view.unmount(); delete window.go; }
});

test('an islet paused for want of room says why, on its own page', () => {
  const view = render(page({storagePaused: ['islet-00000002']}));
  try {
    assert.doesNotMatch(text(), /presque plus de place/);
    view.rerender(page({storagePaused: [id]}));
    assert.match(text(), /Travail est en pause/);
    assert.match(text(), /Votre travail est gardé/);
  } finally { view.unmount(); }
});

test('3D is optional on supported islets and a global ban takes precedence over an individual lock', async () => {
  const calls: [string, boolean][] = [];
  window.go = {desktop: {API: {SetEnvironmentGraphics3D: async (id: string, on: boolean) => { calls.push([id, on]); }} as unknown as ReturnType<typeof api>}};
  const row = (graphics3d?: boolean, policy = {}) => {
    const state = {...base, isletPolicies: {[id]: {...base.isletPolicies![id], graphics3d}}, ...policy};
    return <IsletGraphics3D state={state} id={id} busy={false} run={action => action()}/>;
  };
  const toggle = () => document.querySelector<HTMLButtonElement>('[role="switch"]');
  const view = render(row());
  try {
    assert.equal(toggle(), null);
    view.rerender(row(true));
    assert.equal(toggle()?.getAttribute('aria-checked'), 'true');
    await act(async () => toggle()?.click());
    assert.deepEqual(calls, [[id, false]]);
    view.rerender(row(false, {isletGraphics3d: 'off', locked: {isletGraphics3d: 'all'}, isletPolicies: {[id]: {...base.isletPolicies![id], graphics3d: false, imposed: ['graphics3d']}}}));
    assert.equal(toggle()?.disabled, true);
    assert.equal(toggle()?.getAttribute('aria-checked'), 'false');
    assert.match(text(), /par votre organisation/);
    view.rerender(row(false, {isletGraphics3d: 'on', isletPolicies: {[id]: {...base.isletPolicies![id], graphics3d: false, imposed: ['graphics3d']}}}));
    assert.equal(toggle()?.disabled, true);
    assert.match(text(), /par l’administrateur/);
  } finally { view.unmount(); }
});

test('the devices of the local network say when this network keeps them closed', () => {
  const row = (vpn: object, connected = true) => {
    const state = {...base, ethernet: [{connected}], networks: [], wifiRadio: {enabled: false}, vpn: {available: true, canAssign: true, mediaChoice: true, localNetwork: [id], ...vpn}} as unknown as State;
    return <TooltipProvider><LocalNetwork id={id} name="Travail" on state={state} busy={false} run={action => action()}/></TooltipProvider>;
  };
  const view = render(row({}));
  try {
    assert.match(text(), /Travail peut joindre l’imprimante/);
    view.rerender(row({localNetworkClosed: true}));
    assert.match(text(), /Fermé pour le moment : le réseau de cet ordinateur est inconnu ou trop grand/);
    assert.doesNotMatch(text(), /peut joindre/);
    // Its choice is kept, for the next network.
    assert.equal(document.querySelector('[role="switch"]')?.getAttribute('aria-checked'), 'true');
    // Without any network, there is nothing to explain, unless this computer
    // cannot tell.
    view.rerender(row({localNetworkClosed: true}, false));
    assert.doesNotMatch(text(), /Fermé pour le moment/);
    view.rerender(row({localNetworkClosed: true, mediaChoice: false}, false));
    assert.match(text(), /Fermé pour le moment/);
    view.rerender(row({localNetworkClosed: true, localNetwork: []}));
    assert.match(text(), /n’accède qu’à Internet, pas aux appareils/);
  } finally { view.unmount(); }
});

test('an islet names who made it only once verified', () => {
  const origin = (extra: object) => <EnvironmentOrigin environment={{id, name: 'Travail', imported: true, imageName: 'Debian', ...extra} as EnvironmentStatus}/>;
  const view = render(origin({verified: true, publisher: 'Exemple'}));
  try {
    assert.equal(text(), 'Debian, fourni par Exemple');
    view.rerender(origin({verified: false, publisher: 'Exemple'}));
    assert.equal(text(), 'Origine non vérifiée');
  } finally { view.unmount(); }
});

test('what an islet may use counts the policy and what the computer cuts', () => {
  const uses = (extra: object) => <TooltipProvider><EnvironmentUses id={id} state={{...base, ...extra} as State} navigate={() => {}}/></TooltipProvider>;
  const refused = () => document.querySelector('[aria-label="Non autorisé"]')?.textContent ?? '';
  const view = render(uses({}));
  try {
    assert.doesNotMatch(refused(), /Réseau|Micro|USB/);
    view.rerender(uses({isletPolicies: {[id]: {nameable: true, forbidden: ['network'], imposed: [], devices: {}}}, deviceAccess: {usbEnabled: false, cameraEnabled: true, microphoneEnabled: false, speakersEnabled: true}}));
    assert.match(refused(), /Réseau.*USB.*Micro/);
    assert.doesNotMatch(refused(), /Haut-parleurs/);
  } finally { view.unmount(); }
});
