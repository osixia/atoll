import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { TooltipProvider } from '@/components/ui/tooltip';
import { StateBanner } from '@/components/about';
import { OsixiaAtollBar } from '@/components/osixia-atoll-bar';
import { api, type AboutProblem, type AboutReport, type BarState, type State } from '@/bridge';

const report: AboutReport = {checkedAt: 1, components: []};
const state = (problem: AboutProblem | null, extra: Partial<State> = {}) => ({ethernet: [{connected: true}], wifiRadio: {enabled: false}, networks: [], tunnels: [], devices: [], problem, ...extra}) as unknown as State;
const banner = (s: State) => {
  const view = render(<StateBanner state={s} report={report} failed={false} busy={false} run={async action => action()}/>);
  try { return document.body.textContent ?? ''; } finally { view.unmount(); }
};

test('a Linux this version does not declare is said in the state of the computer, nothing to do', () => {
  const text = banner(state({kind: 'unsupported', bad: false}));
  assert.ok(text.includes('Cette version de Linux n’est pas encore prise en charge par Atoll.'));
  assert.ok(text.includes('Certaines fonctions peuvent ne pas marcher.'));
  assert.equal(document.querySelector('button'), null);
});

test('without a problem, all is well', () => {
  const text = banner(state(null));
  assert.ok(text.includes('Tout fonctionne.'));
  assert.ok(!text.includes('Linux'));
});

test('the problem osixia-atoll-ui puts first is the one said', () => {
  const text = banner(state({kind: 'offline', bad: true}, {unsupportedLinux: true}));
  assert.ok(text.includes('Cet ordinateur n’a pas de réseau.'));
  assert.ok(!text.includes('Cette version de Linux'));
});

test('an element in failure is named, with what to do', () => {
  const text = banner(state({kind: 'broken', component: 'usbvm', name: 'Périphériques USB', state: 'unavailable', bad: true}));
  assert.ok(text.includes('Périphériques USB ne répond pas.'));
  assert.ok(text.includes('Redémarrez cet ordinateur.'));
});

test('an islet that does not answer is named, with what it lacks and its page', () => {
  const shown: string[] = [];
  window.go = {desktop: {API: {ShowPanel: async (panel: string) => { shown.push(panel); }} as unknown as ReturnType<typeof api>}};
  const view = render(<StateBanner state={state({kind: 'islet', component: 'islet-00000001', name: 'Travail', bad: true})} report={report} failed={false} busy={false} run={async action => action()}/>);
  try {
    const text = document.body.textContent ?? '';
    assert.ok(text.includes('Travail ne répond pas.'));
    assert.ok(text.includes('sans réseau ni périphériques'));
    const button = [...document.querySelectorAll('button')].find(b => b.textContent === 'Voir Travail');
    assert.ok(button);
    act(() => button.click());
    assert.deepEqual(shown, ['islet-00000001']);
  } finally { view.unmount(); delete window.go; }
});

test('network settings that do not read say what is cut and what to do', () => {
  const text = banner(state({kind: 'network-unread', bad: true}));
  assert.ok(text.includes('Vos réglages du réseau ne peuvent pas être lus.'));
  assert.ok(text.includes('vos îlots n’ont pas de réseau'));
  assert.ok(text.includes('Si cela recommence, '));
});

test('an islet without its network says the computer tries again', () => {
  const text = banner(state({kind: 'islet-network', component: 'islet-00000001', name: 'Travail', bad: true}));
  assert.ok(text.includes('Le réseau de Travail n’a pas pu être branché.'));
  assert.ok(text.includes('réessaie tout seul'));
  assert.ok(text.includes('Voir Travail'));
});

test('a device an islet did not get is named, with what to do', () => {
  const text = banner(state({kind: 'islet-device', component: 'islet-00000001', name: 'Travail', device: 'Clé bleue', bad: true}));
  assert.ok(text.includes('« Clé bleue » n’a pas pu être donné à Travail.'));
  assert.ok(text.includes('Débranchez ce périphérique, puis rebranchez-le.'));
});

test('a blocked computer says so, and restarts only once confirmed', () => {
  const calls: unknown[] = [];
  window.go = {desktop: {API: {Shutdown: async (...args: unknown[]) => { calls.push(args); }} as unknown as ReturnType<typeof api>}};
  const view = render(<TooltipProvider><StateBanner state={state({kind: 'blocked', bad: true}, {environments: []})} report={report} failed={false} busy={false} run={async action => action()}/></TooltipProvider>);
  const press = () => { const all = [...document.querySelectorAll('button')].filter(b => b.textContent === 'Redémarrer'); act(() => all[all.length - 1].click()); };
  try {
    const text = document.body.textContent ?? '';
    assert.ok(text.includes('Cet ordinateur est bloqué et doit redémarrer.'));
    assert.ok(text.includes('Enregistrez votre travail, puis redémarrez. Si cela recommence, demandez à l’administrateur.'));
    press();
    assert.deepEqual(calls, []);
    assert.ok(document.body.textContent?.includes('Redémarrer cet ordinateur ?'));
    press();
    assert.deepEqual(calls, [[true, false]]);
  } finally { view.unmount(); delete window.go; }
});

test('the lock of the modules not set asks for a restart', () => {
  const text = banner(state({kind: 'modules', bad: true}));
  assert.ok(text.includes('La protection de cet ordinateur est réduite.'));
  assert.ok(text.includes('Redémarrez cet ordinateur. Si cela recommence, demandez à l’administrateur.'));
});

test('back to the version before, what was lost is said', () => {
  const text = banner(state({kind: 'returned', bad: true}));
  assert.match(text, /Des changements récents ont été perdus\./);
  assert.match(text, /S’il manque quelque chose/);
});

test('the journal in failure lets work go on and asks for a restart', () => {
  const text = banner(state({kind: 'journal', bad: true}));
  assert.ok(text.includes('Cet ordinateur ne garde plus la trace de ce qui s’y passe.'));
  assert.ok(text.includes('Vous pouvez continuer à travailler. Dès que possible, redémarrez-le. Si cela recommence, demandez à l’administrateur.'));
});

test('a damaged part of the disk says what to save and whom to ask', () => {
  const text = banner(state({kind: 'disk', bad: true}));
  assert.ok(text.includes('Une partie du disque de cet ordinateur est abîmée ou a été modifiée.'));
  assert.ok(text.includes('Copiez votre travail important ailleurs, puis demandez à l’administrateur.'));
});

test('AppArmor off says the islets less protected and how to turn it on', () => {
  const text = banner(state({kind: 'apparmor', bad: true}));
  assert.ok(text.includes('Une protection des îlots est coupée sur cet ordinateur.'));
  assert.ok(text.includes('Réactivez AppArmor au démarrage de Linux, ou demandez à l’administrateur.'));
});

// The bar says « Anomalie » only, whatever the problem, and opens À propos
// (ARCHITECTURE.md 10.7).
const bar = (extra: Partial<BarState>) => {
  const s = {shown: null, indicators: {A: {network: 'none', usb: 'none', bluetooth: 'none', camera: 'none'}}, power: {source: 'mains'}, audio: {available: true, volume: 50, muted: false}, microphone: {available: true, volume: 50, muted: false}, ...extra} as unknown as BarState;
  const view = render(<OsixiaAtollBar output="A" snapshot={{connected: true, state: s} as never}/>);
  try { return {text: document.body.textContent ?? '', button: document.querySelector('button[aria-label="Anomalie · voir quoi faire"]')}; } finally { view.unmount(); }
};

test('a grave problem is one word on the bar', () => {
  const {text, button} = bar({anomaly: true});
  assert.ok(text.includes('Anomalie'));
  assert.ok(button);
  assert.ok(!text.includes('USB'));
});

test('without it, no anomaly on the bar', () => {
  const {text, button} = bar({});
  assert.ok(!text.includes('Anomalie'));
  assert.equal(button, null);
});

test('little room says how much is left, and leads to where something can be freed', () => {
  const low = {kind: 'storage-low', free: 8_500_000_000, bad: true} as AboutProblem;
  let text = banner(state(low));
  assert.ok(text.includes('Il reste peu de place sur cet ordinateur : 8,5 Go.'));
  assert.ok(!text.includes('Libérer de la place') && !text.includes('Voir les anciennes versions'));
  text = banner(state({...low, ownSpace: true}, {isletUpdates: {previous: [{id: 'islet-00000001'}]} as unknown as State['isletUpdates']}));
  assert.ok(text.includes('dans votre espace : 8,5 Go'));
  assert.ok(text.includes('Voir les anciennes versions'));
  text = banner(state(low, {adminShown: true, admin: {available: true, protected: false} as State['admin']}));
  assert.ok(text.includes('Libérer de la place'));
});

test('almost no room says the islets are paused only when they are', () => {
  const full = {kind: 'storage-full', free: 1_900_000_000, bad: true} as AboutProblem;
  assert.ok(banner(state(full, {storagePaused: ['islet-00000001']})).includes('Vos îlots sont en pause'));
  const text = banner(state(full));
  assert.ok(text.includes('presque plus de place') && !text.includes('Vos îlots sont en pause'));
});
