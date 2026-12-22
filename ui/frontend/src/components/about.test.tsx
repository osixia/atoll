import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { StateBanner } from '@/components/about';
import { OsixiaAtollBar } from '@/components/osixia-atoll-bar';
import type { AboutProblem, AboutReport, BarState, State } from '@/bridge';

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

test('the lock of the modules not set asks for a restart', () => {
  const text = banner(state({kind: 'modules', bad: true}));
  assert.ok(text.includes('La protection de cet ordinateur est réduite.'));
  assert.ok(text.includes('Redémarrez cet ordinateur. Si cela recommence, demandez à l’administrateur.'));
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
