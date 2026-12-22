import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { StateBanner } from '@/components/about';
import type { AboutReport, State } from '@/bridge';

const report: AboutReport = {checkedAt: 1, components: []};
const state = (extra: Partial<State>) => ({ethernet: [{connected: true}], wifiRadio: {enabled: false}, networks: [], tunnels: [], devices: [], ...extra}) as unknown as State;
const banner = (s: State) => {
  const view = render(<StateBanner state={s} report={report} failed={false} busy={false} run={async action => action()}/>);
  try { return document.body.textContent ?? ''; } finally { view.unmount(); }
};

test('a Linux this version does not declare is said in the state of the computer, nothing to do', () => {
  const text = banner(state({unsupportedLinux: true}));
  assert.ok(text.includes('Cette version de Linux n’est pas encore prise en charge par Atoll.'));
  assert.ok(text.includes('Certaines fonctions peuvent ne pas marcher.'));
  assert.equal(document.querySelector('button'), null);
});

test('without it, all is well', () => {
  const text = banner(state({}));
  assert.ok(text.includes('Tout fonctionne.'));
  assert.ok(!text.includes('Linux'));
});

test('a problem of the computer comes before it', () => {
  const text = banner(state({unsupportedLinux: true, ethernet: []}));
  assert.ok(text.includes('Cet ordinateur n’a pas de réseau.'));
  assert.ok(!text.includes('Cette version de Linux'));
});
