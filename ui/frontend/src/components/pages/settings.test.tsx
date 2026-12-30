import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import type { Panel, State } from '@/bridge';
import { pageNotice, SettingsPage } from './settings';

const base = {
  networks: [{id: 'a', name: 'Maison', active: true}], ethernet: [], internet: 'full', audio: {volume: 50, muted: false}, devices: [], environments: [],
  power: {source: 'battery', battery: {measured: true, percentage: 82, low: false}}, isletUpdates: {checked: true},
};
const state = (change = {}) => ({...base, ...change}) as unknown as State;

test('the tiles open their page and tell no state while all is well', () => {
  const opened: Panel[] = [];
  const view = render(<SettingsPage state={state()} navigate={panel => opened.push(panel)}/>);
  try {
    const tiles = [...view.container.querySelectorAll('button')];
    for (const tile of tiles) act(() => tile.click());
    assert.deepEqual(opened, ['space', 'network', 'energy', 'sound', 'screen', 'devices', 'updates', 'input', 'protection']);
    for (const tile of tiles.slice(1)) assert.ok(tile.querySelector('svg'), `${tile.textContent} has its icon`);
    assert.doesNotMatch(view.container.textContent ?? '', /Maison|82|Aucune/);
  } finally { view.unmount(); }
});

test('the tile of the space gives the name of the person, when there is one', () => {
  const page = (name: string) => <SettingsPage navigate={() => {}} state={state({personsAddable: true, persons: [{id: 'a', name, open: true}]})}/>;
  const view = render(page('Lucie'));
  const space = () => view.container.querySelector('button')!.textContent ?? '';
  try {
    assert.match(space(), /^\S*LucieCode/);
    view.rerender(page(''));
    assert.match(space(), /Mon espaceCode/);
  } finally { view.unmount(); }
});

test('a tile speaks only when its page has something to do', () => {
  const battery = (change: object) => ({power: {battery: {measured: true, percentage: 8, low: true, ...change}}});
  const device = {connected: true, allowed: ['web'], kind: 'storage'};
  const environments = [{id: 'web', state: 'running'}];
  const cases: [Panel, object, string | undefined, string?][] = [
    ['network', {}, undefined],
    ['network', {internet: 'limited'}, 'Pas d’Internet', 'warning'],
    ['network', {internet: 'portal'}, 'Page de connexion à remplir', 'warning'],
    ['network', {internet: 'limited', networks: []}, undefined],
    ['energy', battery({}), 'Batterie faible', 'warning'],
    ['energy', battery({onMains: true}), undefined],
    // The islet of a device is chosen in the bar, not on the page.
    ['devices', {devices: [device], environments}, undefined],
    ['devices', {devices: [{connected: true, allowed: [], lend: 'waiting'}]}, 'Un périphérique attend', 'warning'],
    ['devices', {devices: [{connected: true, allowed: [], waiting: true}]}, 'Un clavier attend', 'warning'],
    ['updates', {}, undefined],
    ['updates', {systemUpdate: {version: '2026.12.16'}}, '1 mise à jour disponible', 'info'],
    ['updates', {systemUpdate: {restartNeeded: true}}, 'Redémarrer pour mettre à jour', 'restart'],
  ];
  for (const [panel, change, text, kind] of cases) {
    const notice = pageNotice(state(change), panel);
    assert.deepEqual([notice?.text, notice?.kind], [text, kind], `${panel} ${JSON.stringify(change)}`);
  }
});
