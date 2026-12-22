import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { MiniFiles } from '@/components/mini-files';
import { OsixiaAtollBar } from '@/components/osixia-atoll-bar';
import { api, barApi, type BarSnapshot, type State } from '@/bridge';

const source = {id: 'web', name: 'Internet', color: '#2563eb', state: 'running'};

test('a pending offer opens from the bar for the right source', () => {
  const calls: string[] = [];
  window.go = {desktop: {BarAPI: {OpenFiles: async (id: string) => { calls.push(id); }} as unknown as ReturnType<typeof barApi>}};
  const snapshot = {connected: true, state: {
    shown: {screen: source}, indicators: {screen: {files: [{source: source.id, state: 'pending'}]}},
    audio: {}, microphone: {}, power: {source: 'mains'},
  }} as unknown as BarSnapshot;
  const view = render(<OsixiaAtollBar snapshot={snapshot} output="screen"/>);
  try {
    assert.deepEqual(calls, []);
    const button = view.container.querySelector<HTMLButtonElement>('button[aria-label^="Fichiers à envoyer"]');
    assert.equal(button?.textContent, 'Fichiers à envoyer');
    act(() => button!.click());
    assert.deepEqual(calls, ['web']);
  } finally { view.unmount(); delete window.go; }
});

test('only the offer opened by the person enables sending', () => {
  const sent: unknown[][] = [];
  window.go = {desktop: {API: {SendFiles: async (...args: unknown[]) => { sent.push(args); }} as unknown as ReturnType<typeof api>}};
  const panel = (revision: number) => <MiniFiles busy={false} run={action => action()} state={{
    filesSource: source.id, filesRevision: 7, fileSending: {enabled: true, available: true, noSend: [], noReceive: []},
    fileOffers: [{source: source.id, offerId: 1, revision, name: 'rapport.pdf', size: 1024, items: 1, files: 1}],
    environments: [source, {id: 'office', name: 'Bureau', color: '#ca8a04', state: 'off'}], environmentGroups: {},
  } as unknown as State}/>;
  const view = render(panel(7));
  try {
    const button = () => view.container.querySelector<HTMLButtonElement>('button[aria-label="Envoyer vers Bureau"]');
    assert.ok(button());
    assert.ok(!button()!.classList.contains('opacity-0'));
    assert.equal(sent.length, 0);
    act(() => button()!.click());
    assert.deepEqual(sent, [['web', 'office', 7, false]]);
    view.rerender(panel(8));
    assert.equal(button(), null);
  } finally { view.unmount(); delete window.go; }
});

// « Rendre sûr »: chosen at the confirmation, sent with the destination;
// on and locked when every destination imposes it; absent when this
// computer cannot make a send safe and nothing imposes it.
test('the person makes a send safe, or the rules impose it', () => {
  const sent: unknown[][] = [];
  window.go = {desktop: {API: {SendFiles: async (...args: unknown[]) => { sent.push(args); }} as unknown as ReturnType<typeof api>}};
  const panel = (rules: object) => <MiniFiles busy={false} run={action => action()} state={{
    filesSource: source.id, filesRevision: 7, fileSending: {enabled: true, available: true, noSend: [], noReceive: [], ...rules},
    fileOffers: [{source: source.id, offerId: 1, revision: 7, name: 'rapport.pdf', size: 1024, items: 1, files: 1}],
    environments: [source, {id: 'office', name: 'Bureau', color: '#ca8a04', state: 'off'}], environmentGroups: {},
  } as unknown as State}/>;
  const view = render(panel({makeSafeAvailable: true}));
  try {
    const toggle = () => view.container.querySelector<HTMLButtonElement>('button[role="switch"][aria-label="Rendre sûr"]');
    assert.ok(view.container.textContent?.includes('seules ses pages arrivent, sous forme d’images'));
    assert.equal(toggle()?.getAttribute('aria-checked'), 'false');
    act(() => toggle()!.click());
    act(() => view.container.querySelector<HTMLButtonElement>('button[aria-label="Envoyer vers Bureau"]')!.click());
    assert.deepEqual(sent, [['web', 'office', 7, true]]);
    view.rerender(panel({makeSafeAvailable: true, makeSafe: ['office']}));
    assert.equal(toggle()?.getAttribute('aria-checked'), 'true');
    assert.ok(toggle()?.disabled);
    assert.ok(view.container.textContent?.includes('Imposé par l’administrateur.'));
    view.rerender(panel({makeSafeAvailable: false}));
    assert.equal(toggle(), null);
  } finally { view.unmount(); delete window.go; }
});

test('a send made safe says the page being converted, and the files left out', () => {
  const offer = {source: source.id, offerId: 1, revision: 7, name: 'rapport.pdf', size: 1024, items: 1, files: 1, destination: 'office', makeSafe: true, page: 2, pages: 5, entries: 0, bytes: 512, outcome: ''};
  const panel = (o: object) => <MiniFiles busy={false} run={action => action()} state={{
    filesSource: source.id, filesRevision: 7, fileSending: {enabled: true, available: true, noSend: [], noReceive: []},
    fileOffers: [{...offer, ...o}], homeCards: 'sober',
    environments: [source, {id: 'office', name: 'Bureau', color: '#ca8a04', state: 'running'}], environmentGroups: {},
  } as unknown as State}/>;
  const view = render(panel({}));
  try {
    assert.ok(view.container.textContent?.includes('Rendu sûr : page 2 sur 5'));
    view.rerender(panel({outcome: 'sent', leftOut: 2}));
    assert.ok(view.container.textContent?.includes('2 fichiers n’ont pas pu être rendus sûrs'));
    view.rerender(panel({outcome: 'conversionFailed', retry: true}));
    assert.ok(view.container.textContent?.includes('n’a pas pu être rendu sûr'));
  } finally { view.unmount(); }
});
