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
    assert.deepEqual(sent, [['web', 'office', 7]]);
    view.rerender(panel(8));
    assert.equal(button(), null);
  } finally { view.unmount(); delete window.go; }
});
