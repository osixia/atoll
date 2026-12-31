import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { AddIsletDialog } from '@/components/add-islet-dialog';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type State } from '@/bridge';

const click = async (label: string) => {
  const button = [...document.querySelectorAll('button')].find(b => b.textContent?.trim().startsWith(label));
  assert.ok(button && !button.disabled, label);
  await act(async () => button.click());
};
const typeIn = (selector: string, value: string) => act(() => {
  const field = document.querySelector<HTMLInputElement>(selector);
  assert.ok(field);
  field.focus();
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value')?.set?.call(field, value);
  field.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true}));
});

for (const restricted of [false, true]) test('personal catalog approval, private=' + restricted, async () => {
  const calls: string[][] = [];
  const host = 'catalog.example.org';
  window.go = {desktop: {API: {
    IsletSources: async () => ({catalog: 'un catalogue'}),
    CatalogIslets: async () => ({canTrust: true, catalogs: []}),
    PreviewCatalog: async (...args: string[]) => {
      calls.push(args);
      if (restricted && !args[1]) return {host, private: true, id: 'server'};
      return {host, private: false, id: 'publisher', publisher: 'atelier', name: 'Atelier', examples: ['Dessin'], islets: 1};
    },
    TrustCatalog: async (...args: string[]) => {calls.push(args);},
  } as unknown as ReturnType<typeof api>}};
  const state = {admin: {available: true, protected: false}} as State;
  const view = render(<TooltipProvider><AddIsletDialog state={state}/></TooltipProvider>);
  try {
    await click('Ajouter');
    await click('Depuis un catalogue');
    await click('Ajouter un catalogue');
    assert.equal(document.querySelectorAll('input').length, 1);
    typeIn('input', host);
    await click('Continuer');
    assert.deepEqual(calls, [[host, '', '']]);
    assert.ok(document.body.textContent?.includes(host));
    if (restricted) {
      typeIn('input[type=password]', 'example');
      assert.equal(calls.length, 1);
      await click('Envoyer le jeton');
      assert.deepEqual(calls[1], [host, 'server', 'example']);
    }
    assert.ok(document.body.textContent?.includes('Dessin'));
    assert.equal(document.querySelector('input[type=password]'), null);
    await click('Faire confiance et ajouter');
    assert.deepEqual(calls[calls.length - 1], ['publisher', restricted ? 'example' : '']);
  } finally { view.unmount(); delete window.go; }
});

test('a partial catalog shows which islets need a download', async () => {
  const item = {source: 'computer-0', version: '1', system: 'linux', size: 1024, tags: []};
  window.go = {desktop: {API: {
    IsletSources: async () => ({catalog: 'un catalogue'}),
    CatalogIslets: async () => ({available: true, catalogs: [{
      source: item.source, computer: true, islets: [
        {...item, id: 'internet', name: 'Internet', download: false},
        {...item, id: 'bureau', name: 'Bureau', download: true},
      ],
    }]}),
  } as unknown as ReturnType<typeof api>}};
  const state = {admin: {available: true, protected: false}} as State;
  const view = render(<TooltipProvider><AddIsletDialog state={state}/></TooltipProvider>);
  try {
    await click('Ajouter');
    await click('Depuis un catalogue');
    const rows = [...document.querySelectorAll('[data-slot="item"]')].map(row => row.textContent ?? '');
    assert.ok(rows.some(row => row.includes('Internet') && row.includes('à copier')));
    assert.ok(rows.some(row => row.includes('Bureau') && row.includes('à télécharger')));
  } finally { view.unmount(); delete window.go; }
});

test('what the person will no longer be able to do is told before adding, from a catalog and from a file', async () => {
  const item = {source: 'osixia', version: '2', system: 'linux', size: 1024, tags: []};
  const file = {local: true, busId: '', path: 'bureau.atoll', size: 1024, name: 'bureau.atoll', device: 'cet ordinateur'};
  window.go = {desktop: {API: {
    IsletSources: async () => ({catalog: 'un catalogue'}),
    CatalogIslets: async () => ({available: true, catalogs: [{source: 'osixia', islets: [
      {...item, id: 'internet', name: 'Internet'},
      {...item, id: 'bureau', name: 'Bureau', noRemoval: true},
      {...item, id: 'etudes', name: 'Études', noReset: true, noRemoval: true},
    ]}]}),
    IsletFiles: async () => ({available: true, files: [file], unreadable: []}),
    PreviewIslet: async () => ({name: 'Bureau', system: 'linux', size: 1024, verified: false, noReset: true}),
  } as unknown as ReturnType<typeof api>}};
  const view = render(<TooltipProvider><AddIsletDialog state={{admin: {available: true, protected: false}} as State}/></TooltipProvider>);
  try {
    await click('Ajouter');
    await click('Depuis un catalogue');
    const row = (name: string) => [...document.querySelectorAll('[data-slot="item"]')].map(r => r.textContent ?? '').find(r => r.includes(name)) ?? '';
    assert.doesNotMatch(row('Internet'), /administrateur/);
    assert.match(row('Bureau'), /Une fois ajouté, seul l’administrateur pourra retirer cet îlot\./);
    assert.match(row('Études'), /seul l’administrateur pourra retirer ou réinitialiser cet îlot\./);
    await click('Retour');
    await click('Depuis un fichier');
    await act(async () => document.querySelector<HTMLButtonElement>('[role="radio"]')!.click());
    await click('Continuer');
    assert.match(document.body.textContent ?? '', /Une fois ajouté, seul l’administrateur pourra réinitialiser cet îlot\./);
  } finally { view.unmount(); delete window.go; }
});

test('an islet is added to the archipelago of the button', async () => {
  const added: unknown[][] = [];
  window.go = {desktop: {API: {
    IsletSources: async () => ({catalog: 'un catalogue'}),
    CatalogIslets: async () => ({available: true, catalogs: [{source: 'osixia', islets: [
      {source: 'osixia', id: 'internet', name: 'Internet', version: '2', system: 'linux', size: 1024, tags: []},
    ]}]}),
    AddCatalogIslet: async (...args: unknown[]) => { added.push(args); return 'internet-2'; },
  } as unknown as ReturnType<typeof api>}};
  const state = {admin: {available: true, protected: false}} as State;
  const view = render(<TooltipProvider><AddIsletDialog state={state} group="2"/></TooltipProvider>);
  try {
    await click('Ajouter');
    await click('Depuis un catalogue');
    const row = [...document.querySelectorAll('[data-slot="item"]')].find(r => r.textContent?.includes('Internet'));
    const add = row?.querySelector('button');
    assert.ok(add);
    await act(async () => add.click());
    assert.deepEqual(added, [['osixia', 'internet', '2', '', '2']]);
  } finally { view.unmount(); delete window.go; }
});
