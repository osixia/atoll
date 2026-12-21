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
  const view = render(<TooltipProvider><AddIsletDialog prominent state={state}/></TooltipProvider>);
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
  const view = render(<TooltipProvider><AddIsletDialog prominent state={state}/></TooltipProvider>);
  try {
    await click('Ajouter');
    await click('Depuis un catalogue');
    const rows = [...document.querySelectorAll('[data-slot="item"]')].map(row => row.textContent ?? '');
    assert.ok(rows.some(row => row.includes('Internet') && row.includes('à copier')));
    assert.ok(rows.some(row => row.includes('Bureau') && row.includes('à télécharger')));
  } finally { view.unmount(); delete window.go; }
});
