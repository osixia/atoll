import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { PolicyCatalogsSection } from '@/components/policy-catalogs';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type State } from '@/bridge';

const button = (text: string) => {
  const found = [...document.querySelectorAll('button')].find(b => b.textContent?.trim() === text);
  assert.ok(found, text);
  return found;
};
const tick = async () => { for (let i = 0; i < 5; i++) { await new Promise<void>(resolve => setImmediate(resolve)); act(() => {}); } };
const typeIn = (field: HTMLInputElement, value: string) => act(() => {
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value')?.set?.call(field, value);
  field.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true}));
});

// The access of a private catalog is only ever written: shown as set,
// replaced by a new one typed in an empty field, never read back.
test('the access of a private catalog of the policy is written, never shown', async () => {
  const calls: unknown[][] = [];
  window.go = { desktop: { API: {
    SetPolicyCatalogToken: async (...args: unknown[]) => { calls.push(['token', ...args]); },
    RemovePolicyCatalog: async (...args: unknown[]) => { calls.push(['remove', ...args]); },
  } as unknown as ReturnType<typeof api> } };
  const state = {admin: {available: true, protected: true, open: true}, persons: [{id: 'alice', open: true, name: 'Alice', admitted: true}],
    policyCatalogs: [{publisher: 'prive', name: 'Catalogue de l’atelier', url: 'https://islets.prive.example/v1/catalog.json'}]} as unknown as State;
  const view = render(<TooltipProvider><PolicyCatalogsSection state={state} busy={false} run={async action => { await action(); }}/></TooltipProvider>);
  try {
    assert.ok(document.body.textContent?.includes('Des îlots en plus pour Alice'));
    assert.ok(document.body.textContent?.includes('Jeton d’accès réglé'));
    act(() => button('Changer le jeton').click());
    const field = document.querySelector<HTMLInputElement>('input[type="password"]');
    assert.ok(field);
    assert.equal(field.value, '');
    assert.equal(button('Enregistrer').disabled, true);
    typeIn(field, 'deploy:nouveau');
    act(() => button('Enregistrer').click());
    await tick();
    assert.deepEqual(calls, [['token', 'prive', 'deploy:nouveau']]);
    act(() => button('Retirer').click());
    await tick();
    assert.deepEqual(calls[1], ['remove', 'prive']);
  } finally { view.unmount(); delete window.go; }
});

test('the organization can leave token renewal available on a locked catalog', () => {
  const panel = (catalogs?: 'person' | 'all', catalogTokens?: 'person' | 'all') => {
    const state = {
      admin: {available: true, protected: true, open: true}, persons: [{id: 'p1', open: true}],
      locked: {publicCatalogs: 'all', catalogs, catalogTokens},
      policyCatalogs: [{publisher: 'prive', name: 'Privé', url: 'https://example.org/catalog.json'}],
    } as unknown as State;
    return <TooltipProvider><PolicyCatalogsSection state={state} busy={false} run={async action => action()}/></TooltipProvider>;
  };
  const view = render(panel());
  try {
    assert.equal(button('Ajouter un catalogue').disabled, false);
    assert.equal(button('Retirer').disabled, false);
    assert.equal(button('Changer le jeton').disabled, false);
    view.rerender(panel('person', 'person'));
    assert.equal(button('Retirer').disabled, false);
    view.rerender(panel('all'));
    assert.equal(button('Ajouter un catalogue').disabled, true);
    assert.equal(button('Retirer').disabled, true);
    assert.equal(button('Changer le jeton').disabled, false);
    act(() => button('Changer le jeton').click());
    const pending = document.querySelector<HTMLInputElement>('input[type="password"]');
    assert.ok(pending);
    typeIn(pending, 'deploy:provisoire');
    assert.equal(button('Enregistrer').disabled, false);
    view.rerender(panel('all', 'all'));
    assert.equal(document.querySelector('input[type="password"]'), null);
    assert.equal(button('Changer le jeton').disabled, true);
    assert.ok(document.body.textContent?.includes('Jeton d’accès fixé par votre organisation.'));
    view.rerender(panel('all', 'person'));
    assert.equal(button('Changer le jeton').disabled, false);
    assert.equal(document.querySelector('input[type="password"]'), null);
    act(() => button('Changer le jeton').click());
    assert.equal(document.querySelector<HTMLInputElement>('input[type="password"]')?.value, '');
    assert.equal(button('Enregistrer').disabled, true);
  } finally { view.unmount(); }
});
