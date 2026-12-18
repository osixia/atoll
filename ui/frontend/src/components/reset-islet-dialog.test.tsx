import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { TooltipProvider } from '@/components/ui/tooltip';
import { ResetIsletDialog } from '@/components/reset-islet-dialog';

test('reset needs administration and explicit confirmation of the irreversible loss', async () => {
  const calls: string[] = [];
  window.go = {desktop: {API: {ResetIslet: async (id: string) => {
    calls.push(id);
    if (calls.length === 1) throw new Error('Réinitialisation refusée.');
  }} as unknown as ReturnType<typeof api>}};
  const page = (status: EnvironmentStatus['state'], locked = false) => <TooltipProvider>
    <ResetIsletDialog environment={{id: 'islet-1', name: 'Travail', state: status, imported: true} as EnvironmentStatus}
      state={{admin: {available: true, protected: locked, open: false}} as State}
      busy={false} run={action => action()} onReset={() => {}}/>
  </TooltipProvider>;
  const button = (text: string) => {
    const item = [...document.querySelectorAll('button')].find(b => b.textContent === text);
    assert.ok(item, text);
    return item;
  };
  const view = render(page('off', true));
  try {
    act(() => button('Réinitialiser cet îlot').click());
    assert.match(document.body.textContent ?? '', /Code administrateur/);
    assert.doesNotMatch(document.body.textContent ?? '', /Réinitialiser Travail/);
    act(() => button('Annuler').click());
    view.rerender(page('running'));
    act(() => button('Réinitialiser cet îlot').click());
    const warning = document.querySelector('[role="dialog"]')?.textContent ?? '';
    assert.match(warning, /définitivement/);
    assert.match(warning, /réglages de démarrage et les clés/);
    assert.match(warning, /Toutes les sauvegardes de la version actuelle de Travail seront supprimées/);
    assert.match(warning, /ne fera pas de sauvegarde/);
    assert.ok(button('Fermer et réinitialiser'));
    view.rerender(page('unknown'));
    assert.ok(button('Réinitialiser').disabled);
    act(() => button('Annuler').click());
    assert.deepEqual(calls, []);
    view.rerender(page('off'));
    act(() => button('Réinitialiser cet îlot').click());
    await act(async () => button('Réinitialiser').click());
    assert.match(document.body.textContent ?? '', /Réinitialisation refusée/);
    await act(async () => button('Réinitialiser').click());
    assert.deepEqual(calls, ['islet-1', 'islet-1']);
    assert.equal(document.querySelector('[role="dialog"]'), null);
  } finally {
    view.unmount();
    delete window.go;
  }
});
