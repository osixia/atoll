import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { TooltipProvider } from '@/components/ui/tooltip';
import { RemoveIsletDialog } from '@/components/remove-islet-dialog';

test('removal requires confirmation and a known state, and a refusal leaves the question open', async () => {
  const calls: string[] = [];
  window.go = {desktop: {API: {RemoveIslet: async (id: string) => {
    calls.push(id);
    if (calls.length === 1) throw new Error('Retrait refusé.');
  }} as unknown as ReturnType<typeof api>}};
  const page = (status: EnvironmentStatus['state']) => <TooltipProvider><RemoveIsletDialog busy={false}
    environment={{id: 'islet-1', name: 'Travail', state: status, imported: true} as EnvironmentStatus}
    state={{admin: {available: true, protected: false}} as State}/></TooltipProvider>;
  const button = (text: string) => {
    const item = [...document.querySelectorAll('button')].find(b => b.textContent === text);
    assert.ok(item, text);
    return item;
  };
  const view = render(page('unknown'));
  try {
    assert.ok(button('Retirer cet îlot').disabled);
    view.rerender(page('off'));
    act(() => button('Retirer cet îlot').click());
    assert.match(document.body.textContent ?? '', /Retirer Travail/);
    view.rerender(page('unknown'));
    assert.ok(button('Retirer').disabled);
    act(() => button('Annuler').click());
    assert.deepEqual(calls, []);
    view.rerender(page('absent'));
    act(() => button('Retirer cet îlot').click());
    await act(async () => button('Retirer').click());
    assert.deepEqual(calls, ['islet-1']);
    assert.match(document.body.textContent ?? '', /Retrait refusé/);
    await act(async () => button('Retirer').click());
    assert.deepEqual(calls, ['islet-1', 'islet-1']);
    assert.equal(document.querySelector('[role="dialog"]'), null);
  } finally {
    view.unmount();
    delete window.go;
  }
});
