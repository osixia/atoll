import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import type { api, State } from '@/bridge';
import { SiteHeader } from '@/components/site-header';
import { TooltipProvider } from '@/components/ui/tooltip';

// The one person of a computer installed with our ISO, never named, still
// reaches the administrator mode, which alone gives a name.
test('without a name, the menu of the person is « Mon compte »', async () => {
  window.go = {desktop: {API: new Proxy({}, {get: () => async () => undefined}) as unknown as ReturnType<typeof api>}};
  const state = (name: string) => ({
    admin: {available: true, protected: true, open: false, until: 0, retryAfter: 0}, devices: [], environments: [], environmentColors: {},
    personsAddable: true, persons: [{id: '5f0c1a2b3d4e6f70', name, open: true, admitted: true}],
  }) as unknown as State;
  const header = (name: string) => <TooltipProvider><SiteHeader panel="home" navigate={() => {}} state={state(name)} busy={false} run={action => action()}/></TooltipProvider>;
  const button = (label: string) => [...document.querySelectorAll('button')].find(b => b.textContent?.trim() === label);
  const unnamed = render(header(''));
  try {
    assert.ok(button('Mon compte'));
    await act(async () => button('Mon compte')!.click());
    assert.match(document.body.textContent ?? '', /Mode administrateur/);
  } finally { unnamed.unmount(); }
  const named = render(header('Lucie'));
  try {
    assert.ok(button('Lucie'));
    assert.equal(button('Mon compte'), undefined);
  } finally { named.unmount(); }
});
