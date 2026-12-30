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
test('the name of the person shows only in the menu of the brand', async () => {
  window.go = {desktop: {API: new Proxy({}, {get: () => async () => undefined}) as unknown as ReturnType<typeof api>}};
  const state = (name: string, more: Partial<State> = {}) => ({
    admin: {available: true, protected: true, open: false, until: 0, retryAfter: 0}, devices: [], environments: [], environmentColors: {},
    personsAddable: true, persons: [{id: '5f0c1a2b3d4e6f70', name, open: true, admitted: true}], ...more,
  }) as unknown as State;
  const opened: string[] = [];
  const header = (s: State) => <TooltipProvider><SiteHeader panel="home" navigate={panel => { opened.push(panel); }} state={s} busy={false} run={action => action()}/></TooltipProvider>;
  const trigger = () => document.querySelector<HTMLButtonElement>('[data-slot="popover-trigger"][aria-label^="Osixia Atoll"]')!;
  const text = () => document.body.textContent ?? '';
  for (const [name, shown] of [['', 'Mon espace'], ['Lucie', 'Lucie']]) {
    const view = render(header(state(name)));
    try {
      assert.ok(!text().includes(shown));
      assert.ok(!document.body.innerHTML.includes(shown), 'nor in a label');
      await act(async () => trigger().click());
      assert.ok(text().includes(shown));
      assert.match(text(), /Mode administrateur/);
      // The person, as a whole, leads to « Mon espace », and closes the menu.
      const space = [...document.querySelectorAll('button')].filter(b => b.textContent?.includes(shown));
      assert.equal(space.length, 1);
      await act(async () => space[0].click());
      assert.equal(opened.pop(), 'space');
      assert.ok(!text().includes(shown));
    } finally { view.unmount(); }
  }
  const open = render(header(state('Lucie', {admin: {available: true, protected: false, open: true} as State['admin'], adminShown: true})));
  try {
    assert.equal(trigger().getAttribute('aria-label'), 'Osixia Atoll, mode administrateur ouvert');
    assert.match(trigger().textContent ?? '', /Administrateur/);
    assert.ok(!text().includes('Lucie'));
  } finally { open.unmount(); }
});
