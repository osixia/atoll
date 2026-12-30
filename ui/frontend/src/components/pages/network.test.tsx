import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { State } from '@/bridge';
import { NetworkPage } from './network';

test('the page explains the « Pas d’Internet » of its tile, only once joined', () => {
  const page = (change = {}) => <TooltipProvider><NetworkPage busy={false} run={async () => {}} state={{
    networks: [{id: 'a', name: 'Maison', active: true}], ethernet: [], internet: 'full', wifiRadio: {available: true, enabled: true}, portal: {}, tunnels: [], environments: [], ...change,
  } as unknown as State}/></TooltipProvider>;
  const view = render(page());
  const said = () => /Pas d’Internet/.test(view.container.textContent ?? '');
  try {
    assert.equal(said(), false);
    view.rerender(page({internet: 'limited'}));
    assert.equal(said(), true);
    assert.match(view.container.textContent ?? '', /Essayez un autre réseau, ou redémarrez la box/);
    view.rerender(page({internet: 'limited', networks: []}));
    assert.equal(said(), false);
  } finally { view.unmount(); }
});
