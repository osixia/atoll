import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type State } from '@/bridge';
import { TimeServersSection } from '@/components/pages/time-servers';

test('time sources on the ISO follow the administrator and organization locks', async () => {
  const calls: unknown[][] = [];
  window.go = {desktop: {API: {
    SetTimeServers: async (...args: unknown[]) => {calls.push(args);},
  } as unknown as ReturnType<typeof api>}};
  const run = async (action: () => Promise<void>) => {await action();};
  const section = (state: unknown) => <TimeServersSection state={state as State} busy={false} run={run}/>;
  const button = (text: string) => Array.from(document.querySelectorAll('button')).find(b => b.textContent === text);
  const timeServers = {names: ['time.example.org'], defaults: ['clock.example.org'], imposed: true};
  const admin = {available: true, protected: false};
  const view = render(section({}));
  try {
    assert.ok(!document.body.textContent?.includes('Serveurs d’heure'));
    view.rerender(section({timeServers}));
    assert.match(document.body.textContent ?? '', /par l’administrateur/);
    assert.ok(!button('Modifier'));
    view.rerender(section({timeServers, admin, adminShown: true, locked: {timeServers: 'all'}}));
    assert.match(document.body.textContent ?? '', /par votre organisation/);
    assert.ok(!button('Modifier'));
    view.rerender(section({timeServers, admin, adminShown: true, locked: {timeServers: 'person'}}));
    assert.ok(button('Modifier'));
    view.rerender(section({timeServers: {...timeServers, imposed: false}}));
    act(() => button('Modifier')!.click());
    assert.equal(document.querySelector<HTMLInputElement>('#time-server-0')?.value,'time.example.org');
    assert.ok(!document.querySelector('#fixed-time-servers'));
    act(() => button('Reprendre les serveurs par défaut')!.click());
    await act(async () => button('Enregistrer')!.click());
    assert.deepEqual(calls, [[{names: [], ownAuthority: false, certificate: null},false,false]]);
  } finally {
    view.unmount();
    delete window.go;
  }
});
