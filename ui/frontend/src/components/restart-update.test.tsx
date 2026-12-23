import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act, type ReactNode } from 'react';
import { render as draw } from '@/test/dom';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, EnvironmentStatus, State } from '@/bridge';
import { useOpenEnvironment } from '@/components/environment-controls';
import { PendingUpdates } from '@/components/pages/updates';
import { RestartNotice } from './restart-update';

const render = (node: ReactNode) => {
  const wrap = (child: ReactNode) => <TooltipProvider>{child}</TooltipProvider>;
  const view = draw(wrap(node));
  return {...view, rerender: (next: ReactNode) => view.rerender(wrap(next))};
};
const run = (action: () => Promise<void>) => action();
const buttons = (text: string) => [...document.querySelectorAll('button')].filter(b => b.textContent === text);
const until = new Date(2027, 0, 3, 14, 0).getTime();
const islet = (state: string) => ({id: 'travail', name: 'Travail', color: '#8844cc', state, shown: false}) as unknown as EnvironmentStatus;
const page = (system: object, environments: EnvironmentStatus[] = []) => ({
  devices: [], environments, screens: [], environmentScreens: {},
  systemUpdate: {prepared: '2027.1', prepareAllowed: true, checkedAt: 0, ...system},
  isletUpdates: {checked: true, updates: []},
} as unknown as State);

test('a version ready gives its date, and the home only from the last day', () => {
  const view = render(<PendingUpdates state={page({restartUntil: until})} busy={false} run={run}/>);
  try {
    assert.match(view.container.textContent ?? '', /Redémarrez avant le 3 janvier 2027/);
    assert.equal(buttons('Redémarrer').length, 1);
    view.rerender(<PendingUpdates state={page({})} busy={false} run={run}/>);
    assert.match(view.container.textContent ?? '', /prochain démarrage/);
    assert.equal(buttons('Redémarrer').length, 0);
    view.rerender(<RestartNotice state={page({restartUntil: until})} busy={false} run={run}/>);
    assert.equal(view.container.textContent, '');
    view.rerender(<RestartNotice state={page({restartUntil: until, restartSoon: true})} busy={false} run={run}/>);
    assert.ok(view.container.querySelector('[role=status]'));
    view.rerender(<RestartNotice state={page({restartUntil: until, restartSoon: true, restartNeeded: true})} busy={false} run={run}/>);
    assert.match(view.container.querySelector('[role=alert]')?.textContent ?? '', /ne peut plus s’ouvrir/);
  } finally { view.unmount(); }
});

test('restarting asks first when something is open', async () => {
  const calls: unknown[] = [];
  window.go = {desktop: {API: {Shutdown: async (...args: unknown[]) => { calls.push(args); }} as unknown as ReturnType<typeof api>}};
  const system = {restartUntil: until, restartSoon: true};
  const view = render(<RestartNotice state={page(system)} busy={false} run={run}/>);
  try {
    await act(async () => buttons('Redémarrer')[0].click());
    assert.deepEqual(calls, [[true, false]]);
    view.rerender(<RestartNotice state={page(system, [islet('running')])} busy={false} run={run}/>);
    await act(async () => buttons('Redémarrer')[0].click());
    assert.equal(calls.length, 1);
    assert.match(document.querySelector('[role=dialog]')?.textContent ?? '', /Enregistrez d’abord/);
    await act(async () => buttons('Redémarrer').slice(-1)[0].click());
    assert.equal(calls.length, 2);
  } finally { view.unmount(); delete window.go; }
});

test('past the delay, an islet off offers the restart, one paused opens', async () => {
  const calls: string[] = [];
  window.go = {desktop: {API: {
    UseEnvironmentHere: async () => { calls.push('open'); },
    Shutdown: async () => { calls.push('restart'); },
  } as unknown as ReturnType<typeof api>}};
  function Opener({state}: {state: string}) {
    const e = islet(state);
    const opener = useOpenEnvironment(e, page({restartUntil: until, restartSoon: true, restartNeeded: true}, [e]), run);
    return <><button onClick={() => opener.open()}>Ouvrir</button>{opener.dialog}</>;
  }
  const view = render(<Opener state="off"/>);
  try {
    await act(async () => buttons('Ouvrir')[0].click());
    assert.deepEqual(calls, []);
    await act(async () => buttons('Redémarrer')[0].click());
    assert.deepEqual(calls, ['restart']);
    view.rerender(<Opener state="paused"/>);
    await act(async () => buttons('Ouvrir')[0].click());
    assert.deepEqual(calls, ['restart', 'open']);
  } finally { view.unmount(); delete window.go; }
});
