import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act, type ReactNode } from 'react';
import { render as draw } from '@/test/dom';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, EnvironmentOperation, EnvironmentStatus, State } from '@/bridge';
import { HomePage } from '@/components/pages/home';
import { StuckNotice } from '@/components/environment-controls';
import { EnvironmentMenu } from '@/components/environment-menu';

// An islet that does not close: the close waits on behind, so its operation
// stays under way while the question of forcing it is asked.
const render = (node: ReactNode) => {
  const wrap = (child: ReactNode) => <TooltipProvider>{child}</TooltipProvider>;
  const view = draw(wrap(node));
  return {...view, rerender: (next: ReactNode) => view.rerender(wrap(next))};
};
const run = (action: () => Promise<void>) => action();
const buttons = (text: string) => [...document.querySelectorAll('button')].filter(b => b.textContent === text);
const islet = (operation: EnvironmentOperation, stuck: boolean, state = 'running') =>
  ({id: 'travail', name: 'Travail', color: '#8844cc', icon: 'terminal', state, shown: false, operation, stuck}) as unknown as EnvironmentStatus;
const page = (e: EnvironmentStatus) => ({
  environments: [e], environmentGroups: {}, environmentScreens: {}, environmentMaxScreens: {}, environmentMultiScreen: {}, environmentBackground: {},
  screens: [], devices: [], groupNames: {}, groupReleases: {}, isletChangesRefused: true, homeCards: 'sober', admin: {available: true, protected: false, open: false},
} as unknown as State);
const forced = () => {
  const calls: string[] = [];
  window.go = {desktop: {API: {ForceCloseEnvironment: async (id: string) => { calls.push(id); }} as unknown as ReturnType<typeof api>}};
  return calls;
};

test('the home card offers to force a close that waits, whatever waits for it', async () => {
  const calls = forced();
  const home = (e: EnvironmentStatus) => <HomePage state={page(e)} busy={false} run={run} navigate={() => {}}/>;
  const view = render(home(islet('closing', false)));
  try {
    assert.equal(buttons('Forcer la fermeture').length, 0);
    for (const operation of ['closing', 'releasing', 'saving'] as const) {
      view.rerender(home(islet(operation, true)));
      assert.match(view.container.textContent ?? '', /Ne s’est pas fermé/);
      assert.equal(buttons('Ouvrir').length, 0);
      assert.equal(buttons('Forcer la fermeture')[0]?.disabled, false, operation);
    }
    await act(async () => buttons('Forcer la fermeture')[0].click());
    assert.match(document.querySelector('[role=dialog]')?.textContent ?? '', /ce qui n’est pas enregistré sera perdu/);
    assert.deepEqual(calls, []);
    await act(async () => buttons('Forcer la fermeture').slice(-1)[0].click());
    assert.deepEqual(calls, ['travail']);
    // Closed by itself with the question open, nothing more is asked.
    await act(async () => buttons('Forcer la fermeture')[0].click());
    assert.ok(document.querySelector('[role=dialog]'));
    view.rerender(home(islet('', false, 'off')));
    assert.equal(document.querySelector('[role=dialog]'), null);
    view.rerender(home(islet('', false)));
    assert.equal(document.querySelector('[role=dialog]'), null);
  } finally { view.unmount(); delete window.go; }
});

test('the menu of an islet held by its close opens to force it', () => {
  const menu = (e: EnvironmentStatus) => <EnvironmentMenu environment={e} state={page(e)} busy run={run} openEverywhere={() => {}}/>;
  const trigger = () => document.querySelector<HTMLButtonElement>('button[aria-label="Autres actions pour Travail"]');
  const view = render(menu(islet('closing', false)));
  try {
    assert.equal(trigger()?.disabled, true);
    view.rerender(menu(islet('closing', true)));
    assert.equal(trigger()?.disabled, false);
  } finally { view.unmount(); }
});

test('a question that waits for the close offers to force it', async () => {
  const calls = forced();
  const view = render(<StuckNotice environment={islet('saving', false)} run={run}/>);
  try {
    assert.equal(view.container.textContent, '');
    view.rerender(<StuckNotice environment={islet('saving', true)} run={run}/>);
    await act(async () => buttons('Forcer la fermeture')[0].click());
    await act(async () => buttons('Forcer la fermeture').slice(-1)[0].click());
    assert.deepEqual(calls, ['travail']);
  } finally { view.unmount(); delete window.go; }
});
