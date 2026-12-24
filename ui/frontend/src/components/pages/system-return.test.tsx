import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act, type ReactNode } from 'react';
import { render as draw } from '@/test/dom';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, EnvironmentStatus, State } from '@/bridge';
import { UpdateDelaysSection } from '@/components/pages/administration';
import { PendingUpdates } from '@/components/pages/updates';

const render = (node: ReactNode) => {
  const wrap = (child: ReactNode) => <TooltipProvider>{child}</TooltipProvider>;
  const view = draw(wrap(node));
  return {...view, rerender: (next: ReactNode) => view.rerender(wrap(next))};
};
const run = (action: () => Promise<void>) => action();
const buttons = (text: string) => [...document.querySelectorAll('button')].filter(b => b.textContent === text);
const text = () => document.body.textContent ?? '';
const page = (system: object | undefined, environments: EnvironmentStatus[] = [], locked = {}) => ({
  devices: [], environments, screens: [], environmentScreens: {}, locked,
  systemUpdate: system && {prepareAllowed: true, returnAllowed: true, checkedAt: 1, ...system},
  isletUpdates: {checked: true, updates: []},
} as unknown as State);

// Going back to the version before (ARCHITECTURE.md 13.3, « Régressions
// découvertes tard »): always asked, the agent deciding.
test('the version before is offered, asked first, and said forbidden by who forbade it', async () => {
  const calls: unknown[] = [];
  window.go = {desktop: {API: {
    ReturnSystem: async (version: string) => { calls.push(version); },
    CancelSystemReturn: async () => { calls.push('cancel'); },
    InstallLeftSystem: async () => { calls.push('left'); },
  } as unknown as ReturnType<typeof api>}};
  const updates = (state: State) => <PendingUpdates detail state={state} busy={false} run={run}/>;
  const view = render(updates(page({})));
  try {
    assert.equal(buttons('Revenir à cette version…').length, 0);
    view.rerender(updates(page(undefined)));
    assert.equal(buttons('Revenir à cette version…').length, 0);
    const open = {id: 'travail', name: 'Travail', color: '#8844cc', state: 'running'} as unknown as EnvironmentStatus;
    view.rerender(updates(page({previous: '2026.12.1'}, [open])));
    await act(async () => buttons('Revenir à cette version…')[0].click());
    assert.deepEqual(calls, []);
    assert.match(document.querySelector('[role=dialog]')?.textContent ?? '', /2026\.12\.1.*va redémarrer.*Enregistrez d’abord/);
    await act(async () => buttons('Revenir et redémarrer')[0].click());
    assert.deepEqual(calls, ['2026.12.1']);
    view.rerender(updates(page({previous: '2026.12.1', returnAllowed: false})));
    assert.equal(buttons('Revenir à cette version…').length, 0);
    assert.match(text(), /interdit par l’administrateur/);
    view.rerender(updates(page({previous: '2026.12.1', returnAllowed: false}, [], {updateReturn: 'all'})));
    assert.match(text(), /interdit par votre organisation/);
    view.rerender(updates(page({returning: '2026.12.1'})));
    assert.equal(buttons('Redémarrer').length, 1);
    await act(async () => buttons('Annuler')[0].click());
    view.rerender(updates(page({left: '2026.12.2'})));
    await act(async () => buttons('Installer')[0].click());
    assert.deepEqual(calls, ['2026.12.1', 'cancel', 'left']);
    view.rerender(updates(page({failed: '2026.12.1', returnFailed: true})));
    assert.match(text(), /garde sa version actuelle/);
    assert.doesNotMatch(text(), /Retour à la version précédente/);
  } finally { view.unmount(); delete window.go; }
});

test('the administrator permits or forbids it, only on our ISO, greyed when the MDM locks it', () => {
  const calls: unknown[] = [];
  window.go = {desktop: {API: {SetSystemReturn: async (on: boolean) => { calls.push(on); }} as unknown as ReturnType<typeof api>}};
  const section = (state: State) => <UpdateDelaysSection busy={false} run={run} state={{...state, computerLimits: {}, updateRules: {checkHours: 4, downloadDeferral: 0, maxAge: 14, bootMinutes: 5, installDays: 0, deferralChoices: [0], maxAgeChoices: [14], checkHoursChoices: [4]}} as unknown as State}/>;
  const toggle = () => document.querySelector<HTMLButtonElement>('#system-return');
  const view = render(section(page(undefined)));
  try {
    assert.equal(toggle(), null);
    view.rerender(section(page({})));
    assert.equal(toggle()?.getAttribute('aria-checked'), 'true');
    act(() => toggle()?.click());
    assert.deepEqual(calls, [false]);
    view.rerender(section(page({returnAllowed: false}, [], {updateReturn: 'all'})));
    assert.ok(toggle()?.disabled);
    assert.match(text(), /Réglé par votre organisation/);
  } finally { view.unmount(); delete window.go; }
});
