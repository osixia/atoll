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

const section = (state: State) => <UpdateDelaysSection busy={false} run={run} state={{...state, computerLimits: {}, updateRules: {checkHours: 4, downloadDeferral: 0, maxAge: 14, bootMinutes: 5, installDays: 0, deferralChoices: [0], maxAgeChoices: [14], checkHoursChoices: [4]}} as unknown as State}/>;

// Going back to the version before (ARCHITECTURE.md 13.3, « Régressions
// découvertes tard »): in the administration alone, always asked, the agent
// deciding.
test('the administrator goes back after a question, gives it up, and installs the version left aside', async () => {
  const calls: unknown[] = [];
  window.go = {desktop: {API: {
    ReturnSystem: async (version: string) => { calls.push(version); },
    CancelSystemReturn: async () => { calls.push('cancel'); },
    InstallLeftSystem: async () => { calls.push('left'); },
  } as unknown as ReturnType<typeof api>}};
  const view = render(section(page({})));
  try {
    assert.equal(buttons('Revenir à cette version…').length, 0);
    const open = {id: 'travail', name: 'Travail', color: '#8844cc', state: 'running'} as unknown as EnvironmentStatus;
    view.rerender(section(page({previous: '2026.12.1'}, [open])));
    await act(async () => buttons('Revenir à cette version…')[0].click());
    assert.deepEqual(calls, []);
    assert.match(document.querySelector('[role=dialog]')?.textContent ?? '', /2026\.12\.1.*va redémarrer.*Enregistrez d’abord.*changements faits depuis la mise à jour peuvent être perdus/);
    await act(async () => buttons('Revenir et redémarrer')[0].click());
    assert.deepEqual(calls, ['2026.12.1']);
    view.rerender(section(page({previous: '2026.12.1', returnAllowed: false})));
    assert.equal(buttons('Revenir à cette version…').length, 0);
    view.rerender(section(page({returning: '2026.12.1'})));
    assert.equal(buttons('Redémarrer').length, 1);
    await act(async () => buttons('Annuler')[0].click());
    view.rerender(section(page({left: '2026.12.2'})));
    await act(async () => buttons('Installer')[0].click());
    view.rerender(section(page({failed: '2026.12.3', left: '2026.12.2'})));
    assert.match(text(), /laissée de côté, 2026\.12\.3/);
    await act(async () => buttons('Installer')[0].click());
    assert.deepEqual(calls, ['2026.12.1', 'cancel', 'left', 'left']);
    for (const none of [{left: '2026.12.2', version: '2026.12.3'}, {failed: '2026.12.1', returnFailed: true}]) {
      view.rerender(section(page(none)));
      assert.equal(buttons('Installer').length, 0);
    }
  } finally { view.unmount(); delete window.go; }
});

test('the page of the updates only says it, without a button to go back, give up or install', () => {
  const updates = (system: object) => <PendingUpdates detail state={page(system)} busy={false} run={run}/>;
  const view = render(updates({previous: '2026.12.1'}));
  const none = () => {
    for (const label of ['Revenir à cette version…', 'Annuler', 'Installer']) assert.equal(buttons(label).length, 0, label);
  };
  try {
    none();
    assert.doesNotMatch(text(), /2026\.12\.1/);
    view.rerender(updates({left: '2026.12.2'}));
    none();
    assert.match(text(), /2026\.12\.2.*laissée de côté.*La suivante s’installera normalement/);
    view.rerender(updates({returning: '2026.12.1'}));
    none();
    assert.equal(buttons('Redémarrer').length, 1);
    view.rerender(updates({failed: '2026.12.2'}));
    none();
    view.rerender(updates({failed: '2026.12.1', returnFailed: true}));
    assert.match(text(), /garde sa version actuelle/);
    assert.doesNotMatch(text(), /Retour à la version précédente/);
  } finally { view.unmount(); }
});

// « Cet ordinateur » shows the summary under its title « Mises à jour ».
test('the summary says the version left aside, never an empty group', () => {
  const summary = (system: object) => <PendingUpdates state={page(system)} busy={false} run={run}/>;
  const rows = () => document.querySelectorAll('[data-slot=item]').length;
  const view = render(summary({left: '2026.12.2'}));
  try {
    assert.match(text(), /2026\.12\.2.*laissée de côté.*La suivante s’installera normalement/);
    for (const system of [{left: '2026.12.2', version: '2026.12.3'}, {left: '2026.12.2', version: '2026.12.3', downloading: true}, {left: '2026.12.2', returning: '2026.12.1'}, {left: '2026.12.2', checking: true}]) {
      view.rerender(summary(system));
      assert.ok(rows() > 0, JSON.stringify(system));
    }
  } finally { view.unmount(); }
});

test('the administrator permits or forbids it, only on our ISO, greyed when the MDM locks it', () => {
  const calls: unknown[] = [];
  window.go = {desktop: {API: {SetSystemReturn: async (on: boolean) => { calls.push(on); }} as unknown as ReturnType<typeof api>}};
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
