import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { LockSettings, PersonalLockSection } from '@/components/lock-settings';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { State } from '@/bridge';

// The page of the administrator while the mode is open, else that of the
// person; the folded rows opened.
function Both({state}: {state: State}) {
  const Page = state.admin?.open ? LockSettings : PersonalLockSection;
  return <Page state={state} busy={false} run={async action => action()}/>;
}
const unfold = () => act(() => [...document.querySelectorAll('button')].find(b => b.textContent === 'Réglages avancés')!.click());

test('automatic public mode can be locked independently of manual protection', () => {
  const panel = (open: boolean, lock?: 'all' | 'person', automatic = false) => {
    const state = {
      admin: {available: true, protected: true, open}, locked: {publicPlace: lock},
      lock: {delays: [{name: 'idleLock'}], publicMode: 'never', publicPolicy: 'always',
        public: automatic, publicAutomatic: automatic},
    } as unknown as State;
    return <TooltipProvider><Both state={state}/></TooltipProvider>;
  };
  const view = render(panel(false));
  const select = () => document.querySelector<HTMLButtonElement>('#public-policy')!;
  const manual = () => document.querySelector<HTMLButtonElement>('#public-place')!;
  try {
    unfold();
    assert.equal(select().disabled, false);
    view.rerender(panel(false, 'person'));
    assert.equal(select().disabled, true);
    assert.equal(manual().disabled, false);
    assert.ok(document.body.textContent?.includes('par votre organisation'));
    view.rerender(panel(true, 'person'));
    unfold();
    assert.equal(select().disabled, false);
    view.rerender(panel(true, 'all'));
    assert.equal(select().disabled, true);
    view.rerender(panel(false, undefined, true));
    unfold();
    assert.equal(manual().disabled, true);
    assert.equal(select().disabled, false);
    assert.ok(document.body.textContent?.includes('Activé automatiquement'));
    assert.ok(!document.body.textContent?.includes('par l’administrateur'));
  } finally { view.unmount(); }
});

test('administrator edits the policy delay, while the person can choose a shorter one', () => {
  const panel = (open: boolean, lock?: 'all' | 'person') => {
    const state = {
      admin: {available: true, protected: true, open},
      locked: {idleLock: lock, idleLockPublic: 'all'},
      lock: {delays: [{name: 'idleLock', choices: [2, 5, 10, 15],
        minutes: 5, most: 10, limited: !!lock, policyMinutes: 10,
        publicMinutes: 2, publicMost: 5, publicLimited: true, publicPolicyMinutes: 5}]},
    } as unknown as State;
    return <TooltipProvider><Both state={state}/></TooltipProvider>;
  };
  const view = render(panel(false, 'all'));
  const select = (suffix = '') => document.querySelector<HTMLButtonElement>('#lock-delay-idleLock' + suffix)!;
  try {
    unfold();
    assert.equal(select().disabled, false);
    assert.match(select().textContent ?? '', /Après 5 minutes/);
    assert.ok(document.body.textContent?.includes('10 minutes au plus'));
    view.rerender(panel(true, 'all'));
    unfold();
    assert.equal(select().disabled, true);
    assert.match(select().textContent ?? '', /Après 10 minutes/);
    view.rerender(panel(true, 'person'));
    assert.equal(select().disabled, false);
    view.rerender(panel(true));
    assert.match(select().textContent ?? '', /Après 10 minutes/);
    const away = [...document.querySelectorAll('button')].find(b => b.textContent === 'Lieu public');
    assert.ok(away);
    act(() => away.click());
    assert.equal(select('-public').disabled, true);
    assert.match(select('-public').textContent ?? '', /Après 5 minutes/);
    view.rerender(panel(false, 'all'));
    unfold();
    act(() => [...document.querySelectorAll('button')].find(b => b.textContent === 'Lieu public')!.click());
    assert.equal(select('-public').disabled, false);
    assert.match(select('-public').textContent ?? '', /Après 2 minutes/);
  } finally { view.unmount(); }
});

test('the delay in use shows once, the administrator mode leaves the choices of the person', () => {
  const calls: unknown[][] = [];
  window.go = {desktop: {API: {SetPublicPlace: async (on: boolean) => { calls.push([on]); }} as never}};
  const page = (isPublic: boolean) => <TooltipProvider><PersonalLockSection busy={false} run={async action => action()} state={{
    admin: {available: true, protected: false, open: true}, adminShown: true,
    lock: {public: isPublic, delays: [{name: 'idleLock', choices: [2, 5, 10], minutes: 5, publicMinutes: 2, policyMinutes: 10, publicPolicyMinutes: 10}]},
  } as unknown as State}/></TooltipProvider>;
  const row = (suffix = '') => document.querySelectorAll('#lock-delay-idleLock' + suffix);
  const view = render(page(false));
  try {
    unfold();
    assert.equal(row().length, 1);
    assert.match(row()[0].textContent ?? '', /5 minutes/);
    view.rerender(page(true));
    assert.equal(row('-public').length, 1);
    assert.match(row('-public')[0].textContent ?? '', /2 minutes/);
    act(() => document.querySelector<HTMLButtonElement>('#public-place')!.click());
    assert.deepEqual(calls, [[false]]);
  } finally { view.unmount(); delete window.go; }
});
