import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { LockSettings } from '@/components/lock-settings';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { State } from '@/bridge';

test('automatic public mode can be locked independently of manual protection', () => {
  const panel = (open: boolean, lock?: 'all' | 'person', automatic = false) => {
    const state = {
      admin: {available: true, protected: true, open}, locked: {publicPlace: lock},
      lock: {delays: [{name: 'idleLock'}], publicMode: 'never', publicPolicy: 'always',
        public: automatic, publicAutomatic: automatic},
    } as unknown as State;
    return <TooltipProvider><LockSettings state={state} busy={false} run={async action => action()}/></TooltipProvider>;
  };
  const view = render(panel(false));
  const select = () => document.querySelector<HTMLButtonElement>('#public-policy')!;
  const manual = () => document.querySelector<HTMLButtonElement>('#public-place')!;
  try {
    act(() => document.querySelector<HTMLButtonElement>('button')!.click());
    assert.equal(select().disabled, false);
    view.rerender(panel(false, 'person'));
    assert.equal(select().disabled, true);
    assert.equal(manual().disabled, false);
    assert.ok(document.body.textContent?.includes('par votre organisation'));
    view.rerender(panel(true, 'person'));
    assert.equal(select().disabled, false);
    view.rerender(panel(true, 'all'));
    assert.equal(select().disabled, true);
    view.rerender(panel(false, undefined, true));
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
    return <TooltipProvider><LockSettings state={state} busy={false} run={async action => action()}/></TooltipProvider>;
  };
  const view = render(panel(false, 'all'));
  const select = (suffix = '') => document.querySelector<HTMLButtonElement>('#lock-delay-idleLock' + suffix)!;
  try {
    act(() => document.querySelector<HTMLButtonElement>('button')!.click());
    assert.equal(select().disabled, false);
    assert.match(select().textContent ?? '', /Après 5 minutes/);
    assert.ok(document.body.textContent?.includes('10 minutes au plus'));
    view.rerender(panel(true, 'all'));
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
    assert.equal(select('-public').disabled, false);
    assert.match(select('-public').textContent ?? '', /Après 2 minutes/);
  } finally { view.unmount(); }
});
