import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type AdminState, type State } from '@/bridge';
import { TooltipProvider } from '@/components/ui/tooltip';
import { PersonMenu } from '@/components/person-menu';
import { AdminCodeSection } from '@/components/admin';
import { adminOpen, administrationShown } from '@/lib/admin';

// The configuration of the computer requiring an administrator code
// (adminCodeRequired, codeRequired), none chosen (ARCHITECTURE.md 12.10):
// required by the administrator, or by the organisation when its MDM locks it.
const required = 'Un code administrateur est exigé par l’administrateur : choisissez-le pour régler cet ordinateur.';
const requiredByMDM = 'Un code administrateur est exigé par votre organisation : choisissez-le pour régler cet ordinateur.';
const run = async (action: () => Promise<void>) => { await action(); };
const text = () => document.body.textContent ?? '';
const button = (label: string) => {
  const found = [...document.querySelectorAll('button')].find(b => b.textContent === label);
  assert.ok(found, label);
  return found;
};
const toggle = () => {
  const found = document.querySelector<HTMLButtonElement>('[role="switch"]');
  assert.ok(found);
  return found;
};
const fake = (calls: unknown[][]) => {
  const record = (name: string) => async (...args: unknown[]) => { calls.push([name, ...args]); };
  window.go = {desktop: {API: {ShowAdmin: record('show'), SetAdminCode: record('code')} as unknown as ReturnType<typeof api>}};
};
const admin = (extra: Partial<AdminState>): AdminState => ({available: true, protected: false, open: true, until: 0, retryAfter: 0, ...extra});

test('a code required and none chosen, the administrator mode is closed and its switch leads to choosing the code', async () => {
  const closed = admin({open: false, codeRequired: true});
  assert.equal(adminOpen(closed), false);
  assert.equal(administrationShown({admin: closed, adminShown: true} as State), false);
  const calls: unknown[][] = [];
  fake(calls);
  const view = render(<TooltipProvider><PersonMenu state={{admin: closed} as State} busy={false} run={run} person="Lucie" navigate={() => {}}/></TooltipProvider>);
  try {
    act(() => button('Osixia Atoll').click());
    assert.ok(text().includes(required));
    assert.equal(toggle().getAttribute('aria-checked'), 'false');
    act(() => toggle().click());
    assert.ok(text().includes('Choisir un code administrateur'));
    assert.ok(!calls.some(call => call[0] === 'show'));
    const [code, again] = [...document.querySelectorAll<HTMLInputElement>('input[type="password"]')];
    const type = (input: HTMLInputElement, value: string) => act(() => {
      input.focus();
      Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), 'value')?.set?.call(input, value);
      input.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true}));
    });
    type(code, 'une phrase assez longue');
    type(again, 'une phrase assez longue');
    await act(async () => button('Enregistrer').click());
    assert.deepEqual(calls, [['code', '', 'une phrase assez longue']]);
  } finally {
    view.unmount();
    delete window.go;
  }
});

test('the mode without code closing as a code is now required, choosing it is asked at once', () => {
  fake([]);
  const page = (a: AdminState, shown: boolean) => <TooltipProvider><PersonMenu state={{admin: a, adminShown: shown} as State} busy={false} run={run} person="Lucie" navigate={() => {}}/></TooltipProvider>;
  const view = render(page(admin({}), true));
  try {
    assert.ok(!text().includes('Choisir un code administrateur'));
    view.rerender(page(admin({open: false, codeRequired: true}), false));
    assert.ok(text().includes('Choisir un code administrateur'));
    assert.ok(text().includes(required));
  } finally {
    view.unmount();
    delete window.go;
  }
});

test('required by the MDM, the person menu says it is the organisation', () => {
  fake([]);
  const view = render(<TooltipProvider><PersonMenu state={{admin: admin({open: false, codeRequired: true}), locked: {adminCodeRequired: 'all'}} as unknown as State} busy={false} run={run} person="Lucie" navigate={() => {}}/></TooltipProvider>);
  try {
    act(() => button('Osixia Atoll').click());
    assert.ok(text().includes(requiredByMDM));
  } finally {
    view.unmount();
    delete window.go;
  }
});

test('the administration requires a code, or no longer; required, the code is not removed; locked by the MDM, it is said so', () => {
  const calls: unknown[][] = [];
  const record = (name: string) => async (...args: unknown[]) => { calls.push([name, ...args]); };
  window.go = {desktop: {API: {SetAdminCodeRequired: record('required')} as unknown as ReturnType<typeof api>}};
  const section = (state: Partial<State>) => <TooltipProvider><AdminCodeSection state={state as State} busy={false} run={run}/></TooltipProvider>;
  const view = render(section({admin: admin({protected: true})}));
  try {
    assert.ok(text().includes('Exiger un code administrateur'));
    assert.ok(text().includes('Retirer le code'));
    act(() => toggle().click());
    assert.deepEqual(calls, [['required', true]]);
    view.rerender(section({admin: admin({protected: true}), adminCodeRequired: true}));
    assert.ok(!text().includes('Retirer le code'));
    assert.equal(toggle().getAttribute('aria-checked'), 'true');
    view.rerender(section({admin: admin({protected: true}), adminCodeRequired: true, locked: {adminCodeRequired: 'all'}}));
    assert.ok(text().includes('Réglé par votre organisation.'));
    assert.ok(toggle().disabled);
  } finally {
    view.unmount();
    delete window.go;
  }
});
