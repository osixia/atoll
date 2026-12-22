import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type AdminState, type State } from '@/bridge';
import { TooltipProvider } from '@/components/ui/tooltip';
import { RestrictedDistributionSection } from '@/components/pages/administration';
import { PersonMenu } from '@/components/person-menu';
import { adminOpen, administrationShown } from '@/lib/admin';

const required = 'Votre organisation demande un code administrateur : choisissez-le pour régler cet ordinateur.';
const warning = 'Il faudra choisir un code administrateur pour continuer à régler cet ordinateur.';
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
  window.go = {desktop: {API: {SetRestrictedDistribution: record('restricted'), ShowAdmin: record('show'), SetAdminCode: record('code')} as unknown as ReturnType<typeof api>}};
};
const admin = (extra: Partial<AdminState>): AdminState => ({available: true, protected: false, open: true, until: 0, retryAfter: 0, ...extra});

test('without an administrator code, Diffusion Restreinte is activated once warned; Annuler leaves it off', async () => {
  const calls: unknown[][] = [];
  fake(calls);
  const view = render(<TooltipProvider><RestrictedDistributionSection state={{admin: admin({}), organizationEditable: true} as State} busy={false} run={run}/></TooltipProvider>);
  try {
    assert.ok(text().includes('Diffusion Restreinte'));
    assert.ok(text().includes('Exige un code administrateur. Votre organisation voit aussi tous les îlots, le nom des fichiers envoyés d’un îlot à l’autre et les périphériques branchés.'));
    assert.equal(toggle().getAttribute('aria-checked'), 'false');
    act(() => toggle().click());
    assert.ok(text().includes(warning));
    act(() => button('Annuler').click());
    assert.deepEqual(calls, []);
    act(() => toggle().click());
    await act(async () => button('Activer').click());
    assert.deepEqual(calls, [['restricted', true]]);
  } finally {
    view.unmount();
    delete window.go;
  }
});

test('with a code already chosen, it is activated without warning; lifting it asks nothing either', async () => {
  const calls: unknown[][] = [];
  fake(calls);
  const page = (on: boolean) => <RestrictedDistributionSection state={{admin: admin({protected: true}), organizationEditable: true, restrictedDistribution: on} as State} busy={false} run={run}/>;
  const view = render(page(false));
  try {
    await act(async () => toggle().click());
    assert.ok(!text().includes(warning));
    view.rerender(page(true));
    assert.equal(toggle().getAttribute('aria-checked'), 'true');
    await act(async () => toggle().click());
    assert.deepEqual(calls, [['restricted', true], ['restricted', false]]);
  } finally {
    view.unmount();
    delete window.go;
  }
});

test('with an MDM, Diffusion Restreinte is locked, said set by the organisation', () => {
  const view = render(<RestrictedDistributionSection state={{admin: admin({protected: true}), organizationEditable: true, restrictedDistribution: true, locked: {restrictedDistribution: 'all'}} as unknown as State} busy={false} run={run}/>);
  try {
    assert.ok(toggle().disabled);
    assert.ok(text().includes('Réglé par votre organisation.'));
  } finally {
    view.unmount();
  }
});

test('a code required and none chosen, the administrator mode is closed and its switch leads to choosing the code', async () => {
  const closed = admin({open: false, codeRequired: true});
  assert.equal(adminOpen(closed), false);
  assert.equal(administrationShown({admin: closed, adminShown: true} as State), false);
  const calls: unknown[][] = [];
  fake(calls);
  const view = render(<TooltipProvider><PersonMenu state={{admin: closed} as State} busy={false} run={run} person="Lucie"/></TooltipProvider>);
  try {
    act(() => button('Lucie').click());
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

test('the mode without code closing as the organisation requires a code, choosing it is asked at once', () => {
  fake([]);
  const page = (a: AdminState, shown: boolean) => <TooltipProvider><PersonMenu state={{admin: a, adminShown: shown} as State} busy={false} run={run} person="Lucie"/></TooltipProvider>;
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
