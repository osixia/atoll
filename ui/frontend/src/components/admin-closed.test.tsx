import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type AdminState, type State } from '@/bridge';
import { AdminUnlockDialog, useReserved } from '@/components/admin';
import { LockScreen } from '@/components/lock-screen';
import { PersonMenu } from '@/components/person-menu';
import { LockedStart, type VaultView } from '@/components/vault-page';
import { TooltipProvider } from '@/components/ui/tooltip';
import { administrationShown } from '@/lib/admin';

// Without motion: the changes of screen are at once here.
const media = globalThis.matchMedia;
Object.defineProperty(globalThis, 'matchMedia', {configurable: true, writable: true,
  value: (query: string) => query.includes('reduced-motion') ? {...media(query), matches: true} : media(query)});
const tick = () => new Promise(resolve => setTimeout(resolve, 20));
const settle = async () => { for (let i = 0; i < 3; i++) await act(tick); };
const text = () => document.body.textContent ?? '';
const click = async (label: string) => {
  const b = [...document.querySelectorAll('button')].find(b => b.textContent?.trim() === label);
  assert.ok(b, `no button ${label} in ${text()}`);
  await act(async () => b.click());
  await settle();
};
const type = (value: string, at = 0) => act(async () => {
  const field = [...document.querySelectorAll<HTMLInputElement>('input[type="password"]')][at];
  field.focus();
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value')!.set!.call(field, value);
  field.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true}));
});
const play = () => {
  const calls: unknown[][] = [];
  window.go = {desktop: {API: new Proxy({}, {get: (_, name: string) => async (...args: unknown[]) => {
    calls.push([name, ...args]);
    return name === 'RecoverLocked' ? '' : undefined;
  }}) as unknown as ReturnType<typeof api>}};
  return calls;
};
const admin = (extra: Partial<AdminState> = {}): AdminState => ({available: true, protected: true, open: false, until: 0, retryAfter: 0, ...extra});
const state = (a: AdminState, extra: Partial<State> = {}) => ({admin: a, devices: [], environments: [], persons: [], environmentColors: {}, ...extra}) as unknown as State;
const show = (node: React.ReactNode) => render(<TooltipProvider>{node}</TooltipProvider>);

test('the administrator code alone opens the mode', async () => {
  const calls = play();
  let opened = 0;
  const view = show(<AdminUnlockDialog admin={admin()} open onOpenChange={() => {}} onUnlocked={() => { opened++; }}/>);
  try {
    await type('code administrateur');
    await click('Ouvrir');
    assert.deepEqual(calls, [['AdminUnlock', 'code administrateur']]);
    assert.equal(opened, 1);
  } finally { view.unmount(); }
});

test('the administration closed, the menu says who closed it and nothing opens', async () => {
  const calls = play();
  for (const a of [admin({closed: true}), admin({closed: true, protected: false, open: true, codeRequired: true})]) {
    assert.equal(administrationShown(state(a, {adminShown: true} as Partial<State>)), false);
    let done = 0;
    const Reserved = () => { const reserved = useReserved(state(a)); return <><button onClick={() => reserved.guard(() => { done++; })}>Agir</button>{reserved.dialog}</>; };
    const view = show(<><PersonMenu state={state(a)} busy={false} run={async action => action()} person="Lucie" navigate={() => {}}/><Reserved/></>);
    try {
      await click('Agir');
      assert.equal(done, 0);
      assert.equal(document.querySelector('[role="dialog"]'), null);
      await click('Osixia Atoll');
      assert.match(text(), /fermée par votre organisation/);
      assert.equal(document.querySelector<HTMLButtonElement>('[role="switch"]')?.disabled, true);
    } finally { view.unmount(); }
  }
  assert.deepEqual(calls, []);
});

test('the administrator code not received yet, the menu says so and nothing opens', async () => {
  const calls = play();
  const a = admin({protected: false, open: false, awaiting: true, codeRequired: true});
  assert.equal(administrationShown(state(a, {adminShown: true} as Partial<State>)), false);
  let done = 0;
  const Reserved = () => { const reserved = useReserved(state(a)); return <><button onClick={() => reserved.guard(() => { done++; })}>Agir</button>{reserved.dialog}</>; };
  const view = show(<><PersonMenu state={state(a)} busy={false} run={async action => action()} person="Lucie" navigate={() => {}}/><Reserved/></>);
  try {
    await click('Agir');
    assert.equal(done, 0);
    assert.equal(document.querySelector('[role="dialog"]'), null);
    await click('Osixia Atoll');
    assert.match(text(), /quand votre organisation aura reçu son code administrateur/);
    assert.equal(document.querySelector<HTMLButtonElement>('[role="switch"]')?.disabled, true);
  } finally { view.unmount(); }
  assert.deepEqual(calls, []);
});

test('locked, the administrator code recovers with the administration closed', async () => {
  const calls = play();
  const view = show(<LockScreen state={state(admin({closed: true}), {lock: {phase: 'locked', setAside: true}, vault: {available: true, exists: true, administratorRecovers: true}} as unknown as Partial<State>)}/>);
  try {
    await settle();
    await click('Code oublié ?');
    await type('code administrateur');
    await click('Continuer');
    await type('nouveau code'); await type('nouveau code', 1);
    const submit = document.querySelector<HTMLButtonElement>('button[type="submit"]');
    await act(async () => submit?.click());
    await settle();
    assert.deepEqual(calls[calls.length - 1], ['RecoverLocked', '', 'code administrateur', 'nouveau code', false]);
  } finally { view.unmount(); }
});

test('at the start, the wait of the computer ends by the administrator code alone', async () => {
  const accessibility = {screenReader: false, voiceSpeed: 1, highContrast: false, sound: false, by: {}, imposed: {screenReader: false, voiceSpeed: false, highContrast: false}};
  const start = {mode: 'open', name: 'Lucie', error: '', retryAfter: 0, tpmWaiting: true, organization: null, background: 0, accessibility} as unknown as VaultView;
  const calls: unknown[][] = [];
  const view = show(<LockedStart view={start} setView={() => {}} calls={async (...args: unknown[]) => { calls.push(args); return {...start, tpmWaiting: false} as never; }}/>);
  try {
    await click('Débloquer cet ordinateur');
    await type('code administrateur');
    await click('Débloquer');
    assert.deepEqual(calls.filter(c => c[0] === 'ResetTPM'), [['ResetTPM', 'code administrateur']]);
  } finally { view.unmount(); }
});
