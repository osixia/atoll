import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type AdminKeyAnswer, type AdminState, type KeyCheck, type State } from '@/bridge';
import { AdminCodeSection, AdminUnlockDialog, useReserved } from '@/components/admin';
import { AddAdminKeyDialog, AdminKeySection } from '@/components/admin-key';
import { LockScreen } from '@/components/lock-screen';
import { PersonMenu } from '@/components/person-menu';
import { TooltipProvider } from '@/components/ui/tooltip';

// Without motion: the changes of screen of the lock are at once here.
const media = globalThis.matchMedia;
Object.defineProperty(globalThis, 'matchMedia', {configurable: true, writable: true,
  value: (query: string) => query.includes('reduced-motion') ? {...media(query), matches: true} : media(query)});
const last = (calls: unknown[][]) => calls[calls.length - 1];
const tick = () => new Promise(resolve => setTimeout(resolve, 20));
const settle = async () => { for (let i = 0; i < 3; i++) await act(tick); };
const run = async (action: () => Promise<void>) => { await action(); };
const text = () => document.body.textContent ?? '';
const button = (label: string) => [...document.querySelectorAll('button')].find(b => b.textContent?.trim() === label);
const click = async (label: string) => {
  const b = button(label);
  assert.ok(b, `no button ${label} in ${text()}`);
  assert.ok(!b.disabled, `${label} disabled`);
  await act(async () => b.click());
  await settle();
};
const fields = () => [...document.querySelectorAll<HTMLInputElement>('input[type="password"]')];
const type = (value: string, at = 0) => act(async () => {
  const field = fields()[at];
  field.focus();
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value')!.set!.call(field, value);
  field.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true}));
});

const one: KeyCheck = {plugged: 'one', hasCode: true, reading: false, error: '', inIslets: []};
const none: KeyCheck = {...one, plugged: 'none', hasCode: false};
// The key plugged in, followed as osixia-atoll-agent does: plug changes it.
let now: KeyCheck, wake: (() => void)[] = [];
const plug = async (check: KeyCheck) => { now = check; for (const w of wake.splice(0)) w(); await settle(); };
type Answers = Record<string, (...args: never[]) => unknown>;
const play = (check: KeyCheck, answers: Answers = {}) => {
  now = check; wake = [];
  const calls: unknown[][] = [];
  const all: Answers = {AdminUnlock: () => ({keyNeeded: true, error: ''}), ...answers};
  window.go = {desktop: {API: new Proxy({}, {get: (_, name: string) => async (...args: unknown[]) => {
    if (name === 'CheckSecurityKey') {
      while (JSON.stringify(now) === JSON.stringify(args[0])) await new Promise<void>(resolve => wake.push(resolve));
      return now;
    }
    calls.push([name, ...args]);
    return (all[name] as ((...a: unknown[]) => unknown) | undefined)?.(...args);
  }}) as unknown as ReturnType<typeof api>}};
  return calls;
};
const admin = (extra: Partial<AdminState> = {}): AdminState => ({available: true, protected: true, open: false, until: 0, retryAfter: 0, keyOffered: true, keyAsked: true, keys: [{id: 'a', added: 1_760_000_000_000, opened: false}], ...extra});
const state = (a: AdminState, extra: Partial<State> = {}) => ({admin: a, adminKeyRequired: !!a.keyAsked, devices: [], environments: [], persons: [], environmentColors: {}, ...extra}) as unknown as State;
const show = (node: React.ReactNode) => render(<TooltipProvider>{node}</TooltipProvider>);
const end = (view: {unmount(): void}) => { view.unmount(); for (const w of wake.splice(0)) { now = {...now, error: 'end'}; w(); } delete window.go; };

test('the mode opens by the code, then the key and its code; what fails of the key keeps the step', async () => {
  let answer: AdminKeyAnswer = {keyNeeded: true, error: ''};
  let opened = 0;
  const calls = play(none, {AdminUnlock: () => answer});
  const view = show(<AdminUnlockDialog state={state(admin())} open onOpenChange={() => {}} onUnlocked={() => { opened++; }}/>);
  try {
    await type('code administrateur');
    await click('Ouvrir');
    assert.match(text(), /Branchez la clé de sécurité de l’administrateur\./);
    assert.equal(fields().length, 0);
    assert.ok(button('Annuler'));
    await plug({...none, plugged: 'several'});
    assert.match(text(), /laissez seulement celle de l’administrateur/);
    await plug(one);
    assert.match(text(), /Code de la clé de sécurité/);
    answer = {keyNeeded: true, error: 'Ce code n’est pas celui de cette clé de sécurité. Encore 5 essais avant qu’elle se bloque.'};
    await type('0000');
    await click('Ouvrir');
    assert.match(text(), /Encore 5 essais/);
    assert.equal(fields()[0].value, '');
    assert.equal(opened, 0);
    answer = {keyNeeded: false, error: ''};
    await type('4321');
    await click('Ouvrir');
    assert.equal(opened, 1);
    assert.deepEqual(calls, [['AdminUnlock', 'code administrateur', ''], ['AdminUnlock', 'code administrateur', '0000'], ['AdminUnlock', 'code administrateur', '4321']]);
  } finally { end(view); }
});

test('a wrong administrator code asks no key; no key required, the code alone opens', async () => {
  let opened = 0, right = false;
  play(one, {AdminUnlock: () => { if (!right) throw new Error('Ce n’est pas le code de l’administrateur.'); return {keyNeeded: false, error: ''}; }});
  const view = show(<AdminUnlockDialog state={state(admin())} open onOpenChange={() => {}} onUnlocked={() => { opened++; }}/>);
  try {
    await type('faux');
    await click('Ouvrir');
    assert.match(text(), /Ce n’est pas le code/);
    assert.doesNotMatch(text(), /clé de sécurité/);
    right = true;
    await click('Ouvrir');
    assert.equal(opened, 1);
  } finally { end(view); }
});

test('closed while the touch is waited for, the gesture is given up and its answer ignored', async () => {
  let opened = 0;
  let answer: (a: AdminKeyAnswer) => void = () => {};
  const calls = play(one, {AdminUnlock: ((_: string, key: string) => key ? new Promise(resolve => { answer = resolve; }) : {keyNeeded: true, error: ''}) as never});
  const dialog = (open: boolean) => <TooltipProvider><AdminUnlockDialog state={state(admin())} open={open} onOpenChange={() => {}} onUnlocked={() => { opened++; }}/></TooltipProvider>;
  const view = render(dialog(true));
  try {
    await type('code administrateur');
    await click('Ouvrir');
    await type('4321');
    await click('Ouvrir');
    assert.match(text(), /Touchez la clé de sécurité de l’administrateur/);
    view.rerender(dialog(false));
    await settle();
    assert.equal(last(calls)?.[0], 'CancelAdminKey');
    await act(async () => answer({keyNeeded: false, error: ''}));
    assert.equal(opened, 0);
  } finally { end(view); }
});

test('the key an islet holds is used here, then given back', async () => {
  const calls = play({...none, inIslets: ['usb-1-2']});
  const held = {id: 'usb-1-2', name: 'Clé de sécurité', kind: 'smartcard', bus: 'usb', connected: true, refusal: '', allowed: ['internet'], attached: 'internet'};
  const view = show(<AdminUnlockDialog state={state(admin(), {devices: [held]} as unknown as Partial<State>)} open onOpenChange={() => {}} onUnlocked={() => {}}/>);
  try {
    await type('code administrateur');
    await click('Ouvrir');
    await click('L’utiliser ici');
    assert.deepEqual(last(calls), ['UseDeviceHere', 'usb-1-2']);
  } finally { end(view); }
  assert.ok(calls.some(c => c[0] === 'GiveDeviceBack'));
});

test('required and none registered, a reserved function leads to adding a key by the code, a second advised', async () => {
  let done = 0;
  const calls = play({...one, hasCode: false}, {AddAdminKey: ((_: string, key: string) => ({keyNeeded: !key, error: ''})) as never});
  function Page({s}: {s: State}) {
    const reserved = useReserved(s);
    return <><button onClick={() => reserved.guard(() => { done++; })}>Retirer un îlot</button>{reserved.dialog}</>;
  }
  const view = show(<Page s={state(admin({keys: [], keyRequired: true}), {vault: {minKeyCode: 6}} as unknown as Partial<State>)}/>);
  try {
    await click('Retirer un îlot');
    assert.match(text(), /Une clé de sécurité est exigée par l’administrateur : ajoutez-la/);
    await type('code administrateur');
    await click('Continuer');
    assert.match(text(), /Choisissez un code pour cette clé de sécurité/);
    assert.match(text(), /6 caractères au moins/);
    await type('12345'); await type('12345', 1);
    assert.equal(button('Ajouter la clé')?.disabled, true);
    await type('123456'); await type('123457', 1);
    assert.match(text(), /ne sont pas les mêmes/);
    await type('123456', 1);
    await click('Ajouter la clé');
    assert.deepEqual(last(calls), ['AddAdminKey', 'code administrateur', '123456']);
    assert.equal(done, 0);
    // The state says it, the advice stays.
    view.rerender(<TooltipProvider><Page s={state(admin({open: true}))}/></TooltipProvider>);
    await settle();
    assert.ok(button('Ajouter une deuxième clé'));
    await click('Plus tard');
    assert.equal(done, 1);
  } finally { end(view); }
});

test('the second key is added in the open mode, without the administrator code; the same one refused', async () => {
  let added = 0;
  const calls = play(one, {AddAdminKey: ((_: string, key: string) => key === '9999' ? {keyNeeded: true, error: 'Cette clé de sécurité est déjà enregistrée.'} : {keyNeeded: false, error: ''}) as never});
  const view = show(<AddAdminKeyDialog state={state(admin({open: true}))} open onOpenChange={() => {}} onAdded={() => { added++; }}/>);
  try {
    await settle();
    await type('9999');
    await click('Ajouter la clé');
    assert.match(text(), /déjà enregistrée/);
    await type('4321');
    await click('Ajouter la clé');
    assert.deepEqual(last(calls), ['AddAdminKey', '', '4321']);
    assert.equal(added, 1);
    assert.equal(button('Plus tard'), undefined);
  } finally { end(view); }
});

test('the administration lists the keys, removes one once confirmed, keeps the last while required', async () => {
  const calls = play(one);
  const section = (s: State) => <TooltipProvider><AdminKeySection state={s} busy={false} run={run} guard={action => action()}/></TooltipProvider>;
  const two = [{id: 'a', added: 1_760_000_000_000, opened: false}, {id: 'b', added: 1_770_000_000_000, opened: true}];
  const view = render(section(state(admin({open: true, keys: two}))));
  try {
    assert.match(text(), /Elle a ouvert le mode administrateur en cours/);
    await click('Retirer');
    assert.deepEqual(calls, []);
    assert.match(text(), /Retirer cette clé de sécurité \?/);
    await click('Retirer la clé');
    assert.deepEqual(calls, [['RemoveAdminKey', 'a']]);
    view.rerender(section(state(admin({open: true}))));
    await settle();
    assert.equal(button('Retirer'), undefined);
    assert.match(text(), /Ajoutez une deuxième clé/);
    view.rerender(section(state(admin({open: true, keyAsked: false}))));
    assert.ok(button('Retirer'));
    view.rerender(section(state(admin({open: true}), {locked: {adminKeyRequired: 'all'}} as unknown as Partial<State>)));
    assert.match(text(), /Réglé par votre organisation\./);
    assert.equal(document.querySelector<HTMLButtonElement>('[role="switch"]')?.disabled, true);
  } finally { end(view); }
});

test('requiring a key while none is registered adds one first; given up, nothing is required', async () => {
  const calls = play(one, {AddAdminKey: () => ({keyNeeded: false, error: ''})});
  const view = show(<AdminKeySection state={state(admin({open: true, keyAsked: false, keys: []}))} busy={false} run={run} guard={action => action()}/>);
  const toggle = async () => { await act(async () => document.querySelector<HTMLButtonElement>('[role="switch"]')!.click()); await settle(); };
  try {
    await toggle();
    await click('Annuler');
    assert.ok(!calls.some(c => c[0] === 'SetAdminKeyRequired'));
    await toggle();
    await type('4321');
    await click('Ajouter la clé');
    await click('Plus tard');
    assert.deepEqual(last(calls), ['SetAdminKeyRequired', true]);
  } finally { end(view); }
});

test('without an administrator code, or where no key can be read, none is required nor added', () => {
  play(one);
  const section = (a: AdminState) => <TooltipProvider><AdminKeySection state={state(a)} busy={false} run={run} guard={action => action()}/></TooltipProvider>;
  const view = render(section(admin({protected: false, open: true, keyAsked: false, keys: []})));
  try {
    assert.match(text(), /Choisissez d’abord un code administrateur/);
    assert.equal(button('Ajouter une clé')?.disabled, true);
    view.rerender(section(admin({open: true, keyAsked: false, keys: [], keyOffered: false})));
    assert.match(text(), /ne peut pas lire de clé de sécurité/);
    assert.equal(document.querySelector<HTMLButtonElement>('[role="switch"]')?.disabled, true);
    // Required all the same, it can be lifted.
    view.rerender(section(admin({open: true, keyOffered: false})));
    assert.equal(document.querySelector<HTMLButtonElement>('[role="switch"]')?.disabled, false);
  } finally { end(view); }
});

test('the key required keeps the code: its own switch is held', () => {
  play(one);
  const view = show(<AdminCodeSection state={state(admin({open: true}), {adminCodeRequired: true})} busy={false} run={run}/>);
  try {
    assert.equal(document.querySelector<HTMLButtonElement>('[role="switch"]')?.disabled, true);
    assert.equal(button('Retirer le code'), undefined);
  } finally { end(view); }
});

test('the menu of the person leads to adding the key its organisation requires', async () => {
  play(one);
  const view = show(<PersonMenu state={state(admin({keys: [], keyRequired: true}), {locked: {adminKeyRequired: 'all'}} as unknown as Partial<State>)} busy={false} run={run} person="Lucie"/>);
  try {
    await click('Lucie');
    assert.match(text(), /Une clé de sécurité est exigée par votre organisation/);
    await act(async () => document.querySelector<HTMLButtonElement>('[role="switch"]')!.click());
    await settle();
    assert.match(text(), /Ajouter une clé de sécurité/);
    assert.equal(fields().length, 1);
  } finally { end(view); }
});

test('locked, the recovery by the administrator asks their key, its code, then ends; given up, back to the code', async () => {
  let answer = {code: '', keyNeeded: true, error: ''};
  const calls = play(one, {RecoverLocked: () => answer});
  const locked = state(admin(), {lock: {phase: 'locked', setAside: true}, vault: {available: true, exists: true, administratorRecovers: true}} as unknown as Partial<State>);
  const view = show(<LockScreen state={locked}/>);
  const recover = async () => {
    await type('code administrateur');
    await click('Continuer');
    await type('nouveau code'); await type('nouveau code', 1);
    const submit = document.querySelector<HTMLButtonElement>('button[type="submit"]');
    await act(async () => submit?.click());
    await settle();
  };
  try {
    await settle();
    await click('Code oublié ?');
    await recover();
    assert.deepEqual(last(calls), ['RecoverLocked', '', 'code administrateur', '', 'nouveau code', false]);
    assert.match(text(), /Clé de sécurité de l’administrateur/);
    await click('Annuler');
    assert.ok(calls.some(c => c[0] === 'CancelAdminKey'));
    assert.match(text(), /Code administrateur/);
    await recover();
    answer = {code: '', keyNeeded: true, error: 'Cette clé de sécurité n’est pas celle de l’administrateur.'};
    await type('1111');
    await click('Continuer');
    assert.match(text(), /n’est pas celle de l’administrateur/);
    answer = {code: '', keyNeeded: false, error: ''};
    await type('4321');
    await click('Continuer');
    assert.deepEqual(last(calls), ['RecoverLocked', '', 'code administrateur', '4321', 'nouveau code', false]);
  } finally { end(view); }
});
