import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act, useState } from 'react';
import { render } from '@/test/dom';
import { type KeyCheck } from '@/components/code-kind-choice';
import { LockedStart, type StartCall, type VaultView } from '@/components/vault-page';
import { TooltipProvider } from '@/components/ui/tooltip';

const tick = () => new Promise(resolve => setTimeout(resolve, 20));
const media = globalThis.matchMedia;
Object.defineProperty(globalThis, 'matchMedia', {configurable: true, writable: true,
  value: (query: string) => query.includes('reduced-motion') ? {...media(query), matches: true} : media(query)});

const accessibility = {screenReader: false, voiceSpeed: 1, highContrast: false, sound: false, by: {}, imposed: {screenReader: false, voiceSpeed: false, highContrast: false}};
const base = {mode: 'open', name: 'Lucie', error: '', retryAfter: 0, tpmWaiting: true, administratorCode: true, organization: null, background: 0, accessibility} as unknown as VaultView;
const noKey: KeyCheck = {plugged: 'none', hasCode: false, reading: false, error: '', inIslets: []};

// The start screen with the calls given; tell gives it a view the agent
// tells by itself.
let tell: (more: Partial<VaultView>) => Promise<void>;
function Screen({calls}: {calls: StartCall}) {
  const [view, setView] = useState(base);
  tell = async more => { await act(async () => { setView(v => ({...v, ...more})); }); await act(tick); };
  return <TooltipProvider><LockedStart view={view} setView={setView} calls={calls}/></TooltipProvider>;
}
const button = (name: string) => [...document.querySelectorAll('button')].find(b => b.textContent?.trim() === name);
const click = async (name: string) => {
  const b = button(name);
  assert.ok(b, `no button ${name} in ${document.body.textContent}`);
  await act(async () => { b.click(); });
  await act(tick);
};
// React reads the value back at the keys here (policy-transfer.test.tsx).
const type = async (value: string) => {
  const field = document.querySelector('input')!;
  await act(async () => {
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value')!.set!.call(field, value);
    field.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true}));
  });
};
const status = () => [...document.querySelectorAll('[role="status"], [aria-live]')].map(e => e.textContent).join(' ');

test('the TPM unblocked with the key of the administrator: the wait said, the key, its code, then done', async () => {
  const asked: unknown[][] = [];
  let key: (check: KeyCheck) => void = () => {};
  const calls = (async (method: string, ...args: unknown[]) => {
    asked.push([method, ...args]);
    if (method === 'CheckKey') return (args[0] as KeyCheck).plugged === '' ? noKey : new Promise<KeyCheck>(resolve => { key = resolve; });
    if (method === 'ResetTPM' && args[1] === 'bad') return {...base, adminKey: 'ready', error: 'Code faux.'};
    if (method === 'ResetTPM') return args[1] ? {...base, tpmWaiting: false, adminKey: ''} : {...base, adminKey: 'starting'};
    return base;
  }) as unknown as StartCall;
  const page = render(<Screen calls={calls}/>);
  await act(tick);
  await click('Débloquer cet ordinateur');
  await type('code administrateur');
  await click('Débloquer');
  assert.match(status(), /La lecture de la clé de sécurité redémarre/);
  assert.equal(document.querySelector('input'), null);
  await tell({adminKey: 'failed'});
  assert.match(status(), /ne peut pas être lue pour le moment/);
  await tell({adminKey: 'ready'});
  assert.match(status(), /Branchez la clé de sécurité de l’administrateur/);
  await act(async () => { key({...noKey, plugged: 'one', hasCode: true}); });
  await act(tick);
  await type('bad');
  await click('Continuer');
  assert.equal(document.querySelector('[role="alert"]')?.textContent, 'Code faux.');
  await act(tick);
  await act(async () => { key({...noKey, plugged: 'one', hasCode: true}); });
  await act(tick);
  await type('1234');
  await click('Continuer');
  assert.deepEqual(asked.filter(a => a[0] === 'ResetTPM'), [['ResetTPM', 'code administrateur', ''], ['ResetTPM', 'code administrateur', 'bad'], ['ResetTPM', 'code administrateur', '1234']]);
  assert.ok(!document.body.textContent?.includes('Clé de sécurité de l’administrateur'));
  page.unmount();
});

test('the wait given up, or too long: back to the administrator code, not kept', async () => {
  const asked: string[] = [];
  const calls = (async (method: string) => {
    asked.push(method);
    return method === 'ResetTPM' ? {...base, adminKey: 'starting'} : {...base, adminKey: ''};
  }) as StartCall;
  const page = render(<Screen calls={calls}/>);
  await act(tick);
  await click('Débloquer cet ordinateur');
  await type('code administrateur');
  await click('Débloquer');
  await tell({adminKey: ''});
  assert.match(status(), /Trop de temps a passé/);
  await click('Annuler');
  assert.ok(asked.includes('CancelAdminKey'));
  assert.equal(document.querySelector('input')?.value, '');
  page.unmount();
});
