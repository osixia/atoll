import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { ChangeSecret, DockSettings, KeyRequiredPrompt, SpaceSection } from '@/components/pages/protection';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type State } from '@/bridge';

test('changing access asks for the current access before offering new access', () => {
 window.go={desktop:{API:{} as ReturnType<typeof api>}};
 const view=render(<TooltipProvider><ChangeSecret state={{devices:[]} as unknown as State} busy={false} run={async action=>action()} minSecret={8} keyOffered hasKey={false}/></TooltipProvider>);
 try {
  const open=[...document.querySelectorAll('button')].find(b=>b.textContent==='Changer de code');assert.ok(open);
  act(()=>open.click());
  assert.ok(document.body.textContent?.includes('Étape 1 sur 2'));
  assert.ok(document.getElementById('secret-current'));
  assert.equal(document.getElementById('secret-new'),null);
  assert.equal(document.querySelector('[aria-label="Protéger par"]'),null);
  const verify=[...document.querySelectorAll('button')].find(b=>b.textContent==='Vérifier');assert.ok(verify);assert.equal(verify.disabled,true);
 } finally {view.unmount();delete window.go;}
});


test('the administrator sets a personal vault obligation and an imposed code cannot be removed', async () => {
 const requests:unknown[][]=[];
 window.go={desktop:{API:{SetPolicyRule:async(...args:unknown[])=>{requests.push(args);}} as unknown as ReturnType<typeof api>}};
 const state={admin:{available:true,protected:true,open:true},devices:[],vault:{available:true,exists:true,required:false,minSecret:8}} as unknown as State;
 const view=render(<TooltipProvider><SpaceSection state={state} busy={false} run={async action=>action()}/></TooltipProvider>);
 try {
  assert.ok([...document.querySelectorAll('button')].some(b=>b.textContent==='Retirer le code'));
  const toggle=document.querySelector<HTMLButtonElement>('[aria-label="Exiger un code de déverrouillage"]');assert.ok(toggle);
  await act(async()=>{toggle.click();});
  assert.deepEqual(requests,[['vault',false]]);
  view.rerender(<TooltipProvider><SpaceSection state={{...state,vault:{...state.vault!,required:true}}} busy={false} run={async action=>action()}/></TooltipProvider>);
  assert.ok(![...document.querySelectorAll('button')].some(b=>b.textContent==='Retirer le code'));
  assert.ok(document.body.textContent?.includes('imposé par l’administrateur'));
  view.rerender(<TooltipProvider><SpaceSection state={{...state,admin:{...state.admin,open:false}}} busy={false} run={async action=>action()}/></TooltipProvider>);
  assert.equal(document.querySelector('[aria-label="Exiger un code de déverrouillage"]'),null);
 }finally{view.unmount();delete window.go;}
});

test('dock choice respects local and organization locks at each level', () => {
  const panel = (open: boolean, imposed: boolean, lock?: 'all' | 'person') => {
    const state = {admin:{available:true, protected:true, open}, locked:{lend:lock},
      dockSetting:{mode:'ask', default:'never', imposed}} as unknown as State;
    return <TooltipProvider><DockSettings state={state} busy={false} run={async action=>action()}/></TooltipProvider>;
  };
  const view = render(panel(false, false));
  const choice = () => document.querySelector<HTMLButtonElement>('#dock-mode')!;
  try {
    assert.equal(choice().disabled, false);
    view.rerender(panel(false, true));
    assert.equal(choice().disabled, true);
    assert.ok(document.body.textContent?.includes('par l’administrateur'));
    view.rerender(panel(false, true, 'person'));
    assert.equal(choice().disabled, true);
    assert.ok(document.body.textContent?.includes('par votre organisation'));
    view.rerender(panel(true, true, 'person'));
    assert.equal(choice().disabled, false);
    view.rerender(panel(true, true, 'all'));
    assert.equal(choice().disabled, true);
    assert.ok(document.body.textContent?.includes('par votre organisation'));
  } finally { view.unmount(); }
});

test('the organization can lock either minimum independently for the administrator', () => {
  const panel = (open: boolean, locked: Record<string, 'person' | 'all'>) => {
    const state = {
      admin: {available: true, protected: true, open}, locked, devices: [],
      vault: {available: true, exists: false},
      codeRules: {pinMin: 6, codeMin: 12, pinChoices: [4, 6, 8], codeChoices: [8, 12, 16]},
    } as unknown as State;
    return <TooltipProvider><SpaceSection state={state} busy={false} run={async action => action()}/></TooltipProvider>;
  };
  const view = render(panel(true, {pinMin: 'all', codeMin: 'person'}));
  const select = (kind: string) => document.querySelector<HTMLButtonElement>('#code-min-' + kind);
  try {
    assert.equal(select('pin')?.disabled, true);
    assert.equal(select('code')?.disabled, false);
    assert.ok(document.body.textContent?.includes('Longueur fixée par votre organisation.'));
    view.rerender(panel(true, {pinMin: 'person', codeMin: 'all'}));
    assert.equal(select('pin')?.disabled, false);
    assert.equal(select('code')?.disabled, true);
    view.rerender(panel(true, {}));
    assert.equal(select('pin')?.disabled, false);
    assert.equal(select('code')?.disabled, false);
    assert.ok(!document.body.textContent?.includes('Longueur fixée par votre organisation.'));
    view.rerender(panel(false, {}));
    assert.equal(select('pin'), null);
    assert.equal(select('code'), null);
  } finally { view.unmount(); }
});

test('only an organization lock for everyone disables the security key rule', () => {
  const panel = (lock?: 'person' | 'all', required = true) => {
    const state = {
      admin: {available: true, protected: true, open: true}, locked: {securityKey: lock},
      vault: {available: true}, devices: [],
      codeRules: {pinMin: 6, codeMin: 12, pinChoices: [6], codeChoices: [12], securityKey: required},
    } as unknown as State;
    return <TooltipProvider><SpaceSection state={state} busy={false} run={async action => action()}/></TooltipProvider>;
  };
  const view = render(panel());
  const toggle = () => document.querySelector<HTMLButtonElement>('#security-key-required')!;
  try {
    assert.equal(toggle().disabled, false);
    view.rerender(panel('person'));
    assert.equal(toggle().disabled, false);
    for (const required of [true, false]) {
      view.rerender(panel('all', required));
      assert.equal(toggle().disabled, true);
      assert.equal(toggle().getAttribute('aria-checked'), String(required));
      assert.ok(document.body.textContent?.includes('Réglé par votre organisation.'));
    }
  } finally { view.unmount(); }
});

test('registration names the authority that requires the key', () => {
  const panel = (keyRequiredBy: string) => {
    const state = {vault: {exists: true, keyOffered: true, keyRequired: true, keyRequiredBy}} as unknown as State;
    return <KeyRequiredPrompt state={state} busy={false} run={async action => action()}/>;
  };
  const view = render(panel('par votre organisation'));
  try {
    assert.ok(document.body.textContent?.includes('exigée par votre organisation'));
    view.rerender(panel('par l’administrateur'));
    assert.ok(document.body.textContent?.includes('exigée par l’administrateur'));
  } finally { view.unmount(); }
});

test('vault requirements distinguish an organization lock from a local obligation', async () => {
  const requests: unknown[][] = [];
  window.go = {desktop: {API: {SetPolicyRule: async (...args: unknown[]) => { requests.push(args); }} as unknown as ReturnType<typeof api>}};
  const panel = (exists: boolean, lock?: 'person' | 'all', open = true, required = true) => {
    const state = {
      admin: {available: true, protected: true, open}, locked: {vault: lock}, devices: [],
      vault: {available: true, exists, required, minSecret: 8},
    } as unknown as State;
    return <TooltipProvider><SpaceSection state={state} busy={false} run={async action => action()}/></TooltipProvider>;
  };
  const toggle = () => document.querySelector<HTMLButtonElement>('[aria-label="Exiger un code de déverrouillage"]');
  const view = render(panel(true, 'all'));
  try {
    for (const exists of [true, false]) {
      view.rerender(panel(exists, 'all'));
      assert.equal(toggle()?.disabled, true);
      await act(async () => { toggle()!.click(); });
      assert.deepEqual(requests, []);
      assert.ok(document.body.textContent?.includes('imposé par votre organisation'));
      assert.ok(!document.body.textContent?.includes('Retirer le code'));
      view.rerender(panel(exists, 'person'));
      assert.equal(toggle()?.disabled, false);
      assert.ok(document.body.textContent?.includes('imposé par votre organisation'));
      view.rerender(panel(exists, 'person', false));
      assert.equal(toggle(), null);
      assert.ok(document.body.textContent?.includes('imposé par votre organisation'));
      view.rerender(panel(exists));
      assert.ok(document.body.textContent?.includes('imposé par l’administrateur'));
    }
    view.rerender(panel(false, 'all', true, false));
    assert.equal(toggle()?.disabled, true);
    assert.ok(document.body.textContent?.includes('Réglé par votre organisation.'));
    assert.ok(document.body.textContent?.includes('Protéger par un code'));
    view.rerender(panel(true, 'person'));
    await act(async () => { toggle()!.click(); });
    assert.deepEqual(requests, [['vault', true]]);
  } finally { view.unmount(); delete window.go; }
});
