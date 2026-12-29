import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { ChangeSecret, DockSettings, FirmwareSection, KeyRequiredPrompt, SpaceSection, CodeRulesSection } from '@/components/pages/protection';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type Firmware, type State } from '@/bridge';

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


test('even an administrator can only change the unlocking code', () => {
  const state = {admin: {available: true, protected: true, open: true}, devices: [], vault: {available: true, exists: true, minSecret: 8}} as unknown as State;
  const view = render(<TooltipProvider><SpaceSection state={state} busy={false} run={async action => action()}/></TooltipProvider>);
  try {
    assert.ok(document.body.textContent?.includes('Changer de code'));
    assert.ok(!document.body.textContent?.includes('Retirer le code'));
    assert.equal(document.querySelector('[aria-label="Exiger un code de déverrouillage"]'), null);
  } finally { view.unmount(); }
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
      vault: {available: true, exists: true},
      codeRules: {pinMin: 6, codeMin: 12, pinChoices: [4, 6, 8], codeChoices: [8, 12, 16]},
    } as unknown as State;
    return <TooltipProvider><CodeRulesSection state={state} busy={false} run={async action => action()}/></TooltipProvider>;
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
      vault: {available: true, exists: true}, devices: [],
      codeRules: {pinMin: 6, codeMin: 12, pinChoices: [6], codeChoices: [12], securityKey: required},
    } as unknown as State;
    return <TooltipProvider><CodeRulesSection state={state} busy={false} run={async action => action()}/></TooltipProvider>;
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

// The protected disk shows only when it is there or asked: asked and not
// there, never believed in place, with what gives it.
test('the protected disk asked after the installation is said missing', () => {
  const on = {secureBoot: 'on', memoryErased: 'on', memoryEncrypted: 'on', dma: 'on', tpm: 'on'} as const;
  const section = (authenticatedDisk: Firmware['authenticatedDisk']) => <TooltipProvider><FirmwareSection firmware={{...on, authenticatedDisk}}/></TooltipProvider>;
  const title = 'Disque protégé contre les modifications', missing = 'seule une nouvelle installation peut l’ajouter';
  const view = render(section('absent'));
  const text = () => document.body.textContent ?? '';
  try {
    assert.ok(!text().includes(title));
    view.rerender(section('off'));
    assert.ok(text().includes(title) && text().includes(missing) && text().includes('Non'));
    view.rerender(section('on'));
    assert.ok(text().includes(title) && !text().includes(missing) && !text().includes('Non'));
  } finally { view.unmount(); }
});
