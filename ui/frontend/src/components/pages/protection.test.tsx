import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { ChangeSecret, SpaceSection } from '@/components/pages/protection';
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
