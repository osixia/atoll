import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { PersonsSection } from '@/components/persons';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type State } from '@/bridge';

test('person deletion requires confirmation and never offers the current person', async()=>{
 const requests:string[]=[];
 window.go={desktop:{API:{RemovePerson:async(id:string)=>{requests.push(id);}} as unknown as ReturnType<typeof api>}};
 const state={admin:{available:true,protected:true,open:true},personsAddable:true,persons:[{id:'alice',name:'Alice',open:true,admitted:true},{id:'bob',name:'Bob',open:false,admitted:false}],transfer:{importAllowed:false}} as unknown as State;
 const view=render(<TooltipProvider><PersonsSection state={state} busy={false} run={async action=>action()}/></TooltipProvider>);
 try{
  const buttons=[...document.querySelectorAll('button')].filter(b=>b.textContent==='Supprimer');assert.equal(buttons.length,1);
  act(()=>buttons[0].click());
  assert.equal(requests.length,0);
  assert.ok(document.body.textContent?.includes('Supprimer Bob ?'));
  assert.ok(document.body.textContent?.includes('Cette action est définitive'));
  const confirm=[...document.querySelectorAll('button')].find(b=>b.textContent==='Supprimer cette personne');assert.ok(confirm);
  await act(async()=>{confirm.click();});
  assert.deepEqual(requests,['bob']);
  const own={...state,personsAddable:false,persons:[{id:'alice',name:'',open:true,admitted:true}]} as unknown as State;
  view.rerender(<TooltipProvider><PersonsSection state={own} busy={false} run={async action=>action()}/></TooltipProvider>);
  assert.equal([...document.querySelectorAll('button')].filter(b=>b.textContent==='Supprimer').length,0);
  // In a session added to a Linux, the administrator sees the person of
  // another account, named by it or said gone, and removes her once
  // confirmed; never the session open.
  const others={...own,persons:[...own.persons!,{id:'bob',name:'',open:false,admitted:true,accountGone:true},{id:'carl',name:'',open:false,admitted:true,accountName:'Carl Martin'}]} as unknown as State;
  view.rerender(<TooltipProvider><PersonsSection state={others} busy={false} run={async action=>action()}/></TooltipProvider>);
  assert.ok(document.body.textContent?.includes('Compte supprimé'));
  assert.ok(document.body.textContent?.includes('Carl Martin'));
  const offered=[...document.querySelectorAll('button')].filter(b=>b.textContent==='Supprimer');assert.equal(offered.length,2);
  act(()=>offered[1].click());
  assert.ok(document.body.textContent?.includes('Supprimer Carl Martin ?'));
  assert.ok(document.body.textContent?.includes('repartira de zéro'));
  const confirmOther=[...document.querySelectorAll('button')].find(b=>b.textContent==='Supprimer cette personne');assert.ok(confirmOther);
  await act(async()=>{confirmOther.click();});
  assert.deepEqual(requests,['bob','carl']);
 }finally{view.unmount();delete window.go;}
});
