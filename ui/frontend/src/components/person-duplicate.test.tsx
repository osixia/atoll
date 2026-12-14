import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { DuplicatePersonDialog } from '@/components/person-duplicate';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type State, type TransferSelection } from '@/bridge';

test('local duplication excludes documents and secrets by default and requires a name and closure confirmation', async () => {
 const requests:unknown[][]=[];
 const options:TransferSelection={purpose:'restore',organization:true,computer:true,public_name:true,inventory_number:true,base_state:false,people:[{key:'alice',name:'Alice',policy:true,settings:true,islets:['islet-1'],islet_names:{'islet-1':'Internet'},secrets:['vpn:one'],secret_names:{'vpn:one':'Bureau'},recovery_required:false}]};
 window.go={desktop:{API:{ReadExportOptions:async()=>options,DuplicatePerson:async(...args:unknown[])=>{requests.push(args);return {activations:[{person:'bob',name:'Bob',code:'0123456789ABCDEFGHJKMNPQ'}],message:'Personne préparée.'};}} as unknown as ReturnType<typeof api>}};
 const source={id:'alice',name:'Alice',admitted:true,open:true};
 const view=render(<TooltipProvider><DuplicatePersonDialog source={source} state={{} as State} busy={false} run={async action=>action()} done={()=>{}}/></TooltipProvider>);
 const control=(text:string)=>{const label=[...document.querySelectorAll('label')].find(e=>e.textContent===text);assert.ok(label,text);const item=document.getElementById(label.htmlFor);assert.ok(item,text);return item;};
 try {
  await act(async()=>{await new Promise<void>(resolve=>setImmediate(resolve));});
  assert.equal(control('Préférences').getAttribute('data-state'),'checked');
  assert.equal(control('Bureau').getAttribute('data-state'),'unchecked');
  assert.equal(control('Repartir de l’état de base des îlots').getAttribute('data-state'),'checked');
  assert.ok(!document.body.textContent?.includes('Réglages de l’ordinateur'));
  const input=control('Nom de la personne à créer') as HTMLInputElement;
  assert.equal(input.value,'');
  const button=[...document.querySelectorAll('button')].find(e=>e.textContent==='Dupliquer');assert.ok(button);assert.equal(button.disabled,true);
  act(()=>{(control('Repartir de l’état de base des îlots') as HTMLButtonElement).click();});
  assert.ok(document.body.textContent?.includes('même sans copier les documents personnels'));
  assert.equal(control('Fermer les îlots sélectionnés avant la copie. Enregistrez d’abord le travail en cours.').getAttribute('data-state'),'unchecked');
  assert.equal(requests.length,0);

 } finally {view.unmount();delete window.go;}
});
