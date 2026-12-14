import { useEffect, useId, useState } from 'react';
import { TriangleAlert } from 'lucide-react';
import { api, type Person, type State, type TransferSelection, type TransferActivation } from '@/bridge';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { ActivationCodes, CancelTransferButton, Choice, TransferChoices } from '@/components/policy-transfer';
import { PasswordInput } from '@/components/password-input';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Spinner } from '@/components/ui/spinner';

type Props = {source:Person;state:State;busy:boolean;run(action:()=>Promise<void>):Promise<void>;done():void};

// A single selected person; the choices and activation result are shared with
// the portable model. Neither computer nor organization is offered here.
export function DuplicatePersonDialog({source,busy,run,done}:Props) {
 const id=useId();
 const [available,setAvailable]=useState<TransferSelection|null>(null);
 const [selection,setSelection]=useState<TransferSelection|null>(null);
 const [error,setError]=useState('');
 const [administratorCode,setAdministratorCode]=useState('');
 const [closeIslets,setCloseIslets]=useState(false);
 const [working,setWorking]=useState(false);
 const [activations,setActivations]=useState<TransferActivation[]>([]);
 const [message,setMessage]=useState('');
 const blocked=busy||working;
 useEffect(()=>{let alive=true;void api().ReadExportOptions('',[source.id]).then(options=>{
  if(!alive)return;
  const person=options.people?.find(p=>p.key===source.id);
  if(!person){setError('Cette personne n’est plus disponible.');return;}
  const local:TransferSelection={purpose:'model',organization:false,computer:false,public_name:false,inventory_number:false,base_state:true,people:[person]};
  setAvailable(local);
  setSelection({...local,people:[{...person,name:'',policy:true,secrets:[]}]});
 }).catch(e=>{if(alive)setError(String(e));});return()=>{alive=false;};},[source.id]);
 const readAccess=()=>void run(async()=>{
  const next=await api().ReadExportOptions(administratorCode,[source.id]);
  const person=next.people.find(p=>p.key===source.id);
  if(!person)return;
  setAvailable(previous=>previous?{...previous,people:[person]}:previous);
  setSelection(previous=>previous?{...previous,people:previous.people.map(p=>({...p,secret_names:person.secret_names}))}:previous);
  setAdministratorCode('');
 });
 const duplicate=()=>{
  if(!selection)return;
  setWorking(true);
  void run(async()=>{
   try {
    const result=await api().DuplicatePerson(source.id,selection,administratorCode,closeIslets);
    setActivations(result.activations??[]);setMessage(result.message);
   } finally {setAdministratorCode('');}
  }).finally(()=>setWorking(false));
 };
 const chosen=selection?.people[0];
 const recovery=!!chosen?.recovery_required&&(chosen.settings||chosen.catalogs||(chosen.islets?.length??0)>0||(chosen.secrets?.length??0)>0);
 const current=!!selection&&!selection.base_state&&(chosen?.islets?.length??0)>0;
 return <Dialog open onOpenChange={open=>{if(!open&&!blocked)done();}}><DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-xl">
  {activations.length>0?<ActivationCodes activations={activations} message={message} done={done} local/>:<>
   <DialogHeader><DialogTitle>Dupliquer {source.name||'cette personne'}</DialogTitle><DialogDescription>Choisissez ce que la nouvelle personne retrouvera sur cet ordinateur. Elle choisira son propre code de déverrouillage.</DialogDescription></DialogHeader>
   {error?<p role="alert" className="text-sm text-destructive">{error}</p>:!selection||!available?<p role="status" className="flex items-center gap-2"><Spinner/>Lecture des éléments disponibles…</p>:<div className="grid gap-4">
    <TransferChoices selection={selection} onChange={setSelection} busy={blocked} people={available.people} available={available} rename fixedPerson/>
    <Choice id={`${id}-base`} checked={selection.base_state} disabled={blocked} onChange={base_state=>setSelection({...selection,base_state})}>Repartir de l’état de base des îlots</Choice>
    {current&&<><Alert><TriangleAlert/><AlertDescription>Les îlots dans leur état actuel peuvent contenir des documents, des mots de passe enregistrés et des comptes ouverts, même sans copier les documents personnels.</AlertDescription></Alert><Choice id={`${id}-close`} checked={closeIslets} disabled={blocked} onChange={setCloseIslets}>Fermer les îlots sélectionnés avant la copie. Enregistrez d’abord le travail en cours.</Choice></>}
    {chosen?.recovery_required&&<div className="grid gap-2"><Label htmlFor={`${id}-admin`}>Code administrateur</Label><PasswordInput id={`${id}-admin`} autoComplete="off" value={administratorCode} disabled={blocked} onChange={e=>setAdministratorCode(e.target.value)}/><p className="text-sm text-muted-foreground">Pour ouvrir le coffre source avec son accès de récupération.</p><Button disabled={blocked||!administratorCode} onClick={readAccess}>Lire les accès enregistrés</Button></div>}
    {working&&<p role="status" className="flex items-center gap-2"><Spinner/>Préparation de la nouvelle personne… Gardez cet ordinateur allumé.</p>}
   </div>}
   <DialogFooter>{working?<CancelTransferButton/>:<Button variant="ghost" disabled={blocked} onClick={done}>Annuler</Button>}<Button disabled={blocked||!chosen?.name.trim()||(recovery&&!administratorCode)||(current&&!closeIslets)} onClick={duplicate}>Dupliquer</Button></DialogFooter>
  </>}
 </DialogContent></Dialog>;
}
