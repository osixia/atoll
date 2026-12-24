import { useId, useState } from 'react';
import { Download, TriangleAlert, Upload } from 'lucide-react';
import { toast } from 'sonner';
import { api, type State, type USBFile, type TransferSelection, type TransferActivation } from '@/bridge';
import { useReserved } from '@/components/admin';
import { TransferLock } from '@/components/admin-rules';
import { PersonCodes } from '@/components/code-shown';
import { ExportDialog } from '@/components/export-dialog';
export { ExportForm } from '@/components/export-dialog';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { PasswordInput } from '@/components/password-input';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { USBFileChooser } from '@/components/usb-file-chooser';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';

type Run = (action: () => Promise<void>) => Promise<void>;

// The settings of this computer carried on a key to another (ARCHITECTURE.md
// 8), in the administrator mode: osixia-atoll-agent writes and reads the key, seals
// the file with its own generated code or a chosen password,
// or leaves it in clear once the person is told; the interface chooses the
// key or the file, and asks a password only when the file has one. Each of
// the export and the import has its lock, the rule of this computer; either
// closes the duplication of a person too (osixia-atoll-agent requires both).
export function ExportSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const [open, setOpen] = useState(false);
  if (!state.admin?.available) return null;
  const forbidden = state.transfer?.exportAllowed === false;
  return <SettingsSection icon={<Upload/>} title="Exporter" action={<TransferLock state={state} rule="export" busy={busy} run={run}/>}
    description={forbidden ? 'Interdit sur cet ordinateur, comme la duplication d’une personne.' : 'Pour reprendre ce poste sur un autre ordinateur, ou préparer un modèle pour une nouvelle personne.'}>
    <SettingsRow>
      <Button size="sm" disabled={busy || forbidden} onClick={() => reserved.guard(() => setOpen(true))}>Exporter sur une clé</Button>
    </SettingsRow>
    {reserved.dialog}
    <Dialog open={open} onOpenChange={next => { if (!next && !busy) setOpen(false); }}>
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-xl">
        {open && <ExportDialog state={state} busy={busy} run={run} done={() => setOpen(false)}/>}
      </DialogContent>
    </Dialog>
  </SettingsSection>;
}

// The import, with the repair of an interrupted one; closed by its lock,
// the duplication of a person too (osixia-atoll-agent refuses all three).
export function ImportSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const [dialog, setDialog] = useState<'import' | 'repair' | null>(null);
  if (!state.admin?.available) return null;
  const forbidden = state.transfer?.importAllowed === false;
  return <SettingsSection icon={<Download/>} title="Importer" action={<TransferLock state={state} rule="import" busy={busy} run={run}/>}
    description={forbidden ? 'Interdit sur cet ordinateur, comme la duplication d’une personne.' : 'Pour reprendre ce qu’un autre ordinateur a exporté sur une clé.'}>
    <SettingsRow>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" disabled={busy || forbidden} onClick={() => reserved.guard(() => setDialog('import'))}>Importer depuis une clé</Button>
        {state.personsAddable && !forbidden && <Button size="sm" variant="outline" disabled={busy} onClick={() => reserved.guard(() => setDialog('repair'))}>Reprendre un import interrompu</Button>}
      </div>
    </SettingsRow>
    {reserved.dialog}
    <Dialog open={dialog !== null} onOpenChange={next => { if (!next && !busy) setDialog(null); }}>
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-xl">
        {dialog === 'import' && <ImportDialog state={state} busy={busy} run={run} done={() => setDialog(null)}/>}
        {dialog === 'repair' && <RepairImportDialog administratorCodeRequired={state.admin.protected} busy={busy} run={run} done={() => setDialog(null)}/>}
      </DialogContent>
    </Dialog>
  </SettingsSection>;
}

export function ImportDialog({state, busy, run, done}: {state: State; busy: boolean; run: Run; done(): void}) {
  const id = useId();
  const [file, setFile] = useState<USBFile | null>(null);
  const [password, setPassword] = useState('');
  const [selection, setSelection] = useState<TransferSelection | null>(null);
  const [available, setAvailable] = useState<TransferSelection | null>(null);
  const [activations, setActivations] = useState<TransferActivation[]>([]);
  const [message, setMessage] = useState('');
  const [importing, setImporting] = useState(false);
  // Ask only when the export needs its own code or chosen password.
  const [asks, setAsks] = useState<null | {code: boolean}>(null);
  const take = () => void run(async () => {
    if (!file) return;
    setImporting(!!selection);
    const result = await api().ImportPolicy(file, password, selection ? {...selection, apply:true} : null).finally(() => setImporting(false));
    if (result.needsPassword) { setAsks({code: result.generatedCode}); return; }
    if (!selection && result.selection) { const s = {...result.selection, people: result.selection.people ?? [], base_state: !!result.selection.base_state}; setAvailable(s); setSelection({...s, public_name:false, inventory_number:false,people:s.people.map(p => ({...p,secrets:[]}))}); return; }
    setPassword('');
    if (result.activations?.length) { setMessage(result.message || ''); setActivations(result.activations); return; }
    toast.success(result.message || 'Éléments importés.');
    done();
  });
  if (activations.length) return <ActivationCodes activations={activations} message={message} done={done}/>;
  return <>
    <DialogHeader>
      <DialogTitle>Reprendre des réglages depuis une clé</DialogTitle>
      <DialogDescription>{selection?.from_mdm ? 'Ce dossier s’applique en entier : il n’y a rien à choisir.' : 'Lisez le contenu du dossier, puis choisissez ce que vous voulez reprendre. Les personnes existantes seront conservées.'}</DialogDescription>
    </DialogHeader>
    <div className="grid gap-4">
 {busy && <p role="status" className="text-sm text-muted-foreground">Transfert en cours…</p>}
      <USBFileChooser kind="policy" value={file} state={state} busy={busy} run={run} onChange={next => { setFile(next); setAsks(null); setPassword(''); setSelection(null); setAvailable(null); }}/>
      {selection?.from_mdm && <OrganizationFolder selection={selection}/>}
      {selection && available && !selection.from_mdm && <TransferChoices selection={selection} onChange={setSelection} busy={busy} people={available.people} available={available} rename/>}
      {selection?.purpose === 'model' && !selection.base_state && <Alert><TriangleAlert/><AlertDescription>Ce modèle peut contenir des documents, des mots de passe enregistrés et des sessions ouvertes.</AlertDescription></Alert>}
      {asks && <div className="grid gap-2">
        <Label htmlFor={id}>{asks.code ? 'Code de l’export' : 'Mot de passe de l’export'}</Label>
        <PasswordInput id={id} autoComplete="off" value={password} disabled={busy} onChange={e => setPassword(e.target.value)}/>
      </div>}
    </div>
    <DialogFooter>
      {selection && <Button type="button" variant="ghost" disabled={busy} onClick={() => {setSelection(null);setAvailable(null);}}>Relire le contenu</Button>}
      {importing ? <CancelTransferButton/> : <Button type="button" variant="ghost" disabled={busy} onClick={done}>Annuler</Button>}
      <Button type="button" disabled={busy || !file || (!!asks && !password) || (!!selection && selection.people.some(p => !p.name.trim()))} onClick={take}>{selection?.from_mdm ? 'Importer' : selection ? 'Importer les éléments choisis' : 'Lire le contenu'}</Button>
    </DialogFooter>
  </>;
}

// What a folder the organization prepared for this computer brings: it
// applies whole (osixia-atoll-agent), nothing to choose.
function OrganizationFolder({selection: s}: {selection: TransferSelection}) {
  return <div className="grid gap-2 text-sm">
    <p>Votre organisation a préparé ce dossier pour cet ordinateur. Il remplace :</p>
    <ul className="ml-5 list-disc">
      {s.organization && <li>Les réglages de l’organisation</li>}
      {s.computer && <li>Les réglages de l’ordinateur</li>}
      {s.people.map(p => <li key={p.key}>Les autorisations de {p.name || 'Personne'}</li>)}
    </ul>
  </div>;
}

function RepairImportDialog({administratorCodeRequired, busy, run, done}: {administratorCodeRequired: boolean; busy: boolean; run: Run; done(): void}) {
  const id = useId();
  const [code, setCode] = useState('');
  const [people, setPeople] = useState<TransferSelection['people'] | null>(null);
  const [activation, setActivation] = useState<TransferActivation | null>(null);
  const [withActivation, setWithActivation] = useState(!administratorCodeRequired);
  if (activation) return <ActivationCodes activations={[activation]} message="" done={done}/>;
  const read = () => void run(async () => setPeople(await api().ReadPendingImportRepairs(code) ?? []));
  const repair = (person: string) => void run(async () => {
    setActivation(await api().RepairPendingImport(person, withActivation ? '' : code, withActivation ? code : ''));
    setCode('');
  });
  return <>
    <DialogHeader>
      <DialogTitle>Reprendre un import interrompu</DialogTitle>
      <DialogDescription>{withActivation ? 'Saisissez le code d’activation déjà remis pour retrouver les données préparées sur cet ordinateur.' : 'Confirmez le code administrateur pour retrouver les personnes dont les données sont encore sur cet ordinateur.'}</DialogDescription>
    </DialogHeader>
    <div className="grid gap-2">
      <Label htmlFor={id}>{withActivation ? 'Code d’activation' : 'Code administrateur'}</Label>
      <PasswordInput id={id} value={code} disabled={busy} autoComplete="off" onChange={event => {setCode(event.target.value); setPeople(null);}}/>
      {people?.length === 0 && <p className="text-sm text-muted-foreground">Aucun import interrompu ne peut être repris ici. Utilisez la clé d’origine.</p>}
      {people?.map(person => <Button key={person.key} disabled={busy} onClick={() => repair(person.key)}>Reprendre pour {person.name}</Button>)}
      {administratorCodeRequired && <Button variant="ghost" disabled={busy} onClick={() => {setWithActivation(value => !value); setCode(''); setPeople(null);}}>{withActivation ? 'Utiliser le code administrateur' : 'Utiliser un code d’activation déjà remis'}</Button>}
    </div>
    <DialogFooter>
      <Button variant="ghost" disabled={busy} onClick={done}>Annuler</Button>
      {withActivation ? <Button disabled={busy || !code} onClick={() => repair('')}>Reprendre</Button> : people === null && <Button disabled={busy || !code} onClick={read}>Afficher les personnes</Button>}
    </DialogFooter>
  </>;
}

// The codes drawn by an import, shown once; a person exported with her
// activation code has none drawn here: hers is the one given with the export.
export function ActivationCodes({activations, message, done, local=false}: {activations: TransferActivation[]; message: string; done(): void; local?:boolean}) {
  const drawn = activations.filter(a => a.code);
  const given = activations.filter(a => !a.code);
  return <>
    <DialogHeader><DialogTitle>Personnes préparées</DialogTitle><DialogDescription>{local ? 'Remettez ce code d’activation à la nouvelle personne. Elle choisira son propre code de déverrouillage à son premier démarrage.' : drawn.length > 0 ? 'Remettez à chaque personne son code d’activation, séparément de la clé. Elle choisira ensuite son nouveau code de déverrouillage.' : 'Chaque personne commencera par le code d’activation donné avec l’export, puis choisira son nouveau code de déverrouillage.'}</DialogDescription></DialogHeader>
    {message && <p className="text-sm text-muted-foreground">{message}</p>}
    {drawn.length > 0 && <div className="grid gap-5"><PersonCodes activations={drawn}/></div>}
    {drawn.length > 0 && given.length > 0 && <p className="text-sm">{given.map(a => a.name).join(', ')} : {given.length > 1 ? 'leurs codes d’activation sont ceux donnés avec l’export.' : 'son code d’activation est celui donné avec l’export.'}</p>}
    {drawn.length > 0 ? <><p className="text-sm text-muted-foreground">Ces codes ne seront plus affichés après la fermeture.</p><DialogFooter><Button onClick={done}>J’ai conservé les codes</Button></DialogFooter></>
      : <DialogFooter><Button onClick={done}>Fermer</Button></DialogFooter>}
  </>;
}

export function CancelTransferButton() {
  const [requested, setRequested] = useState(false);
  const cancel = () => {
    setRequested(true);
    void api().CancelPolicyTransfer().catch(error => {
      setRequested(false);
      toast.error(String(error));
    });
  };
  return <Button type="button" variant="ghost" disabled={requested} onClick={cancel}>
    {requested ? 'Annulation en cours…' : 'Annuler le transfert'}
  </Button>;
}

export function Choice({id, checked, disabled, onChange, children}: {id:string;checked:boolean;disabled?:boolean;onChange(value:boolean):void;children:React.ReactNode}) {
 return <div className="flex items-center gap-2"><Checkbox id={id} checked={checked} disabled={disabled} onCheckedChange={v => onChange(v === true)}/><Label htmlFor={id}>{children}</Label></div>;
}
export function TransferChoices({selection:s,onChange,busy,people,available,rename=false,fixedPerson=false}: {selection:TransferSelection;onChange(s:TransferSelection):void;busy:boolean;people:TransferSelection['people'];available?:TransferSelection;rename?:boolean;fixedPerson?:boolean}) {
 const id=useId();
 return <div className="grid gap-3">
  {(!available || available.organization) && <Choice id={`${id}-org`} checked={!!s.organization} disabled={busy} onChange={organization => onChange({...s,organization})}>Organisation</Choice>}
  {(!available || available.computer) && <Choice id={`${id}-pc`} checked={!!s.computer} disabled={busy} onChange={computer => onChange({...s,computer})}>Réglages de l’ordinateur</Choice>}
  {s.computer && <div className="ml-6 grid gap-3">
   {(!available || available.public_name) && <Choice id={`${id}-name`} checked={!!s.public_name} disabled={busy} onChange={public_name => onChange({...s,public_name})}>Reprendre le nom de l’ordinateur</Choice>}
   {(!available || available.inventory_number) && <Choice id={`${id}-inventory`} checked={!!s.inventory_number} disabled={busy} onChange={inventory_number => onChange({...s,inventory_number})}>Reprendre le numéro d’inventaire</Choice>}
  </div>}
  {people.map(p => {const chosen=s.people.find(c => c.key===p.key);return <div key={p.key} className="grid gap-2">
   {fixedPerson ? <p className="text-sm font-medium">{p.name || 'Personne'}</p> : <Choice id={`${id}-${p.key}`} checked={!!chosen} disabled={busy} onChange={selected => onChange({...s,people:selected ? (s.purpose==='model' ? [{...p,secrets:[]}] : [...s.people,{...p,secrets:[]}]) : s.people.filter(c => c.key!==p.key)})}>{p.name || 'Personne'}</Choice>}
   {chosen && <div className="ml-6"><Choice id={`${id}-${p.key}-policy`} checked={!!chosen.policy} disabled={busy} onChange={policy => onChange({...s,people:s.people.map(c => c.key===p.key ? {...c,policy} : c)})}>Autorisations</Choice></div>}
   {chosen && p.settings && <div className="ml-6"><Choice id={`${id}-${p.key}-settings`} checked={!!chosen.settings} disabled={busy} onChange={settings => onChange({...s,people:s.people.map(c => c.key===p.key ? {...c,settings} : c)})}>Préférences</Choice></div>}
   {chosen && p.catalogs && <div className="ml-6"><Choice id={`${id}-${p.key}-catalogs`} checked={!!chosen.catalogs} disabled={busy} onChange={catalogs => onChange({...s,people:s.people.map(c => c.key===p.key ? {...c,catalogs} : c)})}>Catalogues d’îlots</Choice></div>}
   {chosen && (p.islets ?? []).length>0 && <div className="ml-6 grid gap-2">{!available && <p className="text-sm text-muted-foreground">Les documents sont dans les îlots : ils partent avec un îlot dans son état actuel.</p>}{(p.islets ?? []).map(islet => <Choice key={islet} id={`${id}-${p.key}-${islet}`} checked={!!chosen.islets?.includes(islet)} disabled={busy} onChange={selected => onChange({...s,people:s.people.map(c => c.key!==p.key ? c : {...c,islets:selected ? [...(c.islets ?? []),islet] : (c.islets ?? []).filter(v => v!==islet)})})}>{p.islet_names?.[islet] || 'Îlot'}</Choice>)}</div>}
   {chosen && (p.secrets ?? []).length>0 && <div className="ml-6 grid gap-2"><p className="text-sm text-muted-foreground">Accès à transmettre : les connexions et les jetons non sélectionnés ne seront pas copiés.</p>{(p.secrets ?? []).map(secret => <Choice key={secret} id={`${id}-${p.key}-${secret}`} checked={!!chosen.secrets?.includes(secret)} disabled={busy} onChange={selected => onChange({...s,people:s.people.map(c => c.key!==p.key ? c : {...c,secrets:selected ? [...(c.secrets ?? []),secret] : (c.secrets ?? []).filter(v => v!==secret)})})}>{p.secret_names?.[secret] || 'Accès enregistré'}</Choice>)}</div>}
   {rename && chosen && <div className="ml-6 grid gap-2"><Label htmlFor={`${id}-${p.key}-new`}>Nom de la personne à créer</Label><Input id={`${id}-${p.key}-new`} value={chosen.name} maxLength={64} disabled={busy} onChange={e => onChange({...s,people:s.people.map(c => c.key===p.key ? {...c,name:e.target.value} : c)})}/></div>}
  </div>})}
 </div>;
}
