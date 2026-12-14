import { useId, useState, type FormEvent } from 'react';
import { Copy, User, UserPlus } from 'lucide-react';
import { api, type ActivationCode, type Person, type State } from '@/bridge';
import { useReserved } from '@/components/admin';
import { useAccountName } from '@/lib/account-name';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { PasswordInput } from '@/components/password-input';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Spinner } from '@/components/ui/spinner';
import { DuplicatePersonDialog } from '@/components/person-duplicate';

type Run = (action: () => Promise<void>) => Promise<void>;

// The name a person shows: the one given, or the first person, who had
// none, as « Vous » for themselves.
export function personName(p: Person): string {
  return p.name || (p.open ? 'Vous' : 'Sans nom');
}

// The people of the computer (ARCHITECTURE.md 2.1, 6.0.1), on our ISO: each
// with their space and their policy, chosen on « Qui êtes-vous ? » at the
// start. Adding one is reserved to the administrator: their name, the rules
// they start with (those of a person here, copied), then whether they
// start now, the computer restarting for them, or later, with a code.
export function PersonsSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const account = useAccountName(state);
  const [deleting, setDeleting] = useState<Person | null>(null);
  const [removing, setRemoving] = useState(false);
  const [rekey, setRekey] = useState<Person | null>(null);
 const [administratorCode,setAdministratorCode]=useState('');
 const [duplicate, setDuplicate] = useState<Person | null>(null);
 const [adding, setAdding] = useState(false);
  const [code, setCode] = useState<{person: Person; code: ActivationCode} | null>(null);
  const persons = state.persons ?? [];
  const removeDialog = (name: string, extra?: string) => <RemovePersonDialog person={deleting} name={name} extra={extra} removing={removing} busy={busy}
    onClose={() => setDeleting(null)} onRemove={id => {
      setRemoving(true);
      void run(async () => {await api().RemovePerson(id);setDeleting(null);}).finally(() => setRemoving(false));
    }}/>;
  // Outside our ISO, one person by account of the computer (ARCHITECTURE.md
  // 2.1), named by it: hers is shown, nothing to rename, add or duplicate.
  // The administrator mode opened by the administrator code also lists those
  // of the other accounts (ARCHITECTURE.md 6.2), named by theirs, to remove
  // the person of an account the computer no longer has; the session open
  // never.
  if (!state.personsAddable) return <SettingsSection icon={<User/>} title="Personnes" description="Une seule personne par session de cet ordinateur. Pour une autre personne, ouvrez une autre session.">
    {persons.map(p => p.open
      ? <SettingsRow key={p.id} title={account ? account : <span className="text-muted-foreground">Sans nom</span>}>
        <Badge variant="secondary">Session en cours</Badge>
      </SettingsRow>
      : <SettingsRow key={p.id} title={sessionName(p)} description={p.accountGone ? 'Cette session n’existe plus. Ses îlots et ses documents sont encore sur cet ordinateur.' : 'Une autre session de cet ordinateur.'}>
        <Button size="sm" variant="ghost" disabled={busy || removing} onClick={() => reserved.guard(() => setDeleting(p))}>Supprimer</Button>
      </SettingsRow>)}
    {removeDialog(deleting?.accountName || 'cette personne', deleting && !deleting.accountGone ? 'Sa session reste sur cet ordinateur, mais repartira de zéro.' : undefined)}
    {reserved.dialog}
  </SettingsSection>;
  const newCode = (person: Person) => void run(async () => setCode({person, code: await api().NewActivationCode(person.id, '')}));
  return <SettingsSection icon={<User/>} title="Personnes" description="Chacun a ses îlots et ses réglages. Au démarrage, chacun choisit son nom, puis tape son code de déverrouillage s’il en a un."
    action={<Button size="sm" disabled={busy} onClick={() => reserved.guard(() => setAdding(true))}><UserPlus/>Ajouter une personne</Button>}>
    {persons.map(p => <SettingsRow key={p.id} title={personName(p)} description={p.open ? 'Ouverte en ce moment.' : p.admitted ? undefined : 'N’a pas encore commencé.'}>
      {!p.admitted && !p.open && <Button size="sm" variant="outline" disabled={busy} onClick={() => reserved.guard(() => {if(p.importPending){setAdministratorCode('');setRekey(p);}else newCode(p);})}>Code d’activation</Button>}
      {state.transfer?.importAllowed !== false && (p.admitted || p.open) && <Button size="sm" variant="outline" disabled={busy} onClick={() => reserved.guard(() => setDuplicate(p))}><Copy/>Dupliquer</Button>}
      {!p.open && <Button size="sm" variant="ghost" disabled={busy || removing} onClick={() => reserved.guard(() => setDeleting(p))}>Supprimer</Button>}
      {p.open && <Badge variant="secondary">Session en cours</Badge>}
    </SettingsRow>)}
    {removeDialog(deleting ? personName(deleting) : 'cette personne')}
    {duplicate && <DuplicatePersonDialog source={duplicate} state={state} busy={busy} run={run} done={() => setDuplicate(null)}/>}
    <AddPersonDialog state={state} open={adding} onOpenChange={setAdding} run={run} onCode={setCode}/>
    <Dialog open={!!rekey} onOpenChange={open => {if(!open&&!busy){setRekey(null);setAdministratorCode('');}}}><DialogContent><DialogHeader><DialogTitle>Remplacer le code d’activation</DialogTitle><DialogDescription>Le nouveau code protégera les données à reprendre de {rekey ? personName(rekey) : ''}. L’ancien code ne fonctionnera plus.</DialogDescription></DialogHeader><Label htmlFor="import-admin-code">Code administrateur</Label><PasswordInput id="import-admin-code" autoComplete="off" value={administratorCode} disabled={busy} onChange={e => setAdministratorCode(e.target.value)}/><DialogFooter><Button variant="ghost" disabled={busy} onClick={() => {setRekey(null);setAdministratorCode('');}}>Annuler</Button><Button disabled={busy||!administratorCode} onClick={() => {if(rekey)void run(async () => {const next=await api().NewActivationCode(rekey.id,administratorCode);setCode({person:rekey,code:next});setRekey(null);setAdministratorCode('');});}}>Remplacer le code</Button></DialogFooter></DialogContent></Dialog>
    <CodeDialog shown={code} onClose={() => setCode(null)}/>
    {reserved.dialog}
  </SettingsSection>;
}

// sessionName names the person of another account of a Linux, listed to the
// administrator mode: by her account, or as gone when the Linux no longer
// has it.
function sessionName(p: Person): string {
  return p.accountName || (p.accountGone ? 'Compte supprimé' : 'Sans nom');
}

// Removing a person, once confirmed: everything of hers goes, the others
// keep theirs.
function RemovePersonDialog({person, name, extra, removing, busy, onClose, onRemove}: {
  person: Person | null; name: string; extra?: string; removing: boolean; busy: boolean; onClose(): void; onRemove(id: string): void;
}) {
  return <Dialog open={!!person} onOpenChange={open => {if (!open && !removing && !busy) onClose();}}><DialogContent>
    <DialogHeader>
      <DialogTitle>Supprimer {name} ?</DialogTitle>
      <DialogDescription>Ses îlots, ses documents, ses réglages et ses accès enregistrés seront supprimés de cet ordinateur. Cette action est définitive. {extra ? `${extra} ` : ''}Les données des autres personnes seront conservées.</DialogDescription>
    </DialogHeader>
    {removing && <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>Suppression de ses accès et de ses données… Cela peut prendre un moment.</p>}
    <DialogFooter>
      <Button variant="ghost" disabled={busy || removing} onClick={onClose}>Annuler</Button>
      <Button variant="destructive" disabled={busy || removing || !person} onClick={() => {if (person) onRemove(person.id);}}>Supprimer cette personne</Button>
    </DialogFooter>
  </DialogContent></Dialog>;
}

// Adding a person: their name and the rules they start with, then now or
// later.
function AddPersonDialog({state, open, onOpenChange, run, onCode}: {
  state: State; open: boolean; onOpenChange(open: boolean): void; run: Run;
  onCode(c: {person: Person; code: ActivationCode}): void;
}) {
  const field = useId();
  const persons = state.persons ?? [];
  const me = persons.find(p => p.open);
  const [name, setName] = useState('');
  // The person open without name yet (the first, made alone): theirs too,
  // for « Qui êtes-vous ? ».
  const [mine, setMine] = useState('');
  const unnamed = !!me && !me.name;
  const [from, setFrom] = useState(me?.id ?? 'none');
  const [added, setAdded] = useState<Person | null>(null);
  const [working, setWorking] = useState(false);
  const close = () => { onOpenChange(false); setName(''); setAdded(null); setWorking(false); };
  const add = (event: FormEvent) => {
    event.preventDefault();
    if (!name.trim() || unnamed && !mine.trim()) return;
    setWorking(true);
    void run(async () => {
      if (unnamed && me) await api().RenamePerson(me.id, mine);
      const id = await api().AddPerson(name, from === 'none' ? '' : from);
      setAdded({id, name: name.trim(), admitted: false, open: false});
    }).finally(() => setWorking(false));
  };
  // Now: the next start is theirs, without code; the computer restarts.
  const now = () => {
    if (!added) return;
    setWorking(true);
    void run(async () => {
      await api().StartPerson(added.id);
      await api().Shutdown(true, false);
    }).finally(() => setWorking(false));
  };
  const later = () => {
    if (!added) return;
    const person = added;
    setWorking(true);
    void run(async () => { const code = await api().NewActivationCode(person.id, ''); close(); onCode({person, code}); })
      .finally(() => setWorking(false));
  };
  return <Dialog open={open} onOpenChange={next => { if (!next) close(); }}>
    <DialogContent>
      {!added ? <form className="grid gap-5" onSubmit={add}>
        <DialogHeader>
          <DialogTitle>Ajouter une personne</DialogTitle>
          <DialogDescription>Cette personne aura ses propres îlots, et choisira son code de déverrouillage à son premier démarrage.</DialogDescription>
        </DialogHeader>
        {unnamed && <div className="grid gap-2">
          <Label htmlFor={`${field}-mine`}>Votre prénom</Label>
          <Input id={`${field}-mine`} autoFocus maxLength={64} value={mine} disabled={working} onChange={event => setMine(event.target.value)}/>
          <p className="text-sm text-muted-foreground">Au démarrage, chacun choisira son nom.</p>
        </div>}
        <div className="grid gap-2">
          <Label htmlFor={`${field}-name`}>{unnamed ? 'Prénom de la nouvelle personne' : 'Prénom'}</Label>
          <Input id={`${field}-name`} autoFocus={!unnamed} maxLength={64} value={name} disabled={working} onChange={event => setName(event.target.value)}/>
        </div>
        <div className="grid gap-2">
          <Label htmlFor={`${field}-from`}>Ses règles</Label>
          <Select value={from} disabled={working} onValueChange={setFrom}>
            <SelectTrigger id={`${field}-from`}><SelectValue/></SelectTrigger>
            <SelectContent>
              {persons.map(p => <SelectItem key={p.id} value={p.id}>Les mêmes que {p.open ? 'les vôtres' : personName(p)}</SelectItem>)}
              <SelectItem value="none">Aucune : tout se règle librement</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={working} onClick={close}>Annuler</Button>
          <Button type="submit" disabled={working || !name.trim() || unnamed && !mine.trim()}>{working && <Spinner/>}Ajouter</Button>
        </DialogFooter>
      </form> : <div className="grid gap-5">
        <DialogHeader>
          <DialogTitle>{added.name} est là ?</DialogTitle>
          <DialogDescription>Maintenant : l’ordinateur redémarre sur le premier démarrage de {added.name}, qui choisit son code de déverrouillage, sans autre code. Plus tard : un code d’activation à donner à {added.name}.</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" disabled={working} onClick={later}>Plus tard</Button>
          <Button disabled={working} onClick={now}>{working && <Spinner/>}Commencer maintenant</Button>
        </DialogFooter>
      </div>}
    </DialogContent>
  </Dialog>;
}

// The activation code of a person, shown once, with its QR code on demand.
function CodeDialog({shown, onClose}: {shown: {person: Person; code: ActivationCode} | null; onClose(): void}) {
  const [qr, setQR] = useState(false);
  const groups = shown?.code.code.match(/.{1,4}/g) ?? [];
  return <Dialog open={!!shown} onOpenChange={next => { if (!next) { setQR(false); onClose(); } }}>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Code d’activation de {shown ? personName(shown.person) : ''}</DialogTitle>
        <DialogDescription>À donner à {shown ? personName(shown.person) : ''}, qui le tape à son premier démarrage. Il ne servira qu’une fois et ne s’affichera plus.</DialogDescription>
      </DialogHeader>
      <div role="group" aria-label={`Code d’activation : ${groups.join(' ')}`} className="grid grid-cols-3 gap-x-6 gap-y-2 rounded-xl border bg-card px-5 py-5 text-center font-mono text-2xl font-medium tracking-[0.12em]">
        {groups.map((g, i) => <span key={i} aria-hidden>{g}</span>)}
      </div>
      {shown && (qr && shown.code.qr.size > 0
        ? <svg role="img" aria-label="Code d’activation en QR code" viewBox={`0 0 ${shown.code.qr.size} ${shown.code.qr.size}`} className="mx-auto size-44 rounded-lg bg-white" shapeRendering="crispEdges">
          <path d={shown.code.qr.path} fill="#000"/>
        </svg>
        : <Button variant="ghost" className="w-fit" onClick={() => setQR(true)}>Afficher en QR code</Button>)}
      <DialogFooter>
        <Button onClick={() => { setQR(false); onClose(); }}>Terminé</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

