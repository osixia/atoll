import { useEffect, useId, useState, type FormEvent } from 'react';
import { Library, Plus } from 'lucide-react';
import { api, type PolicyCatalog, type State } from '@/bridge';
import { lockedForAll, setBy } from '@/lib/organization';
import { useReserved } from '@/components/admin';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { PasswordInput } from '@/components/password-input';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Spinner } from '@/components/ui/spinner';

type Run = (action: () => Promise<void>) => Promise<void>;

const message = (cause: unknown) => cause instanceof Error ? cause.message : String(cause);

// The private catalogs the policy gives the person open (ARCHITECTURE.md
// 12.9), each with her own access: set here by the administrator, nothing
// asked to her. The access is kept by this computer and never shown back:
// replaced or removed with its catalog, never read.
export function PolicyCatalogsSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const [adding, setAdding] = useState(false);
  const [changing, setChanging] = useState<PolicyCatalog | null>(null);
  const me = (state.persons ?? []).find(p => p.open);
  const given = state.policyCatalogs ?? [];
  const catalogsLocked = lockedForAll(state, 'catalogs');
  const tokensLocked = lockedForAll(state, 'catalogTokens');
  const canChange = !tokensLocked && !!me && given.some(c => c.publisher === changing?.publisher && c.url === changing.url);
  useEffect(() => {
    if (catalogsLocked || !me) setAdding(false);
    if (!canChange) setChanging(null);
  }, [catalogsLocked, canChange, me]);
  if (!me) return null;
  return <SettingsSection icon={<Library/>} title="Catalogues privés"
    description={`Des îlots en plus pour ${me.name || 'la personne ouverte en ce moment'}, avec son propre jeton d’accès. Rien ne lui est demandé.${catalogsLocked ? ' Catalogues fixés ' + setBy(state, 'catalogs') + '.' : ''}`}
    action={<Button size="sm" disabled={busy || catalogsLocked} onClick={() => reserved.guard(() => setAdding(true))}><Plus/>Ajouter un catalogue</Button>}>
    {given.length === 0 && <SettingsRow description="Aucun pour le moment."/>}
    {given.map(c => <SettingsRow key={c.publisher} title={<span className="break-words">{c.name}</span>} description={tokensLocked ? `Jeton d’accès fixé ${setBy(state, 'catalogTokens')}.` : 'Jeton d’accès réglé'}>
      <Button size="sm" variant="outline" disabled={busy || tokensLocked} onClick={() => reserved.guard(() => setChanging(c))}>Changer le jeton</Button>
      <Button size="sm" variant="outline" disabled={busy || catalogsLocked} onClick={() => reserved.guard(() => void run(() => api().RemovePolicyCatalog(c.publisher)))}>Retirer</Button>
    </SettingsRow>)}
    {adding && !catalogsLocked && <AddPolicyCatalogDialog busy={busy} onClose={() => setAdding(false)}/>}
    {changing && canChange && <PolicyCatalogTokenDialog catalog={changing} busy={busy} onClose={() => setChanging(null)}/>}
    {reserved.dialog}
  </SettingsSection>;
}

// Saves, the dialog closing once it is done, or telling why not.
function useSave(onClose: () => void) {
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const save = async (action: () => Promise<void>) => {
    setPending(true); setFailure('');
    try { await action(); onClose(); }
    catch (cause) { setFailure(message(cause)); }
    finally { setPending(false); }
  };
  return {pending, failure, save};
}

// The catalog is read with what is given before it is added: what the
// person receives opens.
function AddPolicyCatalogDialog({busy, onClose}: {busy: boolean; onClose(): void}) {
  const id = useId();
  const [address, setAddress] = useState('');
  const [key, setKey] = useState('');
  const [token, setToken] = useState('');
  const {pending, failure, save} = useSave(onClose);
  const complete = !!address.trim() && !!key.trim() && !!token.trim();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (complete) void save(() => api().AddPolicyCatalog(address.trim(), key, token.trim()));
  };
  return <Dialog open onOpenChange={open => { if (!open && !pending) onClose(); }}>
    <DialogContent>
      <form className="grid gap-4" onSubmit={submit}>
        <DialogHeader>
          <DialogTitle>Ajouter un catalogue privé</DialogTitle>
          <DialogDescription>L’éditeur du catalogue donne son adresse, sa clé et le jeton d’accès de cette personne.</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-address`}>Adresse du catalogue</Label>
            <Input id={`${id}-address`} autoFocus value={address} onChange={event => setAddress(event.target.value)} placeholder="islets.exemple.fr" autoComplete="off" spellCheck={false}/>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-key`}>Clé de son éditeur</Label>
            <Input id={`${id}-key`} value={key} onChange={event => setKey(event.target.value)} placeholder="64 caractères" autoComplete="off" spellCheck={false} className="font-mono"/>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-token`}>Jeton d’accès</Label>
            <PasswordInput id={`${id}-token`} autoComplete="new-password" value={token} onChange={event => setToken(event.target.value)}/>
            <p className="text-xs text-muted-foreground">Gardé par cet ordinateur, il ne s’affiche plus ensuite.</p>
          </div>
          {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={pending} onClick={onClose}>Annuler</Button>
          <Button type="submit" disabled={busy || pending || !complete}>{pending && <Spinner/>}Ajouter</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}

// A new token replaces the one kept, read first with it.
function PolicyCatalogTokenDialog({catalog, busy, onClose}: {catalog: PolicyCatalog; busy: boolean; onClose(): void}) {
  const id = useId();
  const [token, setToken] = useState('');
  const {pending, failure, save} = useSave(onClose);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (token.trim()) void save(() => api().SetPolicyCatalogToken(catalog.publisher, token.trim()));
  };
  return <Dialog open onOpenChange={open => { if (!open && !pending) onClose(); }}>
    <DialogContent>
      <form className="grid gap-4" onSubmit={submit}>
        <DialogHeader>
          <DialogTitle className="break-words">{catalog.name}</DialogTitle>
          <DialogDescription>Le nouveau jeton d’accès remplace celui gardé par cet ordinateur.</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-token`}>Nouveau jeton d’accès</Label>
            <PasswordInput id={`${id}-token`} autoFocus autoComplete="new-password" value={token} onChange={event => setToken(event.target.value)}/>
          </div>
          {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={pending} onClick={onClose}>Annuler</Button>
          <Button type="submit" disabled={busy || pending || !token.trim()}>{pending && <Spinner/>}Enregistrer</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}
