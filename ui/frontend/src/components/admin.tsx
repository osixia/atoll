import { useEffect, useId, useState, type FormEvent, type ReactNode } from 'react';
import { ChevronDown, KeyRound, UserCog } from 'lucide-react';
import { api, type AdminState, type State } from '@/bridge';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { PasswordInput } from '@/components/password-input';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Label } from '@/components/ui/label';
import { Spinner } from '@/components/ui/spinner';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { Switch } from '@/components/ui/switch';
import { cn } from '@/lib/utils';
import { adminMinutes, adminOpen, administrationShown, closeAdministration } from '@/lib/admin';
import { headerPerson } from '@/components/header-buttons';

type Run = (action: () => Promise<void>) => Promise<void>;

// A reserved function: done at once while the mode is open, or after the
// code asked when it matters, in a dialog; osixia-atoll-agent refuses it anyway
// when the mode is closed.
export function useReserved(state: State) {
  const [pending, setPending] = useState<(() => void) | null>(null);
  const guard = (action: () => void) => {
    if (adminOpen(state.admin)) action();
    else setPending(() => action);
  };
  const dialog = <AdminUnlockDialog admin={state.admin} open={!!pending} onOpenChange={open => { if (!open) setPending(null); }}
    onUnlocked={() => { const action = pending; setPending(null); action?.(); }}/>;
  return {guard, dialog};
}

// The question of the code, before a reserved function: the code passes
// once to osixia-atoll-agent, which opens the mode, never kept here.
export function AdminUnlockDialog({admin, open, onOpenChange, onUnlocked, description = 'Cette action demande le code administrateur.'}: {admin: AdminState; open: boolean; onOpenChange(open: boolean): void; onUnlocked(): void; description?: string}) {
  const field = useId();
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const waiting = admin.retryAfter > Date.now();
  useEffect(() => { if (!open) { setCode(''); setError(''); } }, [open]);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (busy || !code) return;
    setBusy(true);
    setError('');
    api().AdminUnlock(code).then(() => { setCode(''); onUnlocked(); })
      .catch(cause => setError(cause instanceof Error ? cause.message : String(cause)))
      .finally(() => setBusy(false));
  };
  return <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent>
      <form onSubmit={submit} className="grid gap-4">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><KeyRound className="size-5"/>Code administrateur</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-2">
          <Label htmlFor={field}>Code</Label>
          <PasswordInput id={field} autoFocus autoComplete="current-password" value={code} disabled={busy} onChange={event => setCode(event.target.value)}/>
        </div>
        {(error || waiting) && <Alert variant="destructive"><AlertDescription>
          {waiting ? `Trop d’essais : réessayez à ${new Date(admin.retryAfter).toLocaleTimeString('fr-FR', {hour: '2-digit', minute: '2-digit'})}.` : error}
        </AlertDescription></Alert>}
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>Annuler</Button>
          <Button type="submit" disabled={busy || !code || waiting}>{busy && <Spinner/>}Ouvrir</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}

// The administrator code, in the advanced settings: without one, the person
// is the administrator; with one, it protects adding, creating and
// removing islets and the like, changed or removed while the mode is open.
export function AdminCodeSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const admin = state.admin;
  const field = useId();
  const [current, setCurrent] = useState('');
  const [code, setCode] = useState('');
  const [again, setAgain] = useState('');
  // Choosing or changing the code, or removing it, which asks the current
  // one too: osixia-atoll-agent changes with it what protects this computer.
  const [editing, setEditing] = useState<false | 'change' | 'remove'>(false);
  const reserved = useReserved(state);
  if (!admin?.available) return null;
  const short = [...code].length < 8;
  // Changing the code asks the current one: the key of the recovery of the
  // vaults is kept under it (ARCHITECTURE.md 6.0.1).
  const save = (next: string) => void run(async () => {
    await api().SetAdminCode(current, next);
    setCurrent('');
    setCode('');
    setAgain('');
    setEditing(false);
  });
  const cancel = () => { setEditing(false); setCurrent(''); setCode(''); setAgain(''); };
  const removing: ReactNode = <form className="grid gap-3" onSubmit={event => { event.preventDefault(); if (current) save(''); }}>
    <div className="grid gap-2">
      <Label htmlFor={`${field}-current`}>Code actuel</Label>
      <PasswordInput id={`${field}-current`} autoFocus autoComplete="current-password" value={current} disabled={busy} onChange={event => setCurrent(event.target.value)}/>
    </div>
    <div className="flex gap-2">
      <Button type="submit" variant="destructive" disabled={busy || !current}>Retirer le code</Button>
      <Button type="button" variant="ghost" onClick={cancel}>Annuler</Button>
    </div>
  </form>;
  const form: ReactNode = <form className="grid gap-3" onSubmit={event => { event.preventDefault(); if (!short && code === again && (!admin.protected || current)) save(code); }}>
    {admin.protected && <div className="grid gap-2">
      <Label htmlFor={`${field}-current`}>Code actuel</Label>
      <PasswordInput id={`${field}-current`} autoComplete="current-password" value={current} disabled={busy} onChange={event => setCurrent(event.target.value)}/>
    </div>}
    <div className="grid gap-2">
      <Label htmlFor={`${field}-code`}>Nouveau code</Label>
      <PasswordInput id={`${field}-code`} autoComplete="new-password" value={code} disabled={busy} onChange={event => setCode(event.target.value)}/>
      <p className="text-sm text-muted-foreground">8 caractères au moins. Une phrase se retient mieux.</p>
    </div>
    <div className="grid gap-2">
      <Label htmlFor={`${field}-again`}>Le même, de nouveau</Label>
      <PasswordInput id={`${field}-again`} autoComplete="new-password" value={again} disabled={busy} onChange={event => setAgain(event.target.value)}/>
      {again && again !== code && <p className="text-sm text-destructive">Les deux codes ne sont pas les mêmes.</p>}
    </div>
    <div className="flex gap-2">
      <Button type="submit" disabled={busy || short || code !== again || (admin.protected && !current)}>Enregistrer</Button>
      <Button type="button" variant="ghost" onClick={cancel}>Annuler</Button>
    </div>
  </form>;
  // A section of its own: what the code protects, then the form in a row,
  // or the buttons to choose, change or remove it.
  return <SettingsSection icon={<KeyRound/>} title="Code administrateur" description={admin.protected
      ? 'Ajouter, créer ou retirer un îlot demande ce code.'
      : 'Sans code, vous êtes administrateur : tout le monde peut ajouter ou retirer un îlot sur cet ordinateur.'}>
    {editing ? <SettingsRow className="flex-col items-stretch py-3.5">{editing === 'remove' ? removing : form}</SettingsRow>
      : <SettingsRow>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" disabled={busy} onClick={() => reserved.guard(() => setEditing('change'))}>{admin.protected ? 'Changer le code' : 'Choisir un code'}</Button>
          {admin.protected && <Button size="sm" variant="outline" disabled={busy} onClick={() => reserved.guard(() => setEditing('remove'))}>Retirer le code</Button>}
        </div>
      </SettingsRow>}
    {reserved.dialog}
  </SettingsSection>;
}

// The person, in the header of the full window after the brand: with an
// administrator mode on this computer, a button whose menu holds it, drawn
// as the menu of the accessibility, one line with its switch. On, the name
// goes violet with the icon of the mode before it, the menu telling the minutes
// left under a code; opened from any page, the page stays, its reserved
// settings appearing in it. The bars keep their badge, a reminder
// (osixia-atoll-bar); « Administration » in « Cet ordinateur » opens it too.
export function PersonMenu({state, run, person}: {state: State; run: Run; person: string}) {
  const id = useId();
  const [menu, setMenu] = useState(false);
  const [asking, setAsking] = useState(false);
  const [now, setNow] = useState(Date.now());
  const admin = state.admin;
  const until = admin?.until ?? 0;
  useEffect(() => {
    if (!until || until <= now) return;
    const timer = setTimeout(() => setNow(Date.now()), Math.min(60_000, until - now));
    return () => clearTimeout(timer);
  }, [until, now]);
  if (!admin?.available) return <span className="min-w-0 shrink-[2] truncate text-base text-muted-foreground">{person}</span>;
  const on = administrationShown(state);
  const change = (next: boolean) => {
    if (!next) void run(() => closeAdministration(admin));
    else if (admin.protected) { setMenu(false); setAsking(true); }
    else void run(() => api().ShowAdmin(true));
  };
  return <>
    <Popover open={menu} onOpenChange={setMenu}>
      <PopoverTrigger asChild>
        <Button variant="ghost" aria-label={on ? `${person}, mode administrateur ouvert` : person}
          className={cn(headerPerson, 'min-w-0 shrink-[2] gap-1.5 text-base font-normal', on ? 'bg-primary text-primary-foreground hover:bg-primary/90 hover:text-primary-foreground' : 'bg-foreground/6 text-muted-foreground hover:bg-foreground/10')}>
          {on && <UserCog/>}<span className="truncate">{person}</span><ChevronDown className="opacity-70"/>
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="grid w-80 gap-1 rounded-3xl border-foreground/10 bg-background p-2 shadow-2xl shadow-black/40">
        <div className="flex items-start gap-3 px-3 py-2.5">
          <span aria-hidden className="flex h-5 items-center text-muted-foreground [&_svg]:size-4"><UserCog/></span>
          <label htmlFor={id} className="grid min-w-0 flex-1 gap-0.5 select-none">
            <span className="text-sm font-medium">Mode administrateur</span>
            <span className="text-xs text-muted-foreground">{on
              ? (until > 0 ? `Ouvert encore ${adminMinutes(until, now)} min.` : 'Ouvert. Les réglages réservés apparaissent dans chaque page.')
              : admin.protected ? 'Demande le code administrateur.' : 'Les réglages réservés apparaissent dans chaque page.'}</span>
          </label>
          <Switch id={id} className="self-center" checked={on} onCheckedChange={change}/>
        </div>
      </PopoverContent>
    </Popover>
    {admin.protected && <AdminUnlockDialog admin={admin} open={asking} onOpenChange={setAsking} onUnlocked={() => { setAsking(false); void run(async () => {}); }}
      description="Les réglages réservés à l’administrateur apparaissent dans chaque page."/>}
  </>;
}
