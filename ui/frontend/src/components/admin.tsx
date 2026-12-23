import { useEffect, useId, useState, type FormEvent, type ReactNode } from 'react';
import { KeyRound, UserCog } from 'lucide-react';
import { api, type State } from '@/bridge';
import { AddAdminKeyDialog, adminKeyTooLong, adminWaiting, AdminKeyFields, useAdminGesture, useAdminKey, useCodeWait } from '@/components/admin-key';
import { fadeIn } from '@/components/code-kind-choice';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { PasswordInput } from '@/components/password-input';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Label } from '@/components/ui/label';
import { Spinner } from '@/components/ui/spinner';
import { Switch } from '@/components/ui/switch';
import { adminOpen, codeToChoose, keyToAdd } from '@/lib/admin';
import { lockedForAll, setBy } from '@/lib/organization';

type Run = (action: () => Promise<void>) => Promise<void>;

// A reserved function: done at once while the mode is open, or after the
// code asked when it matters, in a dialog, or chosen when the computer
// requires one not chosen yet, as the security key of the administrator is
// added; osixia-atoll-agent refuses it anyway when the
// mode is closed.
export function useReserved(state: State) {
  const [pending, setPending] = useState<(() => void) | null>(null);
  // What is asked, kept until it is done: the state changes on the way.
  const [asked, setAsked] = useState<'choose' | 'add' | 'unlock'>('unlock');
  const guard = (action: () => void) => {
    if (adminOpen(state.admin)) { action(); return; }
    setAsked(codeToChoose(state.admin) ? 'choose' : keyToAdd(state.admin) ? 'add' : 'unlock');
    setPending(() => action);
  };
  const onOpenChange = (open: boolean) => { if (!open) setPending(null); };
  const done = () => { const action = pending; setPending(null); action?.(); };
  const dialog = <>
    {(asked === 'choose' || codeToChoose(state.admin)) && <ChooseAdminCodeDialog state={state} open={!!pending && asked === 'choose'} onOpenChange={onOpenChange} onChosen={() => { if (keyNext(state)) setAsked('add'); else done(); }}/>}
    {state.admin?.available && <AddAdminKeyDialog state={state} open={!!pending && asked === 'add'} onOpenChange={onOpenChange} onAdded={done}/>}
    {state.admin?.available && <AdminUnlockDialog state={state} open={!!pending && asked === 'unlock'} onOpenChange={onOpenChange} onUnlocked={done}/>}
  </>;
  return {guard, dialog};
}

// Whether the code just chosen leaves a security key to add, required too.
export const keyNext = (state: State) => !!state.adminKeyRequired && !state.admin.keys?.length;

// What is said when the configuration of the computer requires an
// administrator code none chose yet (ARCHITECTURE.md 12.10), and who
// required it (AGENTS.md, « Verrouillage »).
export const codeRequiredText = (state: State) =>
  `Un code administrateur est exigé ${setBy(state, 'adminCodeRequired')} : choisissez-le pour régler cet ordinateur.`;

// The choice of the administrator code the computer requires, instead
// of entering the administrator mode without one, which osixia-atoll-agent
// no longer opens: once chosen, it opens the mode with it. The code passes
// once to osixia-atoll-agent, never kept here.
export function ChooseAdminCodeDialog({state, open, onOpenChange, onChosen}: {state: State; open: boolean; onOpenChange(open: boolean): void; onChosen(): void}) {
  const field = useId();
  const [code, setCode] = useState('');
  const [again, setAgain] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (!open) { setCode(''); setAgain(''); setError(''); } }, [open]);
  const short = [...code].length < 8;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (busy || short || code !== again) return;
    setBusy(true);
    setError('');
    api().SetAdminCode('', code).then(() => { setCode(''); setAgain(''); onChosen(); })
      .catch(cause => setError(cause instanceof Error ? cause.message : String(cause)))
      .finally(() => setBusy(false));
  };
  return <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent>
      <form onSubmit={submit} className="grid gap-4">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><KeyRound className="size-5"/>Choisir un code administrateur</DialogTitle>
          <DialogDescription>{codeRequiredText(state)}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-2">
          <Label htmlFor={`${field}-code`}>Nouveau code</Label>
          <PasswordInput id={`${field}-code`} autoFocus autoComplete="new-password" value={code} disabled={busy} onChange={event => setCode(event.target.value)}/>
          <p className="text-sm text-muted-foreground">8 caractères au moins. Une phrase se retient mieux.</p>
        </div>
        <div className="grid gap-2">
          <Label htmlFor={`${field}-again`}>Le même, de nouveau</Label>
          <PasswordInput id={`${field}-again`} autoComplete="new-password" value={again} disabled={busy} onChange={event => setAgain(event.target.value)}/>
          {again && again !== code && <p className="text-sm text-destructive">Les deux codes ne sont pas les mêmes.</p>}
        </div>
        {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>Annuler</Button>
          <Button type="submit" disabled={busy || short || code !== again}>{busy && <Spinner/>}Enregistrer</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}

// The question of the code, before a reserved function: the code passes
// once to osixia-atoll-agent, which opens the mode, never kept here.
// Where the computer requires it, the security key of the administrator is
// asked next, in the same dialog.
export function AdminUnlockDialog({state, open, onOpenChange, onUnlocked, description = 'Cette action demande le code administrateur.'}: {state: State; open: boolean; onOpenChange(open: boolean): void; onUnlocked(): void; description?: string}) {
  const field = useId();
  const [code, setCode] = useState('');
  const gesture = useAdminGesture(open, 'code');
  const {step, busy, error} = gesture;
  const asking = open && step === 'key';
  const key = useAdminKey(state, asking, busy);
  const waiting = adminWaiting(state.admin.retryAfter);
  const {clear} = key;
  useEffect(() => { if (!open) { setCode(''); clear(); } }, [open, clear]);
  useCodeWait(asking && !busy, () => { setCode(''); clear(); gesture.setStep('code'); gesture.setError(adminKeyTooLong); });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (busy || !code || (step === 'code' ? !!waiting : !key.ready)) return;
    const typed = step === 'key' ? key.typed : '';
    clear();
    gesture.send(() => api().AdminUnlock(code, typed), () => { setCode(''); onUnlocked(); }, () => { if (step === 'key') setCode(''); });
  };
  return <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent>
      <form onSubmit={submit} className="grid gap-4">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><KeyRound className="size-5"/>{step === 'key' ? 'Clé de sécurité de l’administrateur' : 'Code administrateur'}</DialogTitle>
          <DialogDescription>{step === 'key' ? 'Code administrateur accepté. Cet ordinateur demande aussi la clé de sécurité de l’administrateur.' : description}</DialogDescription>
        </DialogHeader>
        {step === 'key' ? <AdminKeyFields state={state} use={key} busy={busy}/> : <div className="grid gap-2">
          <Label htmlFor={field}>Code</Label>
          <PasswordInput id={field} autoFocus autoComplete="current-password" value={code} disabled={busy} onChange={event => setCode(event.target.value)}/>
        </div>}
        {(error || step === 'code' && waiting) && <Alert variant="destructive"><AlertDescription>{step === 'code' && waiting || error}</AlertDescription></Alert>}
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>Annuler</Button>
          {step === 'code' ? <Button type="submit" disabled={busy || !code || !!waiting}>{busy && <Spinner/>}Ouvrir</Button>
            : key.plugged && <Button type="submit" className={fadeIn} disabled={busy || !key.ready}>Ouvrir</Button>}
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
      : admin.codeRequired
        ? codeRequiredText(state)
        : 'Sans code, vous êtes administrateur : tout le monde peut ajouter ou retirer un îlot sur cet ordinateur.'}>
    {editing ? <SettingsRow className="flex-col items-stretch py-3.5">{editing === 'remove' ? removing : form}</SettingsRow>
      : <SettingsRow>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" disabled={busy} onClick={() => reserved.guard(() => setEditing('change'))}>{admin.protected ? 'Changer le code' : 'Choisir un code'}</Button>
          {admin.protected && !state.adminCodeRequired && <Button size="sm" variant="outline" disabled={busy} onClick={() => reserved.guard(() => setEditing('remove'))}>Retirer le code</Button>}
        </div>
      </SettingsRow>}
    <SettingsRow title="Exiger un code administrateur" htmlFor={`${field}-required`} whole description={lockedForAll(state, 'adminCodeRequired')
      ? 'Réglé par votre organisation.'
      : state.adminKeyRequired ? 'La clé de sécurité exigée de l’administrateur s’ajoute à ce code.'
      : 'Tant qu’aucun code n’est choisi, les réglages réservés restent fermés. Une fois choisi, le code peut changer, pas disparaître.'}>
      <Switch id={`${field}-required`} checked={!!state.adminCodeRequired} disabled={busy || !!state.adminKeyRequired || lockedForAll(state, 'adminCodeRequired')}
        onCheckedChange={next => void run(() => api().SetAdminCodeRequired(next))}/>
    </SettingsRow>
    {reserved.dialog}
  </SettingsSection>;
}
