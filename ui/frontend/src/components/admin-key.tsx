import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { KeyRound, Plus } from 'lucide-react';
import { api, type AdminKey, type KeyCheck, type State } from '@/bridge';
import { fadeIn, keyMinCode, keyReady, useKeyCheck } from '@/components/code-kind-choice';
import { useBorrowed } from '@/components/device-control';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { KeysInIslets } from '@/components/pages/protection';
import { PasswordInput } from '@/components/password-input';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Spinner } from '@/components/ui/spinner';
import { Switch } from '@/components/ui/switch';
import { adminOpen } from '@/lib/admin';
import { lockedForAll, setBy } from '@/lib/organization';
import { cn } from '@/lib/utils';

type Run = (action: () => Promise<void>) => Promise<void>;

// The security key of the administrator (ARCHITECTURE.md 12.10):
// registered and removed in the administration, asked after the
// administrator code where the computer requires it. osixia-atoll-agent
// checks both each time; nothing typed is kept past the gesture.

// The most keys, as osixia-atoll-agent (admin.MaxKeys).
const mostKeys = 8;

// How long the administrator code typed waits here for the key, as at the
// start (adminKeyWait, osixia-atoll-agent): typed again after.
export const adminKeyWait = 3 * 60_000;
export const adminKeyTooLong = 'Trop de temps a passé : tapez de nouveau le code administrateur.';

export const adminWaiting = (retryAfter: number) => retryAfter > Date.now()
  ? `Trop d’essais : réessayez à ${new Date(retryAfter).toLocaleTimeString('fr-FR', {hour: '2-digit', minute: '2-digit'})}.` : '';

// What is said when the configuration of the computer requires a key
// none registered yet, and who required it (AGENTS.md, « Verrouillage »).
export const keyRequiredText = (state: State) =>
  `Une clé de sécurité est exigée ${setBy(state, 'adminKeyRequired')} : ajoutez-la pour régler cet ordinateur.`;

const checkKey = (seen: KeyCheck) => api().CheckSecurityKey(seen);

// What a key still waits for, whose it is said; none once it may be used.
function plugWords(check: KeyCheck | null, adding: boolean): string {
  if (!check) return '\u00a0';
  if (check.error) return check.error;
  if (check.reading) return 'Lecture de la clé de sécurité…';
  if (check.plugged === 'several') return adding ? 'Plusieurs clés de sécurité sont branchées : laissez seulement celle à ajouter.'
    : 'Plusieurs clés de sécurité sont branchées : laissez seulement celle de l’administrateur.';
  return adding ? 'Branchez la clé de sécurité à ajouter.' : 'Branchez la clé de sécurité de l’administrateur.';
}

// useAdminKey follows the key of the administrator for a dialog, and keeps
// its code until it is sent.
export function useAdminKey(state: State, active: boolean, busy: boolean, adding = false) {
  const [typed, setTyped] = useState('');
  const [again, setAgain] = useState('');
  const check = useKeyCheck(active && !busy, checkKey);
  const borrowed = useBorrowed();
  // While the key works, what was read of it stays.
  const last = useRef<KeyCheck | null>(null);
  if (!active) last.current = null;
  else if (check) last.current = check;
  const seen = last.current;
  const plugged = keyReady(seen);
  // Another key, or none any more: its code is not typed for it.
  useEffect(() => { if (!plugged) { setTyped(''); setAgain(''); } }, [plugged]);
  const choosing = adding && plugged && !seen?.hasCode;
  const least = choosing ? Math.max(state.vault?.minKeyCode ?? 0, keyMinCode) : keyMinCode;
  const ready = active && plugged && [...typed].length >= least && (!choosing || typed === again);
  const {giveBack} = borrowed;
  useEffect(() => { if (!active) giveBack(); }, [active, giveBack]);
  const clear = useCallback(() => { setTyped(''); setAgain(''); }, []);
  return {check: seen, plugged, choosing, least, ready, typed, setTyped, again, setAgain, clear, borrowed, adding};
}

// The step of the key in a dialog: plugging it in, or using here the one an
// islet holds, then its code, chosen for one that has none, then the touch.
export function AdminKeyFields({state, use, busy}: {state: State; use: ReturnType<typeof useAdminKey>; busy: boolean}) {
  const field = useId();
  const {check, plugged, choosing, least, typed, setTyped, again, setAgain, adding} = use;
  const [refused, setRefused] = useState('');
  const words = plugWords(check, adding);
  const held = check?.plugged === 'none' && !check.error ? state.devices?.filter(d => check.inIslets?.includes(d.id) && d.attached) ?? [] : [];
  // An islet that does not let it go is said here, over the page.
  const run: Run = async action => { setRefused(''); try { await action(); } catch (cause) { setRefused(cause instanceof Error ? cause.message : String(cause)); } };
  if (!plugged) return <div className="grid gap-2">
    <p role="status" className={cn('flex items-center gap-2 text-base', check?.error ? 'text-destructive' : 'text-muted-foreground')}>
      {check?.reading && !check.error && <Spinner/>}<span>{words}</span>
    </p>
    {held.length > 0 && <>
      <p className="text-sm text-muted-foreground">Ou utilisez ici celle qui sert à un îlot : elle lui sera rendue ensuite.</p>
      <KeysInIslets state={state} ids={held.map(d => d.id)} busy={busy} run={run} onUsed={use.borrowed.keep}/>
    </>}
    {refused && <p role="alert" className="text-sm text-destructive">{refused}</p>}
  </div>;
  return <>
    <div className="grid gap-2">
      <Label htmlFor={`${field}-key`}>{choosing ? 'Choisissez un code pour cette clé de sécurité' : 'Code de la clé de sécurité'}</Label>
      <PasswordInput id={`${field}-key`} autoFocus autoComplete="off" value={typed} disabled={busy} onChange={event => setTyped(event.target.value)}/>
      {choosing && <p className="text-sm text-muted-foreground">{least} caractères au moins. Il sera demandé chaque fois que cette clé sert.</p>}
    </div>
    {choosing && <div className="grid gap-2">
      <Label htmlFor={`${field}-key-again`}>Le même, de nouveau</Label>
      <PasswordInput id={`${field}-key-again`} autoComplete="off" value={again} disabled={busy} onChange={event => setAgain(event.target.value)}/>
      {again && again !== typed && <p className="text-sm text-destructive">Les deux codes ne sont pas les mêmes.</p>}
    </div>}
    {busy && <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>{adding ? 'Touchez la clé de sécurité chaque fois qu’elle clignote.' : 'Touchez la clé de sécurité de l’administrateur quand elle clignote.'}</p>}
  </>;
}

// useGesture sends what the administrator code allows, first alone, then with
// the code of the key once asked: 'code', 'key' the step. Given up, what still
// comes back is ignored, and osixia-atoll-agent stops waiting for the touch.
export function useAdminGesture(open: boolean, first: 'code' | 'key') {
  const [step, setStep] = useState(first);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const turn = useRef(0);
  const waits = useRef(false);
  const start = useRef(first);
  start.current = first;
  useEffect(() => {
    if (!open) return;
    setStep(start.current); setError(''); setBusy(false);
    return () => {
      turn.current++;
      if (waits.current) void api().CancelAdminKey().catch(() => {});
      waits.current = false;
    };
  }, [open]);
  const send = (call: () => Promise<{keyNeeded: boolean; error: string}>, done: () => void, failed: () => void) => {
    const mine = ++turn.current;
    setBusy(true);
    setError('');
    waits.current = step === 'key';
    call().then(answer => {
      if (mine !== turn.current) return;
      waits.current = false;
      setBusy(false);
      if (!answer.keyNeeded) { done(); return; }
      setStep('key');
      setError(answer.error);
    }).catch(cause => {
      if (mine !== turn.current) return;
      waits.current = false;
      setBusy(false);
      setError(cause instanceof Error ? cause.message : String(cause));
      setStep(start.current);
      failed();
    });
  };
  return {step, setStep, error, setError, busy, send};
}

// useCodeWait drops the administrator code typed after a while without the key.
export function useCodeWait(active: boolean, drop: () => void) {
  const latest = useRef(drop);
  latest.current = drop;
  useEffect(() => {
    if (!active) return;
    const timer = setTimeout(() => latest.current(), adminKeyWait);
    return () => clearTimeout(timer);
  }, [active]);
}

// AddAdminKeyDialog registers a key of the administrator: in the mode, or by
// the administrator code while the computer requires a key and none is
// registered, which opens the mode. After the first, a second one is advised,
// never imposed. onAdded: once closed with a key registered at least.
export function AddAdminKeyDialog({state, open, onOpenChange, onAdded}: {state: State; open: boolean; onOpenChange(open: boolean): void; onAdded(): void}) {
  const field = useId();
  const admin = state.admin;
  const gesture = useAdminGesture(open, !adminOpen(admin) && state.adminKeyRequired ? 'code' : 'key');
  const [code, setCode] = useState('');
  // The first key registered here: what the dialog says then.
  const [advising, setAdvising] = useState(false);
  const [added, setAdded] = useState(false);
  const {step, busy, error} = gesture;
  const asking = open && step === 'key' && !advising;
  const key = useAdminKey(state, asking, busy, true);
  const waiting = adminWaiting(admin.retryAfter);
  const {clear} = key;
  useEffect(() => { if (!open) { setCode(''); clear(); setAdvising(false); setAdded(false); } }, [open, clear]);
  useCodeWait(asking && !busy && !!code, () => { setCode(''); clear(); gesture.setStep('code'); gesture.setError(adminKeyTooLong); });
  const close = () => { if (added) onAdded(); else onOpenChange(false); };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (busy || step === 'code' && (!code || !!waiting) || step === 'key' && !key.ready) return;
    const first = !admin.keys?.length && !added;
    const typed = step === 'key' ? key.typed : '';
    clear();
    gesture.send(() => api().AddAdminKey(code, typed), () => {
      setCode('');
      setAdded(true);
      if (first) setAdvising(true); else onAdded();
    }, () => { if (step === 'key') setCode(''); });
  };
  return <Dialog open={open} onOpenChange={next => { if (!next) close(); }}>
    <DialogContent>
      {advising ? <div className="grid gap-4">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><KeyRound className="size-5"/>Clé de sécurité ajoutée</DialogTitle>
          <DialogDescription>Ajoutez-en une deuxième et gardez-la en lieu sûr : elle servira si la première est perdue ou bloquée.</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={close}>Plus tard</Button>
          <Button type="button" onClick={() => { gesture.setStep('key'); setAdvising(false); }}>Ajouter une deuxième clé</Button>
        </DialogFooter>
      </div> : <form onSubmit={submit} className="grid gap-4">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><KeyRound className="size-5"/>{added ? 'Ajouter une deuxième clé de sécurité' : 'Ajouter une clé de sécurité'}</DialogTitle>
          <DialogDescription>{step === 'code' ? keyRequiredText(state) : added ? 'Retirez la première, puis branchez la deuxième.' : 'Elle confirmera, avec son code, que c’est bien l’administrateur.'}</DialogDescription>
        </DialogHeader>
        {step === 'code' ? <div className="grid gap-2">
          <Label htmlFor={field}>Code administrateur</Label>
          <PasswordInput id={field} autoFocus autoComplete="current-password" value={code} disabled={busy} onChange={event => setCode(event.target.value)}/>
        </div> : <AdminKeyFields state={state} use={key} busy={busy}/>}
        {(error || step === 'code' && waiting) && <Alert variant="destructive"><AlertDescription>{step === 'code' && waiting || error}</AlertDescription></Alert>}
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={close}>Annuler</Button>
          {step === 'code' ? <Button type="submit" disabled={busy || !code || !!waiting}>{busy && <Spinner/>}Continuer</Button>
            : key.plugged && <Button type="submit" className={fadeIn} disabled={busy || !key.ready}>Ajouter la clé</Button>}
        </DialogFooter>
      </form>}
    </DialogContent>
  </Dialog>;
}

const addedAt = (k: AdminKey) => {
  const date = new Date(k.added);
  return `${date.toLocaleDateString('fr-FR', {dateStyle: 'long'})} à ${date.toLocaleTimeString('fr-FR', {hour: '2-digit', minute: '2-digit'})}`;
};

// The keys of the administrator, in the administration, under their code:
// those registered, adding and removing one, and whether the computer
// requires one. Requiring it while none is registered adds one first: the
// mode would close until then.
export function AdminKeySection({state, busy, run, guard}: {state: State; busy: boolean; run: Run; guard(action: () => void): void}) {
  const field = useId();
  const admin = state.admin;
  const [adding, setAdding] = useState<false | 'key' | 'rule'>(false);
  const [removing, setRemoving] = useState<AdminKey | null>(null);
  if (!admin?.available) return null;
  const keys = admin.keys ?? [];
  const required = !!state.adminKeyRequired;
  const locked = lockedForAll(state, 'adminKeyRequired');
  // What keeps a key from being added here.
  const missing = !admin.protected ? 'Choisissez d’abord un code administrateur.' : !admin.keyOffered ? 'Cet ordinateur ne peut pas lire de clé de sécurité.' : '';
  const rule = (next: boolean) => void run(() => api().SetAdminKeyRequired(next));
  const about: ReactNode = locked ? 'Réglé par votre organisation.' : !required && missing ? missing
    : 'Si toutes les clés sont perdues, les réglages réservés restent fermés.';
  return <SettingsSection icon={<KeyRound/>} title="Clé de sécurité de l’administrateur" description="Demandée après le code administrateur quand elle est exigée : connaître ce code ne suffit plus, il faut aussi avoir la clé."
    action={<Button size="sm" disabled={busy || !!missing || keys.length >= mostKeys} onClick={() => guard(() => setAdding('key'))}><Plus/>Ajouter une clé</Button>}>
    {keys.map(k => <SettingsRow key={k.id} title={`Clé ajoutée le ${addedAt(k)}`} description={k.opened ? 'Elle a ouvert le mode administrateur en cours.' : undefined}>
      {!(required && keys.length === 1) && <Button size="sm" variant="ghost" disabled={busy} aria-label={`Retirer la clé ajoutée le ${addedAt(k)}`} onClick={() => guard(() => setRemoving(k))}>Retirer</Button>}
    </SettingsRow>)}
    {keys.length === 1 && <SettingsRow description="Ajoutez une deuxième clé et gardez-la en lieu sûr : elle servira si la première est perdue ou bloquée."/>}
    <SettingsRow title="Exiger une clé de sécurité" htmlFor={`${field}-required`} whole description={about}>
      <Switch id={`${field}-required`} checked={required} disabled={busy || locked || !required && !!missing}
        onCheckedChange={next => guard(() => { if (next && keys.length === 0) setAdding('rule'); else rule(next); })}/>
    </SettingsRow>
    <AddAdminKeyDialog state={state} open={!!adding} onOpenChange={open => { if (!open) setAdding(false); }}
      onAdded={() => { const then = adding; setAdding(false); if (then === 'rule') rule(true); else void run(async () => {}); }}/>
    <Dialog open={!!removing} onOpenChange={open => { if (!open && !busy) setRemoving(null); }}><DialogContent>
      <DialogHeader>
        <DialogTitle>Retirer cette clé de sécurité ?</DialogTitle>
        <DialogDescription>{removing && `Ajoutée le ${addedAt(removing)}, elle`} ne pourra plus servir à l’administrateur de cet ordinateur. Pour l’utiliser de nouveau, il faudra l’ajouter.</DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="ghost" disabled={busy} onClick={() => setRemoving(null)}>Annuler</Button>
        <Button variant="destructive" disabled={busy || !removing} onClick={() => { const id = removing?.id; setRemoving(null); if (id) void run(() => api().RemoveAdminKey(id)); }}>Retirer la clé</Button>
      </DialogFooter>
    </DialogContent></Dialog>
  </SettingsSection>;
}
