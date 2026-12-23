import { useEffect, useId, useState, type FormEvent } from 'react';
import { Eraser } from 'lucide-react';
import { api, type State } from '@/bridge';
import { useReserved } from '@/components/admin';
import { adminWaiting } from '@/components/admin-key';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { PasswordInput } from '@/components/password-input';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import { Spinner } from '@/components/ui/spinner';

// Erasing this computer for good, before it is given or sold
// (ARCHITECTURE.md 6.0, « Effacer cet ordinateur »): on our ISO only, in the
// administrator mode, its code asked again. osixia-atoll-agent decides, and
// turns the computer off itself.
export function EraseComputerSection({state, busy}: {state: State; busy: boolean}) {
  const [open, setOpen] = useState(false);
  const reserved = useReserved(state);
  if (!state.computerErase) return null;
  return <SettingsSection icon={<Eraser/>} title="Donner, vendre ou rendre cet ordinateur"
    description="Pour que personne ne retrouve ce qu’il contient.">
    <SettingsRow title="Effacer cet ordinateur" whole description="Efface tout, pour toutes les personnes qui l’utilisent.">
      <Button size="sm" variant="outline" disabled={busy} onClick={() => reserved.guard(() => setOpen(true))}>Effacer…</Button>
    </SettingsRow>
    {reserved.dialog}
    <EraseComputerDialog state={state} open={open} onOpenChange={setOpen}/>
  </SettingsSection>;
}

export function EraseComputerDialog({state, open, onOpenChange}: {state: State; open: boolean; onOpenChange(open: boolean): void}) {
  const field = useId();
  const [sure, setSure] = useState(false);
  const [code, setCode] = useState('');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => { if (!open) { setSure(false); setCode(''); setError(''); } }, [open]);
  const asked = state.admin.protected;
  const waiting = asked ? adminWaiting(state.admin.retryAfter) : '';
  const ready = sure && (!asked || !!code) && !waiting && !pending;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!ready) return;
    setPending(true);
    setError('');
    // Done, the screen of the shutdown covers everything.
    api().EraseComputer(code).then(() => onOpenChange(false))
      .catch(cause => setError(cause instanceof Error ? cause.message : String(cause)))
      .finally(() => { setPending(false); setCode(''); });
  };
  return <Dialog open={open} onOpenChange={next => { if (!pending) onOpenChange(next); }}>
    <DialogContent>
      <form onSubmit={submit} className="grid gap-4">
        <DialogHeader>
          <DialogTitle>Effacer cet ordinateur ?</DialogTitle>
          <DialogDescription>Toutes les personnes, tous les îlots, leurs documents, leurs sauvegardes et tous les réglages seront perdus, sans aucun retour possible. Il faudra ensuite réinstaller cet ordinateur pour s’en servir.</DialogDescription>
        </DialogHeader>
        <p className="text-sm font-medium">Exportez d’abord sur une clé ce que chaque personne veut garder. Les îlots ouverts seront arrêtés sans enregistrer.</p>
        <p className="text-sm text-muted-foreground">{state.computerErase?.wholeDisk
          ? 'L’effacement peut prendre plusieurs heures : laissez cet ordinateur branché jusqu’au bout. Une fois commencé, il ne peut plus être arrêté.'
          : 'L’effacement prend quelques minutes au plus. Une fois commencé, il ne peut plus être arrêté.'}</p>
        <div className="flex items-start gap-2">
          <Checkbox id={`${field}-sure`} className="mt-0.5" checked={sure} disabled={pending} onCheckedChange={value => setSure(value === true)}/>
          <Label htmlFor={`${field}-sure`}>Je comprends que tout sera perdu, pour tout le monde</Label>
        </div>
        {asked && <div className="grid gap-2">
          <Label htmlFor={`${field}-code`}>Code administrateur</Label>
          <PasswordInput id={`${field}-code`} autoComplete="current-password" value={code} disabled={pending} onChange={event => setCode(event.target.value)}/>
        </div>}
        {(error || waiting) && <Alert variant="destructive"><AlertDescription>{waiting || error}</AlertDescription></Alert>}
        {pending && <p role="status" className="flex items-center gap-2 text-sm"><Spinner/>Préparation de l’effacement…</p>}
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={pending} onClick={() => onOpenChange(false)}>Annuler</Button>
          <Button type="submit" variant="destructive" disabled={!ready}>Tout effacer</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}
