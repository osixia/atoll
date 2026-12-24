import { useState } from 'react';
import { RotateCcw } from 'lucide-react';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { useReserved } from '@/components/admin';
import { isOpen } from '@/lib/environments';
import { accent } from '@/lib/colors';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { StuckNotice } from '@/components/environment-controls';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Spinner } from '@/components/ui/spinner';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// The reset of an islet to its original state, asked from its page or from
// the menu of its home card: request opens the question, after the
// administrator code when the function is reserved; dialog is to be drawn
// outside any menu, which would take it away as it closes.
export function useResetIslet({environment, state, busy, run, onReset}: {environment: EnvironmentStatus; state: State; busy: boolean; run: Run; onReset?(): void}) {
  const reserved = useReserved(state);
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const [success, setSuccess] = useState(false);
  const running = isOpen(environment);
  const disabled = busy || environment.state === 'unknown' || pending;
  const request = () => { if (!disabled) reserved.guard(() => { setOpen(true); setFailure(''); }); };
  const reset = async () => {
    setPending(true); setFailure(''); setSuccess(false);
    try {
      await run(async () => {
        try {
          await api().ResetIslet(environment.id);
          setOpen(false); setSuccess(true); onReset?.();
        } catch (cause) {
          setFailure(cause instanceof Error ? cause.message : String(cause));
          onReset?.(); // Refresh even if the final acknowledgement was lost.
        }
      });
    } finally { setPending(false); }
  };
  const dialog = <>
    {reserved.dialog}
    <Dialog open={open} onOpenChange={value => {
      if (pending) return;
      if (value && !open) { request(); return; }
      setOpen(value); setFailure('');
    }}>
      <DialogContent style={accent(environment.color)} onEscapeKeyDown={event => { if (pending) event.preventDefault(); }} onPointerDownOutside={event => { if (pending) event.preventDefault(); }}>
        <DialogHeader>
          <DialogTitle>Réinitialiser {environment.name} ?</DialogTitle>
          <DialogDescription>{environment.name} retrouvera son état d’origine. Vous perdrez définitivement les documents enregistrés dedans, les logiciels ajoutés et toutes vos modifications. Les réglages de démarrage et les clés qui protègent ses données seront aussi effacés.</DialogDescription>
        </DialogHeader>
        <p className="text-sm font-medium">Toutes les sauvegardes de la version actuelle de {environment.name} seront supprimées. Atoll ne fera pas de sauvegarde avant la réinitialisation.</p>
        {running && <p className="text-sm font-medium">{environment.name} sera d’abord fermé.</p>}
        {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
        {pending && <p role="status" className="flex items-center gap-2 text-sm"><Spinner/>{running ? 'Fermeture en cours…' : 'Réinitialisation en cours…'} Laissez Atoll terminer.</p>}
        {pending && <StuckNotice environment={environment} run={run}/>}
        <DialogFooter>
          <Button variant="ghost" disabled={pending} onClick={() => setOpen(false)}>Annuler</Button>
          <Button variant="destructive" disabled={pending || busy || environment.state === 'unknown'} onClick={() => void reset()}>{running ? 'Fermer et réinitialiser' : 'Réinitialiser'}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
  return {request, disabled, dialog, success};
}

// The button of its page, with its result under it.
export function ResetIsletDialog(props: {environment: EnvironmentStatus; state: State; busy: boolean; run: Run; onReset(): void}) {
  const {request, disabled, dialog, success} = useResetIslet(props);
  return <div className="grid justify-items-end gap-2">
    <Button size="sm" variant="outline" disabled={disabled} onClick={request}><RotateCcw/>Réinitialiser cet îlot</Button>
    {dialog}
    {success && <p role="status" className="text-sm text-muted-foreground">{props.environment.name} a retrouvé son état d’origine.</p>}
  </div>;
}
