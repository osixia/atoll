import { useState } from 'react';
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

// A copy of an islet as it is now (ARCHITECTURE.md 12.11), asked from the
// menu of its page: closed, it is made at once; open, a question first,
// since closing it may lose what is not saved in it. dialog is to be drawn
// outside the menu, which would take it away as it closes.
export function useCopyIslet({environment, state, busy, run}: {environment: EnvironmentStatus; state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const running = isOpen(environment);
  const disabled = busy || environment.state === 'unknown' || pending || !!environment.operation;
  const copy = async () => {
    setPending(true); setFailure('');
    try {
      await run(async () => {
        try {
          await api().CopyIslet(environment.id);
          setOpen(false);
        } catch (cause) {
          setFailure(cause instanceof Error ? cause.message : String(cause));
          setOpen(true);
        }
      });
    } finally { setPending(false); }
  };
  const request = () => {
    if (disabled) return;
    reserved.guard(() => { setFailure(''); if (running) setOpen(true); else void copy(); });
  };
  const dialog = <>
    {reserved.dialog}
    <Dialog open={open} onOpenChange={value => { if (!pending) { setOpen(value); setFailure(''); } }}>
      <DialogContent style={accent(environment.color)} onEscapeKeyDown={event => { if (pending) event.preventDefault(); }} onPointerDownOutside={event => { if (pending) event.preventDefault(); }}>
        <DialogHeader>
          <DialogTitle>Copier {environment.name} ?</DialogTitle>
          <DialogDescription>Le nouvel îlot part de {environment.name} tel qu’il est, avec ses logiciels et ses fichiers, sans ses sauvegardes.</DialogDescription>
        </DialogHeader>
        {running && <p className="text-sm font-medium">{environment.name} sera d’abord fermé : enregistrez ce qui doit l’être.</p>}
        {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
        {pending && <p role="status" className="flex items-center gap-2 text-sm"><Spinner/>Copie en cours… Laissez Atoll terminer.</p>}
        {pending && <StuckNotice environment={environment} run={run}/>}
        <DialogFooter>
          <Button variant="ghost" disabled={pending} onClick={() => setOpen(false)}>Annuler</Button>
          <Button disabled={pending || busy || environment.state === 'unknown'} onClick={() => void copy()}>{running ? 'Fermer et copier' : 'Réessayer'}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
  return {request, disabled, dialog};
}
