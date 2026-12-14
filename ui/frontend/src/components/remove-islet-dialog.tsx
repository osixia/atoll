import { useState } from 'react';
import { Trash2 } from 'lucide-react';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { useReserved } from '@/components/admin';
import { isOpen } from '@/lib/environments';
import { accent } from '@/lib/colors';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Spinner } from '@/components/ui/spinner';

// Removes an islet added from a file. Its work would be lost: this asks, and
// requests a clean shutdown after confirmation, without forcing it. request
// opens the question, after the administrator code when the function is
// reserved; dialog is to be drawn outside any menu, which would take it away
// as it closes.
export function useRemoveIslet({environment, state, busy}: {environment: EnvironmentStatus; state: State; busy: boolean}) {
  const [open, setOpen] = useState(false);
  // Removing an islet is reserved: the code first, when the mode is closed.
  const reserved = useReserved(state);
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const running = isOpen(environment);
  const disabled = busy || pending || environment.state === 'unknown';
  const request = () => { if (!disabled) reserved.guard(() => { setOpen(true); setFailure(''); }); };
  const remove = async () => {
    setPending(true); setFailure('');
    try {
      await api().RemoveIslet(environment.id);
      setOpen(false);
    } catch (cause) {
      setFailure(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setPending(false);
    }
  };
  const dialog = <>{reserved.dialog}<Dialog open={open} onOpenChange={next => {
    if (pending) return;
    if (next && !open) { request(); return; }
    setOpen(next); setFailure('');
  }}>
    <DialogContent style={accent(environment.color)} onEscapeKeyDown={event => { if (pending) event.preventDefault(); }} onPointerDownOutside={event => { if (pending) event.preventDefault(); }}>
      <DialogHeader>
        <DialogTitle>Retirer {environment.name} ?</DialogTitle>
        <DialogDescription>Tout ce qu’il contient sera effacé de cet ordinateur, vos documents et ses sauvegardes compris. Cela ne peut pas être annulé.</DialogDescription>
      </DialogHeader>
      {running && <p className="text-sm font-medium">{environment.name} sera d’abord fermé.</p>}
      {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
      {pending && <p role="status" className="flex items-center gap-2 text-sm"><Spinner/>{running ? 'Fermeture en cours…' : 'Retrait en cours…'}</p>}
      <DialogFooter>
        <Button variant="ghost" disabled={pending} onClick={() => setOpen(false)}>Annuler</Button>
        <Button variant="destructive" disabled={pending || busy || environment.state === 'unknown'} onClick={() => void remove()}>{running ? 'Fermer et retirer' : 'Retirer'}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog></>;
  return {request, disabled, dialog};
}

// Its button, where a view shows one.
export function RemoveIsletDialog(props: {environment: EnvironmentStatus; state: State; busy: boolean}) {
  const {request, disabled, dialog} = useRemoveIslet(props);
  return <>
    <Button variant="outline" size="sm" disabled={disabled} onClick={request}><Trash2/>Retirer cet îlot</Button>
    {dialog}
  </>;
}
