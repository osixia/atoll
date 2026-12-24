import { useId, useState } from 'react';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { useReserved } from '@/components/admin';
import { isOpen } from '@/lib/environments';
import { setBy } from '@/lib/organization';
import { accent } from '@/lib/colors';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { StuckNotice } from '@/components/environment-controls';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Spinner } from '@/components/ui/spinner';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// The update of an islet worked in, which makes it again over its new
// version (ARCHITECTURE.md 12.9, « Îlot utilisé »): what is erased said, a
// backup before proposed, the islet closed first. Reserved like a reset.
export function useRenewIslet({environment, version, backupFixed, state, busy, run}: {environment: EnvironmentStatus; version: string; backupFixed?: '' | 'yes' | 'no'; state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const id = useId();
  const [open, setOpen] = useState(false);
  const [keep, setKeep] = useState(true);
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const running = isOpen(environment);
  const disabled = busy || environment.state === 'unknown' || pending;
  const request = () => { if (!disabled) reserved.guard(() => { setOpen(true); setKeep(backupFixed !== 'no'); setFailure(''); }); };
  const renew = async () => {
    setPending(true); setFailure('');
    try {
      await run(async () => {
        try {
          await api().RenewIslet(environment.id, keep);
          setOpen(false);
        } catch (cause) {
          setFailure(cause instanceof Error ? cause.message : String(cause));
        }
      });
    } finally { setPending(false); }
  };
  const dialog = <>
    {reserved.dialog}
    <Dialog open={open} onOpenChange={value => { if (!pending) { setOpen(value); setFailure(''); } }}>
      <DialogContent style={accent(environment.color)} onEscapeKeyDown={event => { if (pending) event.preventDefault(); }} onPointerDownOutside={event => { if (pending) event.preventDefault(); }}>
        <DialogHeader>
          <DialogTitle>Mettre à jour {environment.name} ?</DialogTitle>
          <DialogDescription>Il sera remis à neuf avec sa version {version} : les logiciels ajoutés, les réglages et les documents enregistrés dedans seront effacés.</DialogDescription>
        </DialogHeader>
        {backupFixed ? <p className="text-sm text-muted-foreground">{backupFixed === 'yes'
          ? `L’îlot tel qu’il est sera gardé à part, ${setBy(state, 'islets')} : vous pourrez y revenir, ou le supprimer depuis la page Mises à jour.`
          : `Pas de sauvegarde avant, ${setBy(state, 'islets')}.`}</p>
        : <div className="flex items-start gap-2">
          <Checkbox id={id} checked={keep} disabled={pending} onCheckedChange={v => setKeep(v === true)}/>
          <div className="grid gap-1">
            <Label htmlFor={id}>Faire une sauvegarde avant</Label>
            <p className="text-sm text-muted-foreground">L’îlot tel qu’il est sera gardé à part, avec la même place qu’aujourd’hui : vous pourrez y revenir, ou le supprimer depuis la page Mises à jour.</p>
          </div>
        </div>}
        {running && <p className="text-sm font-medium">{environment.name} sera d’abord fermé.</p>}
        {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
        {pending && <p role="status" className="flex items-center gap-2 text-sm"><Spinner/>Fermeture, téléchargement puis remise à neuf… Laissez Atoll terminer.</p>}
        {pending && <StuckNotice environment={environment} run={run}/>}
        <DialogFooter>
          <Button variant="ghost" disabled={pending} onClick={() => setOpen(false)}>Annuler</Button>
          <Button variant="destructive" disabled={pending || busy || environment.state === 'unknown'} onClick={() => void renew()}>Remettre à neuf et mettre à jour</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
  return {request, disabled, dialog};
}

// The row of an islet worked in that has a new version, on the page Mises à
// jour: why it waits, and its update on demand.
export function RenewIsletButton(props: {environment: EnvironmentStatus; version: string; backupFixed?: '' | 'yes' | 'no'; state: State; busy: boolean; run: Run}) {
  const {request, disabled, dialog} = useRenewIslet(props);
  return <>
    <Button variant="ghost" disabled={disabled} onClick={request}>Mettre à jour…</Button>
    {dialog}
  </>;
}
