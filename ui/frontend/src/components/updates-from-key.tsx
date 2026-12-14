import { useState } from 'react';
import { Usb } from 'lucide-react';
import { api, type State, type USBFile } from '@/bridge';
import { Hint } from '@/components/hint';
import { USBFileChooser } from '@/components/usb-file-chooser';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';

type Run = (action: () => Promise<void>) => Promise<void>;

// « Depuis une clé », beside the title of the page Mises à jour: a catalog
// of islets, read at once once chosen (ARCHITECTURE.md 12.4).
export function UpdatesFromKey({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const [open, setOpen] = useState(false);
  const [reading, setReading] = useState(false);
  const choose = (file: USBFile | null) => {
    if (!file) return;
    setReading(true);
    void run(async () => {
      await api().UseKeyCatalog(file);
      setOpen(false);
    }).finally(() => setReading(false));
  };
  return <>
    <Hint label="Mises à jour depuis une clé">
      <Button variant="ghost" size="icon-lg" aria-label="Mises à jour depuis une clé" disabled={busy} onClick={() => setOpen(true)}><Usb className="size-5"/></Button>
    </Hint>
    <Dialog open={open} onOpenChange={value => { if (!reading) setOpen(value); }}>
      <DialogContent onEscapeKeyDown={event => { if (reading) event.preventDefault(); }} onPointerDownOutside={event => { if (reading) event.preventDefault(); }}>
        <DialogHeader>
          <DialogTitle>Mises à jour depuis une clé</DialogTitle>
          <DialogDescription>Sans réseau, les nouvelles versions des îlots d’un catalogue copié sur une clé.</DialogDescription>
        </DialogHeader>
        {reading
          ? <p role="status" className="flex items-center gap-2 text-sm"><Spinner/>Lecture et vérification de la clé…</p>
          : <USBFileChooser kind="updates" value={null} state={state} busy={busy} run={run} onChange={choose}/>}
        <DialogFooter>
          <Button variant="ghost" disabled={reading} onClick={() => setOpen(false)}>Annuler</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}
