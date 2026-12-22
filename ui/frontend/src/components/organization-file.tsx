import { useState } from 'react';
import { FileBadge } from 'lucide-react';
import { toast } from 'sonner';
import { api, type State, type USBFile } from '@/bridge';
import { useReserved } from '@/components/admin';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { USBFileChooser } from '@/components/usb-file-chooser';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import { lockedForAll } from '@/lib/organization';

type Run = (action: () => Promise<void>) => Promise<void>;

// A new organization file, without an MDM, in place of the one this computer
// keeps (ARCHITECTURE.md 6.0, « Autorités »), in the administrator mode:
// osixia-atoll-agent takes it only signed by a key its organisation
// certifies and not older than its own, with the export beside it, and says
// what changed or why it refuses. With an MDM, every setting of the
// organisation is locked for everyone and its file comes with its
// documents: nothing to import here.
export function OrganizationFileSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const [open, setOpen] = useState(false);
  const [importing, setImporting] = useState(false);
  if (!state.admin?.available || lockedForAll(state, 'name')) return null;
  return <SettingsSection icon={<FileBadge/>} title="Fichier d’organisation"
    description="Pour suivre un nouveau fichier de votre organisation sans réinstaller cet ordinateur.">
    <SettingsRow>
      <Button size="sm" disabled={busy} onClick={() => reserved.guard(() => setOpen(true))}>Importer un fichier d’organisation…</Button>
    </SettingsRow>
    {reserved.dialog}
    <Dialog open={open} onOpenChange={next => { if (!next && !importing) setOpen(false); }}>
      <DialogContent className="sm:max-w-xl">
        {open && <ImportOrganizationFileDialog state={state} busy={busy} run={run} importing={importing} setImporting={setImporting} done={() => setOpen(false)}/>}
      </DialogContent>
    </Dialog>
  </SettingsSection>;
}

function ImportOrganizationFileDialog({state, busy, run, importing, setImporting, done}: {
  state: State; busy: boolean; run: Run; importing: boolean; setImporting(on: boolean): void; done(): void;
}) {
  const [file, setFile] = useState<USBFile | null>(null);
  const [error, setError] = useState('');
  const take = () => {
    if (!file || importing) return;
    setError('');
    setImporting(true);
    api().ImportOrganizationFile(file).then(changes => {
      const [first, ...rest] = changes ?? [];
      toast.success(first ?? 'Le fichier d’organisation de cet ordinateur est remplacé.', rest.length ? {description: rest.join(' ')} : undefined);
      done();
    }).catch((cause: unknown) => setError(cause instanceof Error ? cause.message : String(cause)))
      .finally(() => setImporting(false));
  };
  return <>
    <DialogHeader>
      <DialogTitle>Importer un fichier d’organisation</DialogTitle>
      <DialogDescription>Choisissez le fichier que votre organisation vous a donné sur une clé USB.</DialogDescription>
    </DialogHeader>
    <div className="grid gap-4">
      <USBFileChooser kind="organization" value={file} state={state} busy={busy || importing} run={run} onChange={next => { setFile(next); setError(''); }}/>
      {importing && <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>Import en cours…</p>}
      {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
    </div>
    <DialogFooter>
      <Button type="button" variant="ghost" disabled={importing} onClick={done}>Annuler</Button>
      <Button type="button" disabled={busy || importing || !file} onClick={take}>Importer</Button>
    </DialogFooter>
  </>;
}
