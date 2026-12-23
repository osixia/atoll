import { useEffect, useId, useState } from 'react';
import { Usb } from 'lucide-react';
import { api, type State, type USBFile, type USBFileKind } from '@/bridge';
import { DeviceItem, UseHereButton, useBorrowed } from '@/components/device-control';
import { ItemActions, ItemGroup } from '@/components/ui/item';
import { SettingsChoice, SettingsChoices } from '@/components/settings-group';
import { Spinner } from '@/components/ui/spinner';

// What each kind of file is, for the person.
const wanted: Record<USBFileKind, string> = {
  logo: 'une image PNG ou SVG',
  wireguard: 'un fichier WireGuard (.conf)',
  wallpaper: 'une photo PNG ou JPEG',
  certificate: 'le certificat du serveur (.pem, .crt ou .cer)',
  policy: 'des réglages enregistrés par un autre ordinateur (osixia-atoll.policy)',
  organization: 'le fichier de votre organisation (osixia-atoll.atollorg)',
  updates: 'des mises à jour',
};

// The keys are searched again while the chooser is open: a key plugged in
// shows its files without anything to click.
const searchEvery = 3000;

const same = (a: USBFile | null, b: USBFile) => !!a && a.busId === b.busId && a.path === b.path;

function size(bytes: number) {
  return bytes < 1024 ? `${bytes} octets` : `${Math.max(1, Math.round(bytes / 1024))} Ko`;
}

// Chooses a file on a USB key. The files come from the keys through the USB
// system VM and the agent, never through the file chooser of the webview,
// which would only show those of this computer (ARCHITECTURE.md 11.6.1).
export function USBFileChooser({kind, value, onChange, state, busy, run, paused = false, onBorrow, contents = wanted[kind]}: {
  paused?: boolean;
  onBorrow?(id: string): void;
  // contents says what the key must hold, where the kind alone does not.
  contents?: string;
  kind: USBFileKind; value: USBFile | null; onChange(file: USBFile | null): void;
  state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>;
}) {
  const id = useId();
  // The keys taken from their islets here go back when the chooser closes.
  const borrowed = useBorrowed();
  const [files, setFiles] = useState<USBFile[] | null>(null);
  const [unreadable, setUnreadable] = useState<string[]>([]);
  const [error, setError] = useState('');
  useEffect(() => {
    if (paused) return;
    let stopped = false;
    let timer = 0;
    const search = async () => {
      try {
        const found = await api().USBFiles(kind);
        if (stopped) return;
        setFiles(found.files);
        setUnreadable(found.unreadable);
        setError('');
      } catch (cause) {
        if (stopped) return;
        setFiles(current => current ?? []);
        setError(cause instanceof Error ? cause.message : String(cause));
      }
      if (!stopped) timer = window.setTimeout(() => void search(), searchEvery);
    };
    void search();
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [kind, paused]);
  // A key taken out takes its file with it.
  useEffect(() => {
    if (files && value && !files.some(f => same(value, f))) onChange(null);
  }, [files, value, onChange]);

  // Keys given to an islet only serve it: their files are read here once
  // taken from it for a while (ARCHITECTURE.md 11.6.1).
  const held = state.devices.filter(d => d.kind === 'storage' && d.connected && d.attached);
  return <div className="grid gap-3">
    {files === null && <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>Recherche sur les clés USB…</p>}
    {files !== null && files.length === 0 && unreadable.length === 0 && !error && <p className="flex items-center gap-2 text-sm text-muted-foreground"><Usb className="size-4"/>Branchez une clé USB contenant {contents}.</p>}
    {/* The files found, a row each, as the other choices (SettingsChoice). */}
    {files !== null && files.length > 0 && <SettingsChoices aria-label="Fichiers trouvés sur les clés USB" disabled={busy}
      value={value ? `${value.busId}:${value.path}` : ''}
      onValueChange={key => onChange(files.find(f => `${f.busId}:${f.path}` === key) ?? null)}>
      {files.map(f => {
        const key = `${f.busId}:${f.path}`;
        const folder = f.path.split('/').slice(1, -1).join('/');
        return <SettingsChoice key={key} id={`${id}-${key}`} value={key} title={<span className="break-all">{f.name}</span>}
          description={<span className="break-all">Sur {f.device}{folder && `, dans ${folder}`} · {size(f.size)}</span>}/>;
      })}
    </SettingsChoices>}
    {unreadable.map(name => <p key={name} className="text-sm text-muted-foreground">{name} ne peut pas être lu ici : son format n’est pas reconnu.</p>)}
    {held.length > 0 && <div className="grid gap-2">
      <p className="text-sm text-muted-foreground">{held.length > 1 ? 'Ces clés servent à un îlot : utilisez-en une ici pour y chercher un fichier.' : 'Cette clé sert à un îlot : utilisez-la ici pour y chercher un fichier.'}</p>
      <ItemGroup className="gap-2">{held.map(d => <DeviceItem key={d.id} device={d} colors={state.environmentColors} islets={state.environments}>
        <ItemActions><UseHereButton device={d} islets={state.environments} busy={busy} run={run} onUsed={onBorrow ?? borrowed.keep}/></ItemActions>
      </DeviceItem>)}</ItemGroup>
    </div>}
    {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
  </div>;
}
