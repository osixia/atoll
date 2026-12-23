import { Announced } from '@/components/announced';
import { useEffect, useId, useRef, useState } from 'react';
import { toast } from 'sonner';
import { ArrowDownToLine, ArrowUpFromLine, Usb } from 'lucide-react';
import { api, type State, type SystemUpdate, type USBFile } from '@/bridge';
import { USBFileChooser } from '@/components/usb-file-chooser';
import { writableKey } from '@/components/usb-keys';
import { SettingsChoice, SettingsChoices, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { setBy } from '@/lib/organization';

type Props = {state: State; busy: boolean; run(action: () => Promise<void>, options?: {free?: boolean}): Promise<void>};
type Mode = 'use' | 'make';

const megabytes = new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 1});

export function transferStatus(system: SystemUpdate) {
  const copied = system.keyBytes ?? 0;
  const bytes = copied || system.readBytes || 0;
  const amount = bytes < 1e6 ? 'moins de 1 Mo' : `${megabytes.format(bytes / 1e6)} Mo`;
  const step = copied ? 'Copie sur la clé' : system.usb && !system.writing ? 'Lecture de la clé' : 'Téléchargement';
  const status = bytes ? `${step} · ${amount}` : 'Préparation en cours…';
  return system.writing || system.usb ? `${status} · Laissez la clé branchée.` : status;
}

export function UpdateKeys(props: Props) {
  const {state, busy} = props;
  const [mode, setMode] = useState<Mode>();
  const system = state.systemUpdate;
  const disabled = busy || system?.writing || system?.downloading || system?.checking || !!state.isletUpdates?.checking;
  return <SettingsSection icon={<Usb/>} title="Avec une clé USB">
    <SettingsRow icon={<ArrowDownToLine/>} title="Mettre à jour cet ordinateur" description="Utilisez les mises à jour d’une clé, même sans Internet.">
      <Button disabled={disabled} onClick={() => setMode('use')}>Utiliser une clé</Button>
    </SettingsRow>
    {system && <SettingsRow icon={system.writing ? <Spinner/> : <ArrowUpFromLine/>} title="Pour d’autres ordinateurs"
      description={system.writing ? transferStatus(system) : system.prepareAllowed
        ? 'Téléchargez Osixia Atoll sur une clé pour les mettre à jour sans Internet.'
        : `La préparation de clés est désactivée ${setBy(state, 'prepareUpdateKey')}.`}>
      <Button disabled={disabled || !system.prepareAllowed} onClick={() => setMode('make')}>Préparer une clé</Button>
    </SettingsRow>}
    {mode && <UpdateKeyDialog {...props} mode={mode} close={() => setMode(undefined)}/>}
  </SettingsSection>;
}

function UpdateKeyDialog({state, busy, run, mode, close}: Props & {mode: Mode; close(): void}) {
  const id = useId();
  const [file, setFile] = useState<USBFile | null>(null);
  const [key, setKey] = useState('');
  // Closing the dialog leaves a transfer running. Do not return its key to
  // an islet until the agent has finished reading it.
  const borrowed = useRef(new Set<string>());
  const pending = useRef(false);
  const mounted = useRef(true);
  const release = () => {
    for (const id of borrowed.current) void api().GiveDeviceBack(id);
    borrowed.current.clear();
  };
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (!pending.current) release();
    };
  }, []);
  const [working, setWorking] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState('');
  const make = mode === 'make';
  const catalog = file?.name.toLowerCase() === 'catalog.json';
  const keys = state.devices.filter(d => d.id.startsWith('usbvm-') && writableKey(d));
  const chosen = keys.find(k => k.id === key) ?? (!key && keys.length === 1 ? keys[0] : undefined);
  const allowed = !!state.systemUpdate?.prepareAllowed;
  const blocked = busy || working || state.systemUpdate?.writing || state.systemUpdate?.downloading || (make ? !chosen || !allowed : !file);
  const success = make ? 'La clé est prête' : catalog ? 'Vérification terminée' : 'Mise à jour préparée';
  const start = () => {
    if (blocked) return;
    void run(async () => {
      pending.current = true;
      setError('');
      setWorking(true);
      try {
        if (make && chosen) await api().PrepareSystemUpdateKey(chosen.id);
        else if (file) {
          if (catalog) await api().UseKeyCatalog(file);
          else await api().UseSystemUpdateKey(file);
        } else return;
        if (mounted.current) setDone(true);
        else toast.success(success);
      } catch (cause) {
        const message = cause instanceof Error ? cause.message : String(cause);
        if (mounted.current) setError(message);
        else toast.error(message);
      } finally {
        pending.current = false;
        if (mounted.current) setWorking(false);
        else release();
      }
    }, {free: true});
  };
  const title = working ? (make ? 'Préparation de la clé…' : catalog ? 'Vérification du catalogue…' : 'Préparation de la mise à jour…')
    : done ? success
    : make ? 'Préparer une clé de mise à jour' : 'Mettre à jour depuis une clé';
  const description = working ? (!catalog && state.systemUpdate ? transferStatus(state.systemUpdate) : 'Laissez la clé branchée jusqu’à la fin de l’opération.')
    : done ? (make ? 'Vous pouvez retirer la clé et l’utiliser sur un autre ordinateur.' : catalog ? 'La recherche est terminée. Vous pouvez retirer la clé.' : 'Vous pouvez retirer la clé.')
    : make ? 'Cette clé pourra servir à plusieurs ordinateurs. Vos documents et vos réglages ne seront pas copiés.'
    : file && !catalog ? 'Osixia Atoll vérifiera la mise à jour avant de la préparer sur cet ordinateur.'
    : state.systemUpdate ? 'Choisissez une mise à jour ou un catalogue d’îlots sur une clé USB.'
    : 'Choisissez un catalogue d’îlots sur une clé USB.';
  return <Dialog open onOpenChange={open => { if (!open) close(); }}>
    <DialogContent>
      <DialogHeader>
        <DialogTitle><span role="status" className="flex items-center gap-2">{working && <Spinner/>}{title}</span></DialogTitle>
        <DialogDescription>{description}</DialogDescription>
      </DialogHeader>
      {!make && <div hidden={working || done}>
        <USBFileChooser kind="updates" value={file} state={state} busy={busy} run={run} onChange={setFile} paused={working || done} onBorrow={id => {
            if (mounted.current) borrowed.current.add(id);
            else void api().GiveDeviceBack(id);
          }}/>
      </div>}
      {make && !working && !done && (!allowed ? <p role="alert">La préparation de clés est désactivée {setBy(state, 'prepareUpdateKey')}.</p>
        : !keys.length ? <p className="flex items-center gap-2 text-sm text-muted-foreground"><Usb className="size-4"/>Branchez une clé USB.</p>
        : <SettingsChoices aria-label="Clé USB" disabled={busy} value={chosen?.id ?? ''} onValueChange={setKey}>
          {keys.map(k => <SettingsChoice key={k.id} id={`${id}-${k.id}`} value={k.id} title={k.name} description={k.announced && <Announced name={k.announced}/>}/>)}
        </SettingsChoices>)}
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      <DialogFooter>
        <Button variant="ghost" onClick={close}>{working ? 'Continuer en arrière-plan' : done ? 'Fermer' : 'Annuler'}</Button>
        {!working && !done && <Button disabled={blocked} onClick={start}>{error ? 'Réessayer' : make ? 'Préparer la clé' : catalog || !state.systemUpdate ? 'Utiliser ce catalogue' : 'Préparer la mise à jour'}</Button>}
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
