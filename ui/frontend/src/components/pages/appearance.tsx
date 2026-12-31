import { FixLock } from '@/components/admin-rules';
import { useCallback, useState } from 'react';
import { Building2, Image, Laptop, Usb, Waves } from 'lucide-react';
import { api, type State, type USBFile } from '@/bridge';
import { lockedForAll, setBy } from '@/lib/organization';
import { OrganizationLogo } from '@/components/organization';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Input } from '@/components/ui/input';
import { USBFileChooser } from '@/components/usb-file-chooser';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';

// The name and the logo of the organisation of this computer, at the top of
// the home page and in the bars, for every person: changed in the
// administrator mode, or on a computer without its code.
export function OrganizationSection({state, busy, run}: {
  state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>;
}) {
  if (!state.organizationEditable || lockedForAll(state, 'name')) return <SettingsSection icon={<Building2/>} title="Nom et logo">
    <SettingsRow description={`Le nom et le logo sont fixés ${setBy(state, ['name', 'logo'])}.`}/>
  </SettingsSection>;
  return <OrganizationForm state={state} busy={busy} run={run}/>;
}

function OrganizationForm({state, busy, run}: {
  state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>;
}) {
  const [name, setName] = useState(state.organization?.name ?? '');
  const [logo, setLogo] = useState(state.organization?.logo ?? '');
  const [reading, setReading] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);
  const changed = name.trim() !== (state.organization?.name ?? '') || logo !== (state.organization?.logo ?? '');

  const [choosing, setChoosing] = useState(false);
  const [file, setFile] = useState<USBFile | null>(null);

  // The agent reads the image on the key and checks it is a PNG or SVG.
  const chooseLogo = useCallback(async (chosen: USBFile | null) => {
    setFile(chosen);
    if (!chosen) return;
    setError('');
    setSaved(false);
    setReading(true);
    try {
      setLogo(await api().ReadUSBLogo(chosen));
      setChoosing(false);
      setFile(null);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Impossible de lire cette image.');
    } finally {
      setReading(false);
    }
  }, []);

  return <form onSubmit={event => {
    event.preventDefault();
    if (busy || reading || !changed) return;
    setSaved(false);
    void run(async () => {
      await api().SetOrganization(name.trim(), logo);
      setName(name.trim());
      setSaved(true);
    });
  }}>
    <SettingsSection bare icon={<Building2/>} title="Nom et logo" description="Affichés en haut de l’accueil. Le nom apparaît aussi dans les barres Osixia Atoll.">
      <SettingsGroup>
        <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
          <Label htmlFor="organization-name">Nom de la société (facultatif)</Label>
          <Input id="organization-name" value={name} disabled={busy || reading} onChange={event => { setName(event.target.value); setSaved(false); }} aria-describedby="organization-name-help"/>
          <p id="organization-name-help" className="text-sm text-muted-foreground">64 caractères au maximum. Laissez vide pour ne pas afficher de nom.</p>
        </SettingsRow>
        <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
          <p className="text-sm font-medium">Logo (facultatif)</p>
          <p className="text-sm text-muted-foreground">Image PNG ou SVG de moins de 190 Ko, sur une clé USB.</p>
          {choosing
            ? <USBFileChooser kind="logo" value={file} onChange={file => void chooseLogo(file)} state={state} busy={busy || reading} run={run}/>
            : <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => { setChoosing(true); setError(''); }}><Usb/>{logo ? 'Changer de logo' : 'Choisir sur une clé USB'}</Button>
              {logo && <Button type="button" variant="ghost" size="sm" disabled={busy} onClick={() => { setLogo(''); setError(''); setSaved(false); }}>Retirer le logo</Button>}
            </div>}
          {reading && <p role="status" className="text-sm text-muted-foreground">Lecture de l’image…</p>}
          {choosing && !reading && <Button type="button" variant="ghost" size="sm" className="w-fit" onClick={() => { setChoosing(false); setFile(null); }}>Annuler</Button>}
        </SettingsRow>
        {(name.trim() || logo) && <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
          <p className="text-sm font-medium">Aperçu</p>
          <div className="flex min-w-0 items-center gap-3 rounded-lg border p-4">
            <OrganizationLogo organization={{name: name.trim(), logo}} className="size-10"/>
            <span className="break-all font-medium">{name.trim()}</span>
          </div>
        </SettingsRow>}
        {error && <SettingsRow description={<span role="alert" className="text-destructive">{error}</span>}/>}
      </SettingsGroup>
      <SaveLine disabled={busy || reading || !changed || [...name.trim()].length > 64} saved={saved && !changed} label={busy ? 'Enregistrement…' : 'Enregistrer'}/>
    </SettingsSection>
  </form>;
}

// The picture behind the waves of the pages, the veils and the background of
// the screens without islet, never the bars: a photo of a key, which the
// interface reads and draws again, a few seconds for a large one.
export function BackgroundSection({state, busy, run}: {state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>}) {
  const [choosing, setChoosing] = useState(false);
  const [file, setFile] = useState<USBFile | null>(null);
  const [reading, setReading] = useState(false);
  const [error, setError] = useState('');
  const version = state.backgroundPicture ?? 0;
  const organization = state.organizationBackground ?? {given: false, own: true, version: 0, mine: false};
  const locked = !organization.own;
  const choose = async (chosen: USBFile | null) => {
    setFile(chosen);
    if (!chosen) return;
    setError('');
    setReading(true);
    try {
      await api().SetBackground(chosen);
      setChoosing(false);
      setFile(null);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Impossible de lire cette image.');
    } finally {
      setReading(false);
    }
  };
  return <SettingsSection icon={<Image/>} title="Fond d’écran"
    description={locked ? `Une photo derrière les vagues, choisie ${setBy(state, 'backgroundFixed')}.` : 'Une photo derrière les vagues, dans Osixia Atoll et sur les écrans sans îlot.'}>
    <SettingsRow className="flex-col items-stretch gap-3 py-3.5">
      {version > 0 && <img src={`/osixia-atoll/background.jpg?v=${version}`} alt="Fond d’écran affiché" className="aspect-video w-full rounded-lg border object-cover"/>}
      {!locked && <p className="text-sm text-muted-foreground">Image PNG ou JPEG de moins de 16 Mo, sur une clé USB.</p>}
      {locked ? null : choosing
        ? <USBFileChooser kind="wallpaper" value={file} onChange={chosen => void choose(chosen)} state={state} busy={busy || reading} run={run}/>
        : <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => { setChoosing(true); setError(''); }}><Usb/>{version > 0 ? 'Changer de fond' : 'Choisir sur une clé USB'}</Button>
          {organization.given && organization.mine && <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void run(() => api().UseOrganizationBackground())}>Revenir au fond de l’organisation</Button>}
          {!organization.given && version > 0 && <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void run(() => api().RemoveBackground())}>Retirer le fond</Button>}
        </div>}
      {reading && <p role="status" className="text-sm text-muted-foreground">Lecture de l’image…</p>}
      {choosing && !reading && <Button type="button" variant="ghost" size="sm" className="w-fit" onClick={() => { setChoosing(false); setFile(null); }}>Annuler</Button>}
    </SettingsRow>
    {error && <SettingsRow description={<span role="alert" className="text-destructive">{error}</span>}/>}
  </SettingsSection>;
}

// How the waves of the bar, the pages, the veil and the background of the
// screens show: drifting, still, or not at all, and the lights behind them.
// Saved at once.
export function WavesSection({state, busy, run}: {state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>}) {
  const still = state.waves?.still ?? false, hidden = state.waves?.hidden ?? false, lightsHidden = state.waves?.lightsHidden ?? false;
  const set = (next: {still?: boolean; hidden?: boolean; lightsHidden?: boolean}) => void run(() => api().SetWaves(next.still ?? still, next.hidden ?? hidden, next.lightsHidden ?? lightsHidden));
  const hiddenLocked = !!state.appearanceImposed?.wavesHidden, stillLocked = !!state.appearanceImposed?.wavesStill, lightsLocked = !!state.appearanceImposed?.lightsHidden;
  const picture = (state.backgroundPicture ?? 0) > 0;
  // High contrast hides them, whatever is chosen here (styles.css).
  const contrast = state.highContrast && 'Cachées pour l’instant : le contraste élevé est actif.';
  return <SettingsSection icon={<Waves/>} title="Vagues"
    description={hiddenLocked || stillLocked || lightsLocked ? `Le décor de la barre, des pages et du fond de l’écran. Fixé ${setBy(state, (['wavesHidden', 'wavesStill', 'lightsHidden'] as const).filter(key => state.appearanceImposed?.[key]))}.` : 'Le décor de la barre, des pages et du fond de l’écran.'}>
    <SettingsRow title="Afficher les lueurs" htmlFor="lights-shown" whole description={contrast || (picture ? 'Cachées pour l’instant : le fond d’écran les remplace.' : 'Les couleurs douces dans les coins, derrière les vagues.')}>
      <FixLock state={state} setting="lightsHidden" what="l’affichage des lueurs" imposed={lightsLocked} busy={busy} run={run}/>
      <Switch id="lights-shown" checked={!lightsHidden} disabled={busy || lightsLocked} onCheckedChange={on => set({lightsHidden: !on})}/>
    </SettingsRow>
    <SettingsRow title="Afficher les vagues" htmlFor="waves-shown" whole description={contrast || `Désactivé, il ne reste que ${picture ? 'le fond d’écran' : lightsHidden ? 'un fond uni' : 'les lueurs'}.`}>
      <FixLock state={state} setting="wavesHidden" what="l’affichage des vagues" imposed={hiddenLocked} busy={busy} run={run}/>
      <Switch id="waves-shown" checked={!hidden} disabled={busy || hiddenLocked} onCheckedChange={on => set({hidden: !on})}/>
    </SettingsRow>
    <SettingsRow title="Vagues en mouvement" htmlFor="waves-moving" whole description={state.wavesSaving && !hidden ? 'Immobiles pour l’instant : l’économie d’énergie est active.' : 'Désactivé, elles restent immobiles.'}>
      <FixLock state={state} setting="wavesStill" what="le mouvement des vagues" imposed={stillLocked} busy={busy} run={run}/>
      <Switch id="waves-moving" checked={!still && !hidden} disabled={busy || hidden || stillLocked} onCheckedChange={on => set({still: !on})}/>
    </SettingsRow>
  </SettingsSection>;
}

// The name of the computer, which the network and the Bluetooth devices
// around see (ARCHITECTURE.md 8), « Ordinateur » when empty; never the
// islets. Fixed when the policy imposes it; osixia-atoll-agent applies it.
export function ComputerNameSection({state, busy, run}: {state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>}) {
  const [name, setName] = useState(state.publicName);
  const [saved, setSaved] = useState(false);
  const changed = name.trim() !== state.publicName;
  const tooLong = [...name.trim()].length > 64;
  const editable = state.organizationEditable && !lockedForAll(state, 'publicName');
  return <form onSubmit={event => {
    event.preventDefault();
    if (busy || !changed || !editable) return;
    setSaved(false);
    void run(async () => {
      await api().SetPublicName(name.trim());
      setName(name.trim());
      setSaved(true);
    });
  }}>
    <SettingsSection bare icon={<Laptop/>} title="Nom de cet ordinateur"
      description={`Le réseau et les périphériques Bluetooth alentour le voient : évitez d’y mettre votre nom. Les îlots ne le voient pas.${lockedForAll(state, 'publicName') ? ' Réglé par votre organisation.' : ''}`}>
      <SettingsGroup>
        <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
          <Label htmlFor="computer-name">Nom (facultatif)</Label>
          <Input id="computer-name" value={name} placeholder="Ordinateur" maxLength={64} disabled={busy || !editable}
            onChange={event => { setName(event.target.value); setSaved(false); }} aria-describedby="computer-name-help"/>
          <p id="computer-name-help" className="text-sm text-muted-foreground">64 caractères au maximum. Laissez vide pour « Ordinateur ».</p>
        </SettingsRow>
      </SettingsGroup>
      {editable && <SaveLine disabled={busy || !changed || tooLong} saved={saved && !changed}/>}
    </SettingsSection>
  </form>;
}

export function InventoryNumberSection({state, busy, run}: {state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>}) {
  const current = state.transfer?.inventoryNumber ?? '';
  const [draft, setDraft] = useState<{from: string; value: string}>();
  const [saved, setSaved] = useState<string>();
  const number = draft?.from === current ? draft.value : current;
  const changed = number !== current;
  const tooLong = new TextEncoder().encode(number).length > 128;
  const editable = state.organizationEditable && !lockedForAll(state, 'inventoryNumber');
  return <form onSubmit={event => {
    event.preventDefault();
    if (busy || !editable || !changed || tooLong) return;
    void run(async () => {
      await api().SetInventoryNumber(number);
      setDraft(undefined);
      setSaved(number);
    });
  }}>
    <SettingsSection bare title="Inventaire" description={lockedForAll(state, 'inventoryNumber') ? 'Réglé par votre organisation.' : undefined}>
      <SettingsGroup>
        <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
          <Label htmlFor="inventory-number">Numéro d’inventaire</Label>
          <Input id="inventory-number" value={number} disabled={busy || !editable}
            aria-describedby={tooLong ? 'inventory-number-help' : undefined}
            onChange={event => { setDraft({from: current, value: event.target.value}); setSaved(undefined); }}/>
          {tooLong && <p id="inventory-number-help" className="text-sm text-muted-foreground">Ce numéro est trop long.</p>}
        </SettingsRow>
      </SettingsGroup>
      {editable && <SaveLine disabled={busy || !changed || tooLong} saved={saved === current && !changed}/>}
    </SettingsSection>
  </form>;
}

// The saving of a form of the page, under its group: what was saved, then
// the button.
export function SaveLine({disabled, saved, label = 'Enregistrer'}: {disabled: boolean; saved: boolean; label?: string}) {
  return <div className="flex items-center justify-end gap-3 px-1">
    <span role="status" className="text-sm text-muted-foreground">{saved ? 'Enregistré sur cet ordinateur.' : ''}</span>
    <Button type="submit" size="sm" disabled={disabled}>{label}</Button>
  </div>;
}
