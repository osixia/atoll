import { BadgeCheck, Bluetooth, Cable, Camera, Copy, CopyPlus, ClipboardCopy, FileUp, Check, ChevronRight, History, EthernetPort, Mic, Monitor, Network, Printer, RotateCcw, Settings, Star, Usb, Volume2, Wifi, X, Cpu, ChartColumn, RefreshCw, Trash2, TriangleAlert, UserCog, type LucideIcon } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import { api, isletBackups, isletSettings, type BackupList, type BackupPoint, type DeviceRules, type EnvironmentStatus, type Panel, type ScreenMark, type State } from '@/bridge';
import { DeviceLists, KindChecks, rulesOf } from '@/components/device-rules';
import { Button } from '@/components/ui/button';
import { SettingsGroup, SettingsLabel, SettingsRow, SettingsSection } from '@/components/settings-group';
import { DropdownMenuItem } from '@/components/ui/dropdown-menu';
import { BackgroundEnvironmentButton, OpenButton, useOpenEnvironment } from '@/components/environment-controls';
import { EnvironmentMenu } from '@/components/environment-menu';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { holding, isOpen, screenName } from '@/lib/environments';
import { deviceFailedText, deviceFailedTitle, networklessText, networklessTitle, roomPausedText, silentText } from '@/components/about';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { cn } from '@/lib/utils';
import { lockedForAll, setBy } from '@/lib/organization';
import { accent } from '@/lib/colors';
import { cameraAllowed, CameraPermission, cameraRules } from '@/components/camera-control';
import { BackupsDialog, BackupsPanel } from '@/components/backups-dialog';
import { useRemoveIslet } from '@/components/remove-islet-dialog';
import { useCopyIslet } from '@/components/copy-islet-dialog';
import { useResetIslet } from '@/components/reset-islet-dialog';
import { EnvironmentResources } from '@/components/environment-resources';
import { IsletAlert } from '@/components/islet-destinations';
import { IsletWhere, OpenFailedNotice } from '@/components/islet-status';
import { EnvironmentVPNs } from '@/components/vpn-management';
import { InternetItem } from '@/components/mini-connection';
import { online } from '@/components/network-control';
import { AdvancedSection } from '@/components/advanced-settings';
import { IsletAllotmentSettings } from '@/components/islet-allotment';
import { IsletShareCard } from '@/components/share-card';
import { Hint } from '@/components/hint';
import { Spinner } from '@/components/ui/spinner';
import { IsletFixLock, IsletForbidLock, isletForbidden, isletImposed, PolicyLimitRow, settingRules } from '@/components/admin-rules';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// The sound of the host the environment gets: the host cuts the rest. Its
// switch beside the title turns the speakers and the microphone off, or
// both back on; off, its options are hidden.
function SoundCard({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const sound = state.environmentAudio[id] ?? {output: true, input: true};
  const on = sound.output || sound.input;
  const set = (output: boolean, input: boolean) => void run(() => api().SetEnvironmentAudio(id, output, input));
  // What the computer cuts, it cuts for every islet: shown off and locked
  // here, the choice of the islet kept for when it comes back.
  const speakers = state.deviceAccess.speakersEnabled, microphone = state.deviceAccess.microphoneEnabled;
  const cut = !speakers && !microphone;
  // Forbidden to this islet by the policy: off for everyone.
  const micForbidden = isletForbidden(state, id, 'microphone'), speakersForbidden = isletForbidden(state, id, 'speakers');
  // The switch of the whole section beside its title; off, a sentence alone.
  return <SettingsSection icon={<Volume2/>} title="Son"
    action={<div className="flex items-center gap-2">
      <IsletForbidLock state={state} id={id} rule={['speakers', 'microphone']} what="le son et le micro" busy={busy} run={run}/>
      <Switch id={`sound-${id}`} aria-label={`Son pour ${name}`} checked={on} disabled={busy || cut || micForbidden && speakersForbidden} onCheckedChange={next => set(next && !speakersForbidden, next && !micForbidden)}/>
    </div>}>
    {/* All forbidden by its lock, as the network: nothing else below. */}
    {!on && <SettingsRow description={cut ? 'Son et micro coupés sur cet ordinateur.' : micForbidden && speakersForbidden ? `Son et micro interdits pour ${name} ${setBy(state, 'islets')}.` : `${name} n’a ni son ni micro.`}/>}
    {(on || settingRules(state) && (micForbidden || speakersForbidden)) && !(micForbidden && speakersForbidden) && <>
      <SettingsRow icon={<Volume2/>} title="Haut-parleurs ou casque" description={!speakers ? 'Haut-parleurs coupés sur cet ordinateur.' : speakersForbidden ? `Interdits ${setBy(state, 'islets')}.` : `${name} peut faire du son.`} htmlFor={`${id}-sound-output`} whole>
          <IsletForbidLock state={state} id={id} rule="speakers" what="les haut-parleurs et le casque" busy={busy} run={run}/>
          <Switch id={`${id}-sound-output`} aria-label={`Haut-parleurs ou casque pour ${name}`} checked={sound.output && !speakersForbidden} disabled={busy || !speakers || speakersForbidden} onCheckedChange={output => set(output, sound.input)}/>
        </SettingsRow>
      <SettingsRow icon={<Mic/>} title="Micro" description={!microphone ? 'Micro coupé sur cet ordinateur.' : micForbidden ? `Interdit ${setBy(state, 'islets')}.` : `${name} peut utiliser le micro.`} htmlFor={`${id}-microphone`} whole>
          <IsletForbidLock state={state} id={id} rule="microphone" what="le micro" busy={busy} run={run}/>
          <Switch id={`${id}-microphone`} aria-label={`Micro pour ${name}`} checked={sound.input && !micForbidden} disabled={busy || !microphone || micForbidden} onCheckedChange={input => set(sound.output, input)}/>
        </SettingsRow>
    </>}
  </SettingsSection>;
}

// The network of the environment: without it, its VM has no network card
// plugged, and its bar no network icon (ARCHITECTURE.md 9).
function NetworkCard({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const forbidden = isletForbidden(state, id, 'network');
  const on = (state.environmentNetwork[id] ?? true) && !forbidden;
  // Its switch beside the title, as for the sound or the devices; its parts
  // in groups of their own, under their small titles.
  return <SettingsSection bare icon={<Network/>} title="Réseau"
    action={<div className="flex items-center gap-2">
      <IsletForbidLock state={state} id={id} rule="network" what="le réseau" busy={busy} run={run}/>
      <Switch id={`network-${id}`} aria-label={`Réseau pour ${name}`} checked={on} disabled={busy || forbidden} onCheckedChange={next => void run(() => api().SetEnvironmentNetwork(id, next))}/>
    </div>}>
    {/* Turned off, nothing else applies: its options are hidden. */}
    {!on && <SettingsGroup><SettingsRow description={forbidden ? `Réseau interdit pour ${name} ${setBy(state, 'islets')}.` : `${name} n’a accès à aucun réseau.`}/></SettingsGroup>}
    {on && <>
      <Media id={id} name={name} on={on} state={state} busy={busy} run={run}/>
      {/* Neither by cable nor by Wi-Fi, it has no network: nothing else applies. */}
      {!(state.vpn?.noWired?.includes(id) && state.vpn?.noWifi?.includes(id)) && <>
        {/* What goes directly by the network of this computer, before the private networks. */}
        <section className="grid gap-2" aria-label="Accès">
          <SettingsLabel>Accès</SettingsLabel>
          <SettingsGroup>
            <InternetItem id={id} subject={name} private={state.tunnels.some(t => t.uses.some(u => u.environment === id))} kept={false} cut={false} frame={false} state={state} busy={busy} run={run}
              forbidden={isletForbidden(state, id, 'internet')} lock={<IsletForbidLock state={state} id={id} rule="internet" what="Internet en dehors de ses réseaux privés" busy={busy} run={run}/>}/>
            <LocalNetwork id={id} name={name} on={on} state={state} busy={busy} run={run}/>
          </SettingsGroup>
        </section>
        <EnvironmentVPNs id={id} state={state} busy={busy} run={run}/>
      </>}
    </>}
  </SettingsSection>;
}

// Whether the environment uses the network while the computer is connected
// by cable, and by Wi-Fi: kept from one, it has no network while the
// computer is so connected; the agent decides (ARCHITECTURE.md 11.6.3).
// Without network access, both are off.
function Media({id, name, on, state, busy, run}: {id: string; name: string; on: boolean; state: State; busy: boolean; run: Run}) {
  const vpn = state.vpn;
  // Without the network VM, a way taken can still be given back.
  const restricted = !!(vpn?.noWired?.includes(id) || vpn?.noWifi?.includes(id));
  if (!vpn?.available || !vpn.mediaChoice && !restricted) return null;
  const media = [
    {wifi: false, icon: EthernetPort, title: 'Câble réseau', kept: vpn.noWired ?? [], words: 'branché par câble', rule: 'wired' as const, what: 'le réseau par câble'},
    {wifi: true, icon: Wifi, title: 'Wi-Fi', kept: vpn.noWifi ?? [], words: 'connecté en Wi-Fi', rule: 'wifi' as const, what: 'le réseau par Wi-Fi'},
  ];
  return <section className="grid gap-2" aria-label="Wi-Fi et câble">
    <SettingsLabel>Wi-Fi et câble</SettingsLabel>
    <SettingsGroup>{media.map(m => {
      // Forbidden to this islet by the policy: off for everyone.
      const forbidden = isletForbidden(state, id, m.rule);
      const allowed = on && !forbidden && !m.kept.includes(id);
      return <SettingsRow key={m.title} icon={<m.icon/>} title={m.title} description={allowed ? `${name} a le réseau quand cet ordinateur est ${m.words}.` : forbidden ? `Interdit ${setBy(state, 'islets')} : ${name} n’a pas de réseau quand cet ordinateur est ${m.words}.` : `${name} n’a pas de réseau quand cet ordinateur est ${m.words}.`} htmlFor={`${id}-medium-${m.wifi ? 'wifi' : 'wired'}`} whole>
          <IsletForbidLock state={state} id={id} rule={m.rule} what={m.what} busy={busy} run={run}/>
          <Switch id={`${id}-medium-${m.wifi ? 'wifi' : 'wired'}`} aria-label={`${m.title} pour ${name}`} checked={allowed} disabled={busy || !on || forbidden || !vpn.canAssign || !vpn.mediaChoice && allowed}
            onCheckedChange={next => void run(() => api().SetEnvironmentMedium(id, m.wifi, next))}/>
        </SettingsRow>;
    })}</SettingsGroup>
    {!vpn.mediaChoice && <p className="px-1 text-sm text-muted-foreground">Cet ordinateur ne peut pas dire s’il est en Wi-Fi ou par câble : {name} n’a pas de réseau tant que l’un des deux lui est retiré.</p>}
  </section>;
}

// Whether the environment reaches the devices of the network this computer
// is on, its printers and storage, or the Internet only, outside its
// connections; the agent decides and keeps it (ARCHITECTURE.md 9). An environment that goes
// nowhere outside its connections has no direct access to need it.
export function LocalNetwork({id, name, on, state, busy, run}: {id: string; name: string; on: boolean; state: State; busy: boolean; run: Run}) {
  const vpn = state.vpn;
  if (!vpn?.available || !on || vpn.tunnelsOnly?.includes(id)) return null;
  const forbidden = isletForbidden(state, id, 'localNetwork');
  const local = (vpn.localNetwork?.includes(id) ?? false) && !forbidden;
  // Allowed, but not on this network; said while there is one, or while
  // this computer cannot tell.
  const closed = local && vpn.localNetworkClosed && (online(state) || !vpn.mediaChoice);
  return <SettingsRow icon={<Printer/>} title="Appareils du réseau local" description={closed ? `Fermé pour le moment : le réseau de cet ordinateur est inconnu ou trop grand. ${name} n’accède qu’à Internet.` : local ? `${name} peut joindre l’imprimante, le stockage et les autres appareils du réseau de cet ordinateur.` : forbidden ? `Interdit ${setBy(state, 'islets')} : ${name} n’accède qu’à Internet.` : `${name} n’accède qu’à Internet, pas aux appareils du réseau de cet ordinateur.`} htmlFor={`${id}-local-network`} whole>
          <IsletForbidLock state={state} id={id} rule="localNetwork" what="les appareils du réseau local" busy={busy} run={run}/>
          <Switch id={`${id}-local-network`} aria-label={`Réseau local pour ${name}`} checked={local} disabled={busy || !vpn.canAssign || forbidden} onCheckedChange={next => void run(() => api().SetLocalNetwork(id, next))}/>
        </SettingsRow>;
}

// The buses the environment may receive devices from, within the policy:
// closed, its devices come back to the host and its bar hides the bus. The
// kinds of devices and the lists are in the advanced settings
// (DeviceSettings).
function PeripheralsCard({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const given = state.environmentPeripherals[id] ?? {usb: true, bluetooth: true};
  // Forbidden to this islet by the policy: off for everyone.
  const no = {usb: isletForbidden(state, id, 'usb'), bluetooth: isletForbidden(state, id, 'bluetooth'), camera: isletForbidden(state, id, 'camera')};
  const allowed = {usb: given.usb && !no.usb, bluetooth: given.bluetooth && !no.bluetooth};
  const camera = cameraAllowed(state.environmentRules[id]) && !no.camera;
  const on = allowed.usb || allowed.bluetooth || camera;
  const set = (usb: boolean, bluetooth: boolean) => void run(() => api().SetEnvironmentPeripherals(id, usb && !no.usb, bluetooth && !no.bluetooth));
  // Its switch beside the title closes the camera, USB and Bluetooth, or
  // opens them all again; the camera first when closing, so that a change
  // left half done never leaves more open.
  const setAll = (next: boolean) => void run(async () => {
    if (!next) await api().SetEnvironmentRules(id, cameraRules(state.environmentRules[id], false));
    await api().SetEnvironmentPeripherals(id, next && !no.usb, next && !no.bluetooth);
    if (next && !no.camera) await api().SetEnvironmentRules(id, cameraRules(state.environmentRules[id], true));
  });
  return <SettingsSection icon={<Cable aria-hidden="true"/>} title="Périphériques"
    action={<div className="flex items-center gap-2">
      <IsletForbidLock state={state} id={id} rule={['camera', 'usb', 'bluetooth']} what="tous les périphériques" busy={busy} run={run}/>
      <Switch id={`peripherals-${id}`} aria-label={`Périphériques pour ${name}`} checked={on} disabled={busy || no.usb && no.bluetooth && no.camera} onCheckedChange={setAll}/>
    </div>}>
    {!on && <SettingsRow description={no.usb && no.bluetooth && no.camera ? `Périphériques interdits pour ${name} ${setBy(state, 'islets')}.` : `${name} ne reçoit aucun périphérique.`}/>}
    {/* What the policy forbids stays in reach of the administrator, unless
        its lock forbids everything, as the network: nothing else below. */}
    {(on || settingRules(state) && (no.usb || no.bluetooth || no.camera)) && !(no.usb && no.bluetooth && no.camera) && <>
      <CameraPermission id={id} state={state} busy={busy} run={run} forbidden={no.camera}
        lock={<IsletForbidLock state={state} id={id} rule="camera" what="la caméra" busy={busy} run={run}/>}/>
      <SettingsRow icon={<Usb/>} title="USB" description={no.usb ? `Interdit ${setBy(state, 'islets')}.` : 'Clés, disques, lecteurs de carte à puce, imprimantes…'} htmlFor={`${id}-usb`} whole>
          <IsletForbidLock state={state} id={id} rule="usb" what="l’USB" busy={busy} run={run}/>
          <Switch id={`${id}-usb`} aria-label={`USB pour ${name}`} checked={allowed.usb} disabled={busy || no.usb} onCheckedChange={usb => set(usb, allowed.bluetooth)}/>
        </SettingsRow>
      <SettingsRow icon={<Bluetooth/>} title="Bluetooth" description={no.bluetooth ? `Interdit ${setBy(state, 'islets')}.` : 'Casques, enceintes…'} htmlFor={`${id}-bluetooth`} whole>
          <IsletForbidLock state={state} id={id} rule="bluetooth" what="le Bluetooth" busy={busy} run={run}/>
          <Switch id={`${id}-bluetooth`} aria-label={`Bluetooth pour ${name}`} checked={allowed.bluetooth} disabled={busy || no.bluetooth} onCheckedChange={bluetooth => set(allowed.usb, bluetooth)}/>
        </SettingsRow>
    </>}
  </SettingsSection>;
}

// Which devices the environment accepts, within those of the station: by
// kind, on the buses it receives, and the devices always or never accepted.
function DeviceSettings({id, state, busy, run, openDeviceRules}: {id: string; state: State; busy: boolean; run: Run; openDeviceRules(): void}) {
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const allowed = state.environmentPeripherals[id] ?? {usb: true, bluetooth: true};
  // A part the policy imposes shows as it gives it, greyed, as in the page
  // Périphériques; osixia-atoll-agent keeps the rest of the rules within it.
  const p = state.isletPolicies?.[id]?.devices ?? {};
  const mine = rulesOf(state.environmentRules[id]);
  const offOf = (bus: string, imposed?: string[]) => imposed ? [...imposed, ...mine.off.filter(k => k === 'usb/camera' && bus === 'usb')] : mine.off.filter(k => k.startsWith(`${bus}/`));
  const rules: DeviceRules = {off: [...offOf('usb', p.usbKindsOff), ...offOf('bluetooth', p.bluetoothKindsOff)], allow: p.allowed ?? mine.allow, deny: p.denied ?? mine.deny};
  const closed = rulesOf(state.stationRules).off;
  const change = (next: DeviceRules) => void run(() => api().SetEnvironmentRules(id, next));
  const lock = (setting: 'usbKinds' | 'bluetoothKinds' | 'allowedDevices' | 'deniedDevices', what: string) => <IsletFixLock state={state} id={id} setting={setting} what={what} busy={busy} run={run}/>;
  return <div className="grid gap-4">
    <div className="grid gap-1">
      <Label>Périphériques acceptés</Label>
      <p className="text-sm text-muted-foreground">Ces choix s’appliquent uniquement à {name}, en plus des réglages généraux « Périphériques ». Un périphérique interdit dans les réglages généraux reste interdit ici.</p>
      <Button variant="link" size="sm" className="h-auto justify-self-start p-0" onClick={openDeviceRules}>Réglages généraux des périphériques<ChevronRight/></Button>
    </div>
    {(allowed.usb || allowed.bluetooth) && <div className="grid gap-6 sm:grid-cols-2">
      {allowed.usb && <div className="grid content-start gap-3">
        <div className="flex min-h-8 items-center gap-1"><p className="text-sm text-muted-foreground">USB</p>{lock('usbKinds', 'les types de périphériques USB')}</div>
        <KindChecks bus="usb" kinds={state.hardenedKinds} rules={rules} closed={closed} locked={!!p.usbKindsOff} busy={busy} change={change}/>
      </div>}
      {allowed.bluetooth && <div className="grid content-start gap-3">
        <div className="flex min-h-8 items-center gap-1"><p className="text-sm text-muted-foreground">Bluetooth</p>{lock('bluetoothKinds', 'les types de périphériques Bluetooth')}</div>
        <KindChecks bus="bluetooth" kinds={state.hardenedKinds.filter(k => k !== 'bluetooth/phone' && k !== 'bluetooth/computer')} rules={rules} closed={closed} locked={!!p.bluetoothKindsOff} busy={busy} change={change}/>
      </div>}
    </div>}
    <DeviceLists rules={rules} devices={state.devices} busy={busy} change={change}
      locks={{allow: lock('allowedDevices', 'cette liste'), deny: lock('deniedDevices', 'cette liste')}} locked={{allow: !!p.allowed, deny: !!p.denied}}/>
  </div>;
}

// Screen settings: whether several screens are allowed, off and
// locked for an environment whose VM has a single screen; whether it keeps
// running once no screen shows it (ARCHITECTURE.md 10.2); and the primary
// screen, which carries the bar with every icon and screen 1 of the
// environment. Where it shows is said by its state; its screens are chosen as
// it opens, from the home page or from the bar of a screen.
function ScreenSettings({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const max = state.environmentMaxScreens[id] ?? 0;
  // Forbidden by the policy, beside what its VM allows.
  const forbidden = isletForbidden(state, id, 'multiScreen');
  const backgroundImposed = isletImposed(state, id, 'background');
  const multi = max !== 1 && !forbidden && (state.environmentMultiScreen[id] ?? true);
  const chosen = state.environmentScreens[id] ?? [];
  const primary = chosen[0] ?? '';
  // The other screens are kept from left to right after the primary one.
  const setPrimary = (next: string) => void run(() => api().SetEnvironmentScreens(id,
    [next, ...state.screens.map(s => s.output).filter(o => o !== next && chosen.includes(o))]));
  const place = (s: ScreenMark) => screenName(state, s).replace(/^l’é/, 'É');
  return <SettingsSection icon={<Monitor/>} title="Écrans">
    <SettingsRow title="Autoriser plusieurs écrans" htmlFor={`${id}-multi`} whole description={max === 1 ? `${name} ne peut s’afficher que sur un seul écran.` : forbidden ? `Interdit ${setBy(state, 'islets')}.` : undefined}>
      <IsletForbidLock state={state} id={id} rule="multiScreen" what="plusieurs écrans" busy={busy} run={run}/>
      <Switch id={`${id}-multi`} checked={multi} disabled={busy || max === 1 || forbidden} onCheckedChange={on => void run(() => api().SetEnvironmentMultiScreen(id, on))}/>
    </SettingsRow>
    <SettingsRow title="Continuer quand il n’est plus affiché" htmlFor={`${id}-background`} whole
      description={backgroundImposed ? `Fixé ${setBy(state, 'islets')}.` : `Pour un long calcul ou un traitement. Sinon, ${name} se met en pause quand un autre îlot prend sa place.`}>
      <IsletFixLock state={state} id={id} setting="background" what="ce choix" busy={busy} run={run}/>
      <Switch id={`${id}-background`} checked={!!state.environmentBackground[id]} disabled={busy || backgroundImposed} onCheckedChange={on => void run(() => api().SetEnvironmentBackground(id, on))}/>
    </SettingsRow>
    {multi && chosen.length > 1 && <SettingsRow htmlFor={`${id}-primary`} title={<span className="flex items-center gap-1.5"><Star className="size-4 fill-current"/>Écran principal</span>}
      description="Celui qui porte la barre avec toutes les icônes.">
      <Select value={primary} disabled={busy} onValueChange={setPrimary}>
        <SelectTrigger id={`${id}-primary`} className="w-48"><SelectValue/></SelectTrigger>
        <SelectContent>{state.screens.filter(s => chosen.includes(s.output)).map(s => <SelectItem key={s.output} value={s.output}>{place(s)}</SelectItem>)}</SelectContent>
      </Select>
    </SettingsRow>}
  </SettingsSection>;
}

// Beside the title of the page: the actions of its home card, « Ouvrir »,
// or « Mettre en pause » when it shows, and its menu (EnvironmentTile); an
// imported islet can also be reset or removed from its menu, through the
// same questions as before, administrator code included.
export function EnvironmentActions({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run; navigate(panel: Panel): void}) {
  const e = state.environments.find(e => e.id === id) ?? state.environments[0];
  const opener = useOpenEnvironment(e, state, run);
  // While an operation holds it, its own or one of another group, the
  // controls wait for it, which the state says.
  const locked = busy || !!holding(state, id);
  const reset = useResetIslet({environment: e, state, busy: locked, run});
  const remove = useRemoveIslet({environment: e, state, busy: locked});
  const copy = useCopyIslet({environment: e, state, busy: locked, run});
  if (!e || e.id !== id) return null;
  const available = e.state !== 'absent';
  return <div className="ml-auto flex flex-wrap items-center gap-2 [--environment:currentColor]" style={accent(e.color)}>
    {available && (e.shown
      ? <BackgroundEnvironmentButton environment={e} busy={locked || opener.opening} run={run} label className="border-primary dark:border-primary"/>
      : <OpenButton opener={{...opener, dialog: undefined}} environment={e} state={state} busy={locked} otherScreens={false} label="Ouvrir"/>)}
    {(available || e.imported) && <EnvironmentMenu environment={e} state={state} busy={locked || opener.opening} run={run} openEverywhere={opener.openEverywhere} pauseItem={false} settings={false}>
      {e.imageName && !state.isletChangesRefused && <DropdownMenuItem disabled={locked} onSelect={() => void run(async () => { await api().AddInstance(e.id); })}><CopyPlus/>Ajouter un autre îlot {e.imageName}</DropdownMenuItem>}
      {e.imageName && !state.isletChangesRefused && !state.copyRefused?.includes(e.id) && <DropdownMenuItem disabled={copy.disabled} onSelect={copy.request}><Copy/>Faire une copie de {e.name}</DropdownMenuItem>}
      {e.imported && e.backupable && !state.resetRefused?.includes(e.id) && <DropdownMenuItem variant="destructive" disabled={reset.disabled} onSelect={reset.request}><RotateCcw/>Réinitialiser…</DropdownMenuItem>}
      {e.imported && !state.isletChangesRefused && !state.requiredHere?.includes(e.id) && !state.removalRefused?.includes(e.id) && <DropdownMenuItem variant="destructive" disabled={remove.disabled} onSelect={remove.request}><Trash2/>Retirer cet îlot…</DropdownMenuItem>}
    </EnvironmentMenu>}
    {opener.dialog}
    {reset.dialog}
    {remove.dialog}
    {copy.dialog}
  </div>;
}

// Automatic saving on close, at most daily; policy restrictions stay in force.
function AutomaticBackupsCard({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const e = state.environments.find(e => e.id === id);
  if (!e?.backupable || e.state === 'absent') return null;
  const hours = state.personLimits?.backupHours.value ?? 24;
  const automatic = state.environmentBackups?.[id] ?? {enabled: true, keep: 5};
  // Each option imposed on its own, a lock beside each.
  const imposed = state.backupsImposed?.[id] ?? {enabled: false, keep: false};
  const set = (enabled: boolean, keep: number) => void run(() => api().SetEnvironmentBackups(id, enabled, keep));
  // Its rows say what they are: no title.
  return <SettingsGroup>
    <SettingsRow title="Sauvegarder en fermant" htmlFor={`${id}-automatic-backups`} whole
      description={`Au moins ${hours} h entre deux sauvegardes automatiques${imposed.enabled ? ` · fixé ${setBy(state, state.locked?.islets ? 'islets' : 'automaticBackups')}` : ''}.`}>
      <IsletFixLock state={state} id={id} setting="backups" what="la sauvegarde en fermant" busy={busy} run={run}/>
      <Switch id={`${id}-automatic-backups`} checked={automatic.enabled} disabled={busy || imposed.enabled} onCheckedChange={on => set(on, automatic.keep)}/>
    </SettingsRow>
    {automatic.enabled && <SettingsRow title="Sauvegardes automatiques gardées" htmlFor={`${id}-automatic-keep`}
      description={imposed.keep ? `Fixé ${setBy(state, state.locked?.islets ? 'islets' : 'automaticBackupsKept')}.` : undefined}>
      <IsletFixLock state={state} id={id} setting="backupsKept" what="le nombre de sauvegardes gardées" busy={busy} run={run}/>
      <Select value={String(automatic.keep)} disabled={busy || imposed.keep} onValueChange={keep => set(true, Number(keep))}>
        <SelectTrigger id={`${id}-automatic-keep`} className="w-40"><SelectValue/></SelectTrigger>
        <SelectContent>{[...new Set([3, 5, 7, 10, automatic.keep])].sort((a, b) => a - b).map(n => <SelectItem key={n} value={String(n)}>Les {n} dernières</SelectItem>)}</SelectContent>
      </Select>
    </SettingsRow>}
    <PolicyLimitRow state={state} busy={busy} run={run} name="backupHours" title="Entre deux sauvegardes automatiques"
      description="Délai minimum entre deux sauvegardes du même îlot à sa fermeture, pour tous les îlots de cette personne." label={value => `${value} h`}/>
  </SettingsGroup>;
}

// What the policy says of the new versions of the islet once worked in
// (ARCHITECTURE.md 12.9, « Îlot utilisé »): in the administrator mode
// only, for an islet the policy can name; the person sees its effect on
// the page Mises à jour.
function RenewalCard({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const policy = state.isletPolicies?.[id];
  const e = state.environments.find(e => e.id === id);
  if (!settingRules(state) || !policy?.nameable || !e || e.state === 'absent') return null;
  const renewal = policy.renewal ?? {imposed: false, backup: '' as const, days: 0};
  const set = (imposed: boolean, backup: string, days: number) => void run(() => api().SetIsletRenewal(id, imposed, backup, days));
  return <SettingsSection icon={<RefreshCw aria-hidden="true"/>} title="Nouvelles versions" description="Quand on a travaillé dans cet îlot, sa mise à jour le remet à neuf.">
    <SettingsRow title="Remettre à neuf à chaque nouvelle version" htmlFor={`${id}-renew`} whole
      description="À sa fermeture, après un avertissement sur la page Mises à jour. Sinon, chacun choisit quand.">
      <Switch id={`${id}-renew`} checked={renewal.imposed} disabled={busy} onCheckedChange={on => set(on, renewal.backup, renewal.days)}/>
    </SettingsRow>
    <SettingsRow title="Sauvegarde avant" htmlFor={`${id}-renew-backup`}>
      <Select value={renewal.backup || 'choice'} disabled={busy} onValueChange={v => set(renewal.imposed, v === 'choice' ? '' : v, renewal.days)}>
        <SelectTrigger id={`${id}-renew-backup`} className="w-48"><SelectValue/></SelectTrigger>
        <SelectContent>
          <SelectItem value="choice">Au choix de chacun</SelectItem>
          <SelectItem value="yes">Toujours</SelectItem>
          <SelectItem value="no">Jamais</SelectItem>
        </SelectContent>
      </Select>
    </SettingsRow>
    <SettingsRow title="Garder l’ancienne version" htmlFor={`${id}-renew-days`}>
      <Select value={String(renewal.days)} disabled={busy} onValueChange={v => set(renewal.imposed, renewal.backup, Number(v))}>
        <SelectTrigger id={`${id}-renew-days`} className="w-48"><SelectValue/></SelectTrigger>
        <SelectContent>{[...new Set([0, 7, 14, 30, 60, 90, renewal.days])].sort((a, b) => a - b).map(d =>
          <SelectItem key={d} value={String(d)}>{d === 0 ? 'Sans limite' : d === 1 ? '1 jour' : `${d} jours`}</SelectItem>)}</SelectContent>
      </Select>
    </SettingsRow>
  </SettingsSection>;
}

// Under the title of the page: its state.
export function EnvironmentStatusText({id, state}: {id: string; state: State}) {
  const e = state.environments.find(e => e.id === id);
  if (!e) return null;
  // The same sentence as on its home card.
  return <div className="text-sm text-muted-foreground" role="status">{e.stuck ? <IsletAlert islet={e}/> : <IsletWhere state={state} environment={e}/>}</div>;
}

// Measurements are mounted only on the resources page.
export function EnvironmentResourcesPage({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const e = state.environments.find(e => e.id === id);
  if (!e || e.state === 'absent') return null;
  // Side by side: what it receives, what it uses of it.
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2" style={accent(e.color)}>
    <SettingsSection bare icon={<Cpu/>} title="Attribuées" description={`La mémoire et les processeurs que ${e.name} reçoit de cet ordinateur. S’applique au prochain démarrage de ${e.name}.`}>
      <IsletAllotmentSettings id={id} state={state} busy={busy} run={run}/>
      <IsletVirtualization id={id} state={state} busy={busy} run={run}/>
    </SettingsSection>
    <SettingsSection bare icon={<ChartColumn/>} title="Statistiques">
      <EnvironmentResources environment={e} visible={state.visible}/>
    </SettingsSection>
  </div>;
}

// Whether the islet may start its own VMs, for WSL or Hyper-V, at the risk
// of reaching further into the computer (ARCHITECTURE.md 8.5, 11.1): the
// choice of the person unless the policy imposes it; at its next start.
function IsletVirtualization({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const imposed = isletImposed(state, id, 'virtualization');
  const emulated = !!state.isletPolicies?.[id]?.emulated;
  return <SettingsGroup className="mt-2">
    <SettingsRow title="Virtualisation dans l’îlot" htmlFor={`${id}-virtualization`} whole
      description={emulated ? "Indisponible en mode de dépannage." : imposed ? `Fixé ${setBy(state, 'islets')}.` : `Pour WSL, Hyper-V ou des machines virtuelles dans ${name}. Moins sûr : ${name} atteint davantage cet ordinateur. S’applique à son prochain démarrage.`}>
      {!emulated && <IsletFixLock state={state} id={id} setting="virtualization" what="ce choix" busy={busy} run={run}/>}
      <Switch id={`${id}-virtualization`} checked={!!state.environmentVirtualization?.[id]} disabled={busy || imposed || emulated} onCheckedChange={on => void run(() => api().SetEnvironmentVirtualization(id, on))}/>
    </SettingsRow>
  </SettingsGroup>;
}

// The advanced settings, folded: devices, 3D acceleration and Secure Boot.
function IsletAdvanced({id, state, busy, run, openDeviceRules}: {id: string; state: State; busy: boolean; run: Run; openDeviceRules(): void}) {
  return <AdvancedSection className="lg:col-span-2">
    <div className="border-t px-4 py-4"><DeviceSettings id={id} state={state} busy={busy} run={run} openDeviceRules={openDeviceRules}/></div>
    <IsletGraphics3D id={id} state={state} busy={busy} run={run}/>
    <IsletSecureBoot id={id} state={state} busy={busy} run={run}/>
  </AdvancedSection>;
}

export function IsletGraphics3D({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const on = state.isletPolicies?.[id]?.graphics3d;
  if (on === undefined) return null;
  const global = state.isletGraphics3d === 'off' || (state.isletGraphics3d === 'on' && on);
  const imposed = global || isletImposed(state, id, 'graphics3d');
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  return <div className="border-t px-4 py-4"><SettingsRow title="Accélération 3D" htmlFor={`${id}-graphics-3d`} whole
    description={`${imposed ? `Réglage fixé ${setBy(state, global ? 'isletGraphics3d' : 'islets')}.` : 'Peut rendre l’affichage plus fluide si cet ordinateur le permet.'} Le changement prend effet à la prochaine ouverture de ${name} après sa fermeture.`}>
    {!global && <IsletFixLock state={state} id={id} setting="graphics3d" what="ce choix" busy={busy} run={run}/>}
    <Switch id={`${id}-graphics-3d`} checked={on} disabled={busy || imposed} onCheckedChange={next => void run(() => api().SetEnvironmentGraphics3D(id, next))}/>
  </SettingsRow></div>;
}

// Who imposes the Secure Boot of the islet id: the policy for every islet,
// or for it.
const secureBootSetBy = (state: State, id: string) =>
  setBy(state, state.isletSecureBootRequired || !state.isletPolicies?.[id]?.imposed.includes('secureBoot') ? 'isletSecureBoot' : 'islets');

// Whether a Linux islet starts under Secure Boot, with the keys Windows has
// (ARCHITECTURE.md 11.1, « Démarrage vérifié des îlots Linux »): the choice
// of the person unless the policy imposes it; at its next start, which
// makes its boot settings again. Windows always starts so; the fallback
// mode as the others.
function IsletSecureBoot({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  if (state.isletPolicies?.[id]?.windows) return null;
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const imposed = isletImposed(state, id, 'secureBoot');
  return <div className="border-t px-4 py-4"><SettingsRow title="Démarrage vérifié" htmlFor={`${id}-secure-boot`} whole
    description={imposed ? `Fixé ${secureBootSetBy(state, id)}.`
      : `${name} ne démarre alors que des systèmes signés par leur éditeur, comme Debian, Ubuntu ou Fedora ; un autre système ne démarre plus. S’applique à son prochain démarrage, qui refait ses réglages de démarrage.`}>
    {!state.isletSecureBootRequired && <IsletFixLock state={state} id={id} setting="secureBoot" what="ce choix" busy={busy} run={run}/>}
    <Switch id={`${id}-secure-boot`} checked={!!state.environmentSecureBoot?.[id]} disabled={busy || imposed} onCheckedChange={on => void run(() => api().SetEnvironmentSecureBoot(id, on))}/>
  </SettingsRow></div>;
}

// A Linux islet under Secure Boot open for a while, its Osixia Atoll
// service still silent: its system may be one its publisher did not sign,
// which the firmware refuses (ARCHITECTURE.md 11.1). This computer cannot
// tell it from a slow start or an islet without that service, nor read
// the screen of the islet: it says what the person may see there and what
// to do.
function SecureBootNotice({id, state}: {id: string; state: State}) {
  const e = state.environments.find(e => e.id === id);
  const waiting = e?.state === 'running' && !!state.environmentSecureBoot?.[id] && !state.isletPolicies?.[id]?.windows && state.guestServices?.[id] === undefined;
  // An islet this computer knows to answer: osixia-atoll-agent tells its
  // silence, a person still at its login screen being none.
  const known = !!state.answeringIslets?.includes(id);
  const [long, setLong] = useState(false);
  useEffect(() => {
    if (!waiting) { setLong(false); return; }
    const timer = setTimeout(() => setLong(true), 90_000);
    return () => clearTimeout(timer);
  }, [waiting]);
  if (!waiting || !e || !(known ? state.silentIslets?.includes(id) : long)) return null;
  const imposed = isletImposed(state, id, 'secureBoot');
  return <p className="px-1 text-sm text-muted-foreground lg:col-span-2" role="status">
    {`Si ${e.name} reste sur un écran noir ou sur un menu en anglais au lieu de démarrer, son système n’est peut-être pas signé par son éditeur : il ne démarre pas avec le démarrage vérifié. `}
    {imposed ? `Ce réglage est fixé ${secureBootSetBy(state, id)} : demandez-lui un autre système.` : 'Coupez « Démarrage vérifié » dans ses réglages avancés, puis rouvrez-le.'}
  </p>;
}

// An open islet that does not answer: what it lacks and what to do
// (ARCHITECTURE.md 11.1), the return to its former version when it keeps one.
function SilentNotice({id, state, navigate}: {id: string; state: State; navigate(panel: Panel): void}) {
  const e = state.environments.find(e => e.id === id);
  if (!e || !state.silentIslets?.includes(id)) return null;
  const previous = state.isletUpdates?.previous?.some(p => p.id === id);
  return <Alert className="lg:col-span-2" role="status">
    <TriangleAlert/>
    <AlertTitle>{e.name} ne répond pas</AlertTitle>
    <AlertDescription>
      <p>{silentText} Fermez-le, puis rouvrez-le.{previous && ' Si cela a commencé après une mise à jour, vous pouvez revenir à son ancienne version.'}</p>
      {previous && <Button size="sm" variant="outline" onClick={() => navigate('updates')}>Voir les mises à jour</Button>}
    </AlertDescription>
  </Alert>;
}

// Why the open islet is paused, for want of room (ARCHITECTURE.md 11.2.3),
// and what it could not be given: its network, a device (11.1).
function FailureNotices({id, state}: {id: string; state: State}) {
  const e = state.environments.find(e => e.id === id);
  if (!e) return null;
  const notices = [
    ...state.storagePaused?.includes(id) ? [{title: `${e.name} est en pause`, text: roomPausedText}] : [],
    ...state.networklessIslets?.includes(id) ? [{title: networklessTitle(e.name), text: networklessText}] : [],
    ...(state.isletDeviceFailures ?? []).filter(f => f.islet === id).map(f => ({title: deviceFailedTitle(f.name, e.name), text: deviceFailedText})),
  ];
  return notices.map((n, i) => <Alert key={i} className="lg:col-span-2" role="status">
    <TriangleAlert/>
    <AlertTitle>{n.title}</AlertTitle>
    <AlertDescription>{n.text}</AlertDescription>
  </Alert>);
}

// What an islet may use of the computer, at a glance on its page, in the
// words of its permissions: what is really given, the policy and what the
// computer cuts for every islet counted in, not the choice of the person
// alone. A colour is never the only sign: each side has its title.
export function EnvironmentUses({id, state, navigate}: {id: string; state: State; navigate(panel: Panel): void}) {
  const sound = state.environmentAudio?.[id] ?? {output: true, input: true};
  const peripherals = state.environmentPeripherals?.[id] ?? {usb: true, bluetooth: true};
  const max = state.environmentMaxScreens?.[id] ?? 0;
  const access = state.deviceAccess;
  const may = (rule: Parameters<typeof isletForbidden>[2]) => !isletForbidden(state, id, rule);
  const uses: [LucideIcon, string, boolean, string?][] = [
    [Network, 'Réseau', (state.environmentNetwork?.[id] ?? true) && may('network')],
    [Camera, 'Caméra', cameraAllowed(state.environmentRules?.[id]) && may('camera') && access?.cameraEnabled !== false],
    [Usb, 'USB', peripherals.usb && may('usb') && access?.usbEnabled !== false],
    [Bluetooth, 'Bluetooth', peripherals.bluetooth && may('bluetooth')],
  ];
  // Between islets, only when there are several, and allowed on the computer.
  const files = state.fileSending, text = state.clipboardSending;
  if (state.environments.length > 1 && files?.available && files.enabled) {
    const send = !files.noSend.includes(id), receive = !files.noReceive.includes(id);
    uses.push([FileUp, 'Partage de fichiers', send || receive, [send && 'Envoyer : clic droit sur un fichier, puis « Envoyer vers… ».', receive && 'Reçus dans Téléchargements › Osixia Atoll.'].filter(Boolean).join(' ') || 'Ni envoi ni réception de fichiers.']);
  }
  if (state.environments.length > 1 && text?.available && text.enabled) {
    const send = !text.noSend.includes(id), receive = !text.noReceive.includes(id);
    uses.push([ClipboardCopy, 'Copier-coller', send || receive, [send && 'Envoyer : depuis la barre, après une copie.', receive && 'Reçu : à coller avec Ctrl+V.'].filter(Boolean).join(' ') || 'Ni envoi ni réception de texte.']);
  }
  uses.push([Volume2, 'Haut-parleurs ou casque', sound.output && may('speakers') && access?.speakersEnabled !== false],
    [Mic, 'Micro', sound.input && may('microphone') && access?.microphoneEnabled !== false],
    [Monitor, 'Plusieurs écrans', max !== 1 && (state.environmentMultiScreen?.[id] ?? true) && may('multiScreen')]);
  const side = (title: string, on: boolean) => {
    const list = uses.filter(use => use[2] === on);
    return list.length > 0 && <section className="grid content-start gap-3.5" aria-label={title}>
      <h2 className="font-semibold tracking-tight">{title}</h2>
      <ul className="grid gap-x-5 gap-y-3 sm:grid-cols-2">
        {list.map(([Icon, label, , hint]) => <Hint key={label} label={hint}><li tabIndex={hint ? 0 : undefined} className={cn('flex min-w-0 items-center gap-3 text-sm', !on && 'text-muted-foreground')}>
          <span className={cn('flex size-9 shrink-0 items-center justify-center rounded-xl', on ? 'bg-primary text-primary-foreground' : 'bg-foreground/[0.07]')}><Icon className="size-4.5" aria-hidden="true"/></span>
          {label}
        </li></Hint>)}
      </ul>
    </section>;
  };
  return <div className="grid gap-4 rounded-2xl bg-foreground/[0.045] p-5">
    <div className="grid gap-x-10 gap-y-6 lg:grid-cols-2">{side('Autorisé', true)}{side('Non autorisé', false)}</div>
    <Button variant="ghost" size="sm" className="justify-self-end" onClick={() => navigate(isletSettings(id))}>Autorisations<ChevronRight/></Button>
  </div>;
}

// When the islet was last saved, read when the page shows and once an
// operation on it ends, never on a timer.
function LastBackup({id, state, busy, run, navigate}: {id: string; state: State; busy: boolean; run: Run; navigate(panel: Panel): void}) {
  const e = state.environments.find(e => e.id === id);
  const shown = !!e?.backupable && e.state !== 'absent';
  const operation = e?.operation;
  const [list, setList] = useState<BackupList | null>(null);
  useEffect(() => {
    if (!shown || operation) return;
    let active = true;
    api().Backups(id).then(value => { if (active) setList(value); }).catch(() => { if (active) setList(null); });
    return () => { active = false; };
  }, [id, shown, operation]);
  if (!shown) return null;
  const last = list?.available ? list.points.reduce<BackupPoint | undefined>((a, b) => !a || b.created > a.created ? b : a, undefined) : undefined;
  const automatic = state.environmentBackups?.[id]?.enabled ?? true;
  return <SettingsGroup>
    <SettingsRow icon={<History/>} title={last ? `Sauvegardé ${savedAt(last.created)}` : list?.available ? 'Aucune sauvegarde' : 'Sauvegardes'}
      description={last ? last.automatic ? 'Automatique, à la fermeture' : last.name : list?.available && automatic ? 'Automatique à la prochaine fermeture' : undefined}>
      {list?.available && <BackupsDialog state={state} busy={busy} run={run} environment={id} triggerVariant="outline" triggerLabel="Sauvegarder" save/>}
      <Button variant="ghost" size="sm" onClick={() => navigate(isletBackups(id))}>Sauvegardes<ChevronRight/></Button>
    </SettingsRow>
  </SettingsGroup>;
}

// « aujourd’hui à 18:40 », « hier à 18:40 », else its day.
function savedAt(created: number) {
  const at = new Date(created), time = at.toLocaleTimeString('fr-FR', {hour: '2-digit', minute: '2-digit'});
  const yesterday = new Date();
  yesterday.setDate(yesterday.getDate() - 1);
  const day = at.toDateString() === new Date().toDateString() ? 'aujourd’hui' : at.toDateString() === yesterday.toDateString() ? 'hier'
    : `le ${at.toLocaleDateString('fr-FR', {day: 'numeric', month: 'long', year: 'numeric'})}`;
  return `${day} à ${time}`;
}

// After its state: who made the islet, named only when a key we trust signed
// it; otherwise said not verified, never by the name its file gives itself
// (ARCHITECTURE.md 12.9). dot parts it from what comes before.
export function EnvironmentOrigin({environment: e, dot}: {environment: EnvironmentStatus; dot?: ReactNode}) {
  if (!e.imported || e.verified && !e.publisher) return null;
  return <>
    {dot}
    {e.verified
      ? <span className="flex items-center gap-1.5 text-muted-foreground"><BadgeCheck className="size-3.5 shrink-0" aria-hidden="true"/>{e.imageName ? `${e.imageName}, fourni par ${e.publisher}` : `Fourni par ${e.publisher}`}</span>
      : <span className="flex items-center gap-1.5 text-warning"><TriangleAlert className="size-3.5 shrink-0" aria-hidden="true"/>Origine non vérifiée</span>}
  </>;
}

// The page of an islet, for everyone, read at a glance: what needs an answer
// first, what it may use and when it was last saved. The rest is in its
// other tabs, its icon and its colour beside its title. Reset and removal are in the menu beside its title
// (EnvironmentActions).
export function EnvironmentPage({id, state, busy, run, navigate}: {id: string; state: State; busy: boolean; run: Run; navigate(panel: Panel): void}) {
  const e = state.environments.find(e => e.id === id);
  const update = state.guestUpdates?.[id];
  return <div className="grid gap-4" style={accent(e?.color)}>
    {update && <SettingsGroup><SettingsRow icon={update.busy ? <Spinner/> : <RefreshCw/>} title={update.message}>
      {update.retry && <Button size="sm" disabled={busy || update.busy} onClick={() => void run(() => api().RetryGuestUpdate(id))}>Réessayer</Button>}
    </SettingsRow></SettingsGroup>}
    {/* Its last opening failed: going back, as on its home card. */}
    {e && <div className="empty:hidden"><OpenFailedNotice state={state} environment={e} busy={busy} run={run}/></div>}
    <SilentNotice id={id} state={state} navigate={navigate}/>
    <FailureNotices id={id} state={state}/>
    <SecureBootNotice id={id} state={state}/>
    <EnvironmentUses id={id} state={state} navigate={navigate}/>
    <LastBackup id={id} state={state} busy={busy} run={run} navigate={navigate}/>
    {e?.state === 'running' && <GuestServiceText version={state.guestServices?.[id]}/>}
    <div className="grid items-start gap-x-10 gap-y-8 pt-4 empty:hidden">
      <RenewalCard id={id} state={state} busy={busy} run={run}/>
      <IsletAdministration id={id} state={state} busy={busy} run={run}/>
    </div>
  </div>;
}

// The backups of an islet, a tab of its page: those it has, and those it
// makes by itself. The tab says what the first ones are.
export function EnvironmentBackupsPage({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const e = state.environments.find(e => e.id === id);
  if (!e?.backupable || e.state === 'absent') return null;
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2" style={accent(e.color)}>
    <BackupsPanel state={state} busy={busy} run={run} environment={id}/>
    <AutomaticBackupsCard id={id} state={state} busy={busy} run={run}/>
  </div>;
}

// In the administrator mode, at the bottom of the page of an islet the
// policy can name: what has no switch of its own (ARCHITECTURE.md 8); of any
// islet that answers, no longer waiting for it (ARCHITECTURE.md 11.1).
function IsletAdministration({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const e = state.environments.find(e => e.id === id);
  const nameable = !!state.isletPolicies?.[id]?.nameable, answering = !!state.answeringIslets?.includes(id);
  if (!e || !settingRules(state) || !nameable && !answering) return null;
  const copies = !isletForbidden(state, id, 'copies');
  // Its own file forbids it, until the administrator allows it here, which
  // osixia-atoll-agent refuses under a lock of the MDM for everyone.
  const byFile = (rule: 'resets' | 'removals') => !!state.isletPolicies?.[id]?.byFile?.includes(rule);
  const resets = !isletForbidden(state, id, 'resets') && !byFile('resets'), removals = !isletForbidden(state, id, 'removals') && !byFile('removals');
  const locked = lockedForAll(state, 'islets');
  const byFileText = `Le fichier de ${e.name} l’interdit${locked ? ', et ce réglage est fixé par votre organisation' : ' tant que vous ne l’autorisez pas ici'}.`;
  // Refused to every islet: a switch of this one alone would change nothing.
  const all = (key: 'isletCopies' | 'isletResets' | 'isletRemovals', refused?: boolean) => {
    const by = refused ? key : state.isletChangesRefused ? 'isletChanges' : undefined;
    return by && `Interdit pour tous les îlots ${setBy(state, by)}.`;
  };
  const noCopy = all('isletCopies', state.isletCopiesRefused), noReset = all('isletResets', state.isletResetsRefused), noRemoval = all('isletRemovals', state.isletRemovalsRefused);
  return <SettingsSection icon={<UserCog/>} title="Administration" className="lg:col-span-2">
    {nameable && e.imageName && <SettingsRow title="Autoriser les copies" htmlFor={`${id}-copies`} whole description={noCopy || `Sinon, « Faire une copie de ${e.name} » disparaît de son menu.`}>
      <Switch id={`${id}-copies`} checked={copies && !noCopy} disabled={busy || !!noCopy} onCheckedChange={allowed => void run(() => api().SetIsletRule(id, 'copies', allowed))}/>
    </SettingsRow>}
    {nameable && e.imported && e.backupable && <SettingsRow title="Autoriser la réinitialisation" htmlFor={`${id}-resets`} whole description={noReset ? noReset : byFile('resets') ? byFileText : 'Sinon, « Réinitialiser… » disparaît de son menu.'}>
      <Switch id={`${id}-resets`} checked={resets && !noReset} disabled={busy || locked || !!noReset} onCheckedChange={allowed => void run(() => api().SetIsletRule(id, 'resets', allowed))}/>
    </SettingsRow>}
    {nameable && e.imported && <SettingsRow title="Autoriser le retrait" htmlFor={`${id}-removals`} whole description={noRemoval ? noRemoval : byFile('removals') ? byFileText : 'Sinon, « Retirer cet îlot… » disparaît de son menu.'}>
      <Switch id={`${id}-removals`} checked={removals && !noRemoval} disabled={busy || locked || !!noRemoval} onCheckedChange={allowed => void run(() => api().SetIsletRule(id, 'removals', allowed))}/>
    </SettingsRow>}
    {nameable && <SettingsRow title="Icône" description={`Celle de ${e.name} à l’accueil et dans ses barres.`}>
      <IsletFixLock state={state} id={id} setting="icon" what="son icône" busy={busy} run={run}/>
    </SettingsRow>}
    {nameable && <IsletCloseTime id={id} name={e.name} state={state} busy={busy} run={run}/>}
    {answering && <ForgetAnswer id={id} name={e.name} open={isOpen(e)} busy={busy} run={run}/>}
  </SettingsSection>;
}

// The last resort for an islet that no longer answers: its network and its
// devices from its start, without waiting for it (ARCHITECTURE.md 11.1).
export function ForgetAnswer({id, name, open: running, busy, run}: {id: string; name: string; open: boolean; busy: boolean; run: Run}) {
  const [open, setOpen] = useState(false);
  return <SettingsRow title="Attendre sa réponse" description={`Le réseau et les périphériques n’arrivent dans ${name} qu’une fois qu’il a bien démarré.`}>
    <Button size="sm" variant="outline" disabled={busy} onClick={() => setOpen(true)}>Ne plus attendre</Button>
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Ne plus attendre la réponse de {name} ?</DialogTitle>
          <DialogDescription>{`À faire seulement si ${name} ne répond plus. Il recevra le réseau et ses périphériques ${running ? 'maintenant, puis ' : ''}dès qu’il s’allume : son menu de démarrage verra alors le réseau et les clés USB, ce qui le protège moins. S’il répond de nouveau, l’attente reviendra d’elle-même.`}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={() => setOpen(false)}>Annuler</Button>
          <Button disabled={busy} onClick={() => { setOpen(false); void run(() => api().ForgetGuestService(id)); }}>Confirmer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </SettingsRow>;
}

// The time the islet is given to close by itself, the same wherever it
// closes (ARCHITECTURE.md 11.1.2): that of the policy, else the default of
// its system, 0 here.
function IsletCloseTime({id, name, state, busy, run}: {id: string; name: string; state: State; busy: boolean; run: Run}) {
  const close = state.isletPolicies?.[id]?.close ?? {seconds: 0, default: 30};
  const choices = [...new Set([10, 30, 60, 120, 300, 600, 900, close.seconds])].filter(s => s > 0 && (s !== close.default || s === close.seconds)).sort((a, b) => a - b);
  return <SettingsRow title="Temps pour se fermer" htmlFor={`${id}-close`}
    description={`Laissé à ${name} avant de proposer de forcer sa fermeture ou, si personne n’est là, de l’arrêter.`}>
    <Select value={String(close.seconds)} disabled={busy} onValueChange={v => void run(() => api().SetIsletCloseTime(id, Number(v)))}>
      <SelectTrigger id={`${id}-close`} className="w-56"><SelectValue/></SelectTrigger>
      <SelectContent>
        <SelectItem value="0">Par défaut ({seconds(close.default)})</SelectItem>
        {choices.map(s => <SelectItem key={s} value={String(s)}>{seconds(s)}</SelectItem>)}
      </SelectContent>
    </Select>
  </SettingsRow>;
}

// A time of a few seconds or minutes, in words.
function seconds(s: number): string {
  const m = Math.floor(s / 60), rest = s % 60;
  const minutes = m === 1 ? '1 minute' : `${m} minutes`;
  if (!m) return `${s} secondes`;
  return rest ? `${minutes} ${rest}` : minutes;
}

// Whether the Osixia Atoll service runs inside, and its version recognised
// by osixia-atoll-agent from its fingerprint: told by this computer, not the islet.
function GuestServiceText({version}: {version?: string}) {
  const text = version === undefined ? 'Service Osixia Atoll absent ou pas encore démarré'
    : version ? `Service Osixia Atoll en marche, version ${version}` : 'Service Osixia Atoll en marche';
  return <p className="px-1 text-sm text-muted-foreground lg:col-span-2" role="status">{text}</p>;
}

// The settings of an islet, a page of their own: what it may use of the
// computer, its screens, and the choices few people need.
export function EnvironmentSettingsPage({id, state, busy, run, openDeviceRules}: {id: string; state: State; busy: boolean; run: Run; openDeviceRules(): void}) {
  const color = state.environments.find(e => e.id === id)?.color;
  // Two columns of one grid, by what matters most to the person: network,
  // devices, sharing with the other islets, then sound and screens; each
  // row as tall as its taller section, the large ones side by side, so that
  // the titles of a row stay level; the sound and the screens, short, share
  // the place beside the sharing.
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2" style={accent(color)}>
    <NetworkCard id={id} state={state} busy={busy} run={run}/>
    <PeripheralsCard id={id} state={state} busy={busy} run={run}/>
    <IsletShareCard id={id} state={state} busy={busy} run={run}/>
    <div className="grid min-w-0 content-start gap-8">
      <SoundCard id={id} state={state} busy={busy} run={run}/>
      <ScreenSettings id={id} state={state} busy={busy} run={run}/>
    </div>
    <IsletAdvanced id={id} state={state} busy={busy} run={run} openDeviceRules={openDeviceRules}/>
  </div>;
}
