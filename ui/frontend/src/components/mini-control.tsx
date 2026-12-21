import { useEffect, useState, type CSSProperties, type ReactNode } from 'react';
import { Battery, Info, Lock, Cable, ChevronsLeftRight, Copy, Bluetooth, BluetoothOff, Camera, CameraOff, ChevronDown, ChevronRight, Clock, MonitorCheck, EthernetPort, Globe, Mic, MicOff, Monitor, Moon, Plane, Play, Power, Square, GlobeOff, Unplug, Usb, Users, VolumeOff, Wifi, WifiHigh, WifiLow, WifiOff, WifiZero, Zap } from 'lucide-react';
import { api, asksKeyboard, hostEnvironment, pending, type AudioKind, type Device, type NightMode, type Panel, type Peripheral, type State } from '@/bridge';
import { useInputMeter } from '@/components/audio-control';
import { cameraAllowed } from '@/components/camera-control';
import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';
import { batteryIcon, canChooseProfile, nextProfile, ProfileIcon, profileTitle, profileWords } from '@/components/energy-control';
import { TunnelShield } from '@/components/network-control';
import { allInternet } from '@/components/vpn-management';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { Progress } from '@/components/ui/progress';
import { MiniView } from '@/components/mini-view';
import { EnvironmentIcon } from '@/components/environment-label';
import { onColor } from '@/lib/colors';
import { SettingsChoice, SettingsChoices, SettingsGroup, SettingsRow } from '@/components/settings-group';
import { Slider } from '@/components/ui/slider';
import { Switch } from '@/components/ui/switch';
import { Toggle } from '@/components/ui/toggle';
import { useNightActive } from '@/hooks/use-night-active';
import { useVolume } from '@/hooks/use-volume';
import { cn } from '@/lib/utils';
import { commonDisplayMode, mirrorDisplayLayout } from '@/lib/display-layout';
import { volumeIcon } from '@/lib/volume';
import { setBy } from '@/lib/organization';

type Run = (action: () => Promise<void>) => Promise<void>;

// A quick setting, as in GNOME: a pill, filled in violet while it is on;
// its main part turns it on or off in one click, its arrow, when it has a
// view, opens it, as its icon of the bar did.
function QuickToggle({on, icon, title, description, busy, toggle, target, choose}: {
  on: boolean; icon: ReactNode; title: string; description: string; busy: boolean; toggle(): void; target?: Device; choose?: string;
}) {
  return <div className={cn('flex min-h-13 min-w-0 overflow-hidden rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring', on ? 'bg-primary text-primary-foreground' : 'bg-foreground/[0.07]')}>
    <button type="button" aria-pressed={on} aria-label={`${title} : ${description}`} disabled={busy} onClick={toggle}
      className={cn('flex min-w-0 flex-1 items-center gap-2.5 pr-2 pl-4 text-left outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset disabled:opacity-60 [&>svg]:size-4 [&>svg]:shrink-0',
        on ? 'hover:bg-black/10' : 'hover:bg-foreground/[0.05]')}>
      {icon}
      <span className="grid min-w-0">
        <span className="truncate text-sm font-medium">{title}</span>
        <span className={cn('truncate text-xs', on ? 'text-primary-foreground/80' : 'text-muted-foreground')}>{description}</span>
      </span>
    </button>
    {target && <button type="button" aria-label={choose ?? title} onClick={() => void api().OpenMini(target)}
      className={cn('flex w-9 shrink-0 items-center justify-center outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset', on ? 'bg-black/15 hover:bg-black/25' : 'bg-foreground/[0.05] hover:bg-foreground/[0.1]')}>
      <ChevronRight className="size-4"/>
    </button>}
  </div>;
}

// A tile of the same shape that only opens a view, the whole of it: for
// what has nothing to switch, as one screen alone.
function QuickLink({icon, title, description, target}: {icon: ReactNode; title: string; description: string; target: Device}) {
  return <button type="button" aria-label={`${title} : ${description}`} onClick={() => void api().OpenMini(target)}
    className="flex min-h-13 min-w-0 items-center gap-2.5 rounded-full bg-foreground/[0.07] pr-3 pl-4 text-left outline-none hover:bg-foreground/[0.1] focus-visible:ring-2 focus-visible:ring-ring [&>svg]:size-4 [&>svg]:shrink-0">
    {icon}
    <span className="grid min-w-0 flex-1">
      <span className="truncate text-sm font-medium">{title}</span>
      <span className="truncate text-xs text-muted-foreground">{description}</span>
    </span>
    <ChevronRight className="text-muted-foreground"/>
  </button>;
}

// A simple switch with no view behind it, smaller than a tile: a pill of
// its icon alone, filled in violet while it is on; its full title and its
// state in a hint and to a screen reader. Greyed while it cannot be
// changed, the hint still telling why (the span around keeps it under the
// pointer).
function QuickSwitch({on, icon, title, description, busy, toggle}: {
  on: boolean; icon: ReactNode; title: string; description: string; busy: boolean; toggle(): void;
}) {
  return <Hint label={`${title} : ${description}`}>
    <span className="flex min-w-0">
      <Toggle pressed={on} onPressedChange={toggle} disabled={busy} aria-label={`${title} : ${description}`}
        className={cn('h-11 min-w-0 flex-1 rounded-full focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60 [&_svg]:size-4',
          on ? 'bg-primary text-primary-foreground hover:bg-primary/90 hover:text-primary-foreground data-[state=on]:bg-primary data-[state=on]:text-primary-foreground'
            : 'bg-foreground/[0.07] hover:bg-foreground/[0.1] hover:text-current')}>
        {icon}
      </Toggle>
    </span>
  </Hint>;
}

// Minutes left before deadline (Unix milliseconds), rounded up, 0 once
// passed or without: drawn again at each minute that passes, not more.
function useMinutesLeft(deadline: number) {
  const [, tick] = useState(0);
  const left = deadline ? Math.max(0, Math.ceil((deadline - Date.now()) / 60_000)) : 0;
  useEffect(() => {
    if (!left) return;
    const timer = setTimeout(() => tick(value => value + 1), ((deadline - Date.now()) % 60_000) + 50);
    return () => clearTimeout(timer);
  });
  return left;
}

// Minutes in words, as « 1 h 40 », « 2 h » or « 40 min ».
const hoursWords = (minutes: number) => minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h${minutes % 60 ? ' ' + String(minutes % 60).padStart(2, '0') : ''}`;

// The night light in turn: off, on schedule, all the time.
const nextNight: Record<NightMode, NightMode> = {off: 'schedule', schedule: 'always', always: 'off'};

// A view of the islet as a part of the shared bar of its card: its icon in
// the colour of the islet (color), orange or red when it needs attention,
// its name; what it says (description) to a screen reader, its detail in the
// view it opens.
function ViewTile({target, icon, title, description, alert, color}: {target: Device; icon: ReactNode; title: string; description: string; alert?: 'warning' | 'failed'; color?: string}) {
  return <button type="button" aria-label={`${title} : ${description}`} onClick={() => void api().OpenMini(target)}
      className="flex min-w-0 flex-col items-center gap-1 px-1 py-2.5 text-xs font-medium outline-none hover:bg-accent focus-visible:bg-accent">
      <span className={cn('[&_svg]:size-4', alert === 'warning' ? 'text-warning' : alert === 'failed' ? 'text-destructive' : !color && 'text-primary')}
        style={!alert && color ? {color} : undefined}>{icon}</span>
      <span className="max-w-full truncate">{title}</span>
  </button>;
}

// What the islet may not use of what the computer has on, a part of the
// same bar in the same shape, in grey: a choice, not a failure, to read
// only: its icon struck out and its name; said in a sentence to a screen
// reader (title, « Pas de micro »).
function MissingTile({icon, name, title}: {icon: ReactNode; name: string; title: string}) {
  return <div className="flex min-w-0 flex-col items-center gap-1 px-1 py-2.5 text-xs font-medium text-muted-foreground">
      <span aria-hidden="true" className="[&_svg]:size-4">{icon}</span>
      <span aria-hidden="true" className="max-w-full truncate">{name}</span>
      <span className="sr-only">{title}</span>
  </div>;
}

// The sound or the microphone of the computer, as in GNOME: its icon cuts
// it or gives it back, its slider sets it in one gesture, its arrow unfolds
// the choice of the speakers or of the microphones below it. The
// microphone is that of the computer: cut, it is cut for every islet.
function AudioRow({kind, state, busy, run, onEditing}: {kind: AudioKind; state: State; busy: boolean; run: Run; onEditing(editing: boolean): void}) {
  const input = kind === 'input';
  const level = input ? state.microphone : state.audio;
  const devices = input ? state.microphones : state.speakers;
  const volume = useVolume(level.volume, level.revision, onEditing);
  const [open, setOpen] = useState(false);
  // The test of the microphone, only while its choice is unfolded.
  const meter = useInputMeter(input && open);
  const disabled = busy || !!(input ? state.microphoneError : state.audioError);
  const Icon = input ? (level.muted ? MicOff : Mic) : volumeIcon(volume.value, level.muted);
  const mute = input ? (level.muted ? 'Réactiver le micro' : 'Couper le micro') : (level.muted ? 'Rétablir le son' : 'Couper le son');
  const choose = input ? 'Choisir le micro' : 'Choisir la sortie du son';
  // A Bluetooth speaker or headset is an output of the computer as any other:
  // the sound of every islet allowed it goes there (16 novembre 2026).
  const choice = devices.find(d => d.default)?.id ?? '';
  const pick = (id: string) => void run(() => input ? api().SelectMicrophone(id) : api().SelectSpeaker(id));
  const Arrow = open ? ChevronDown : ChevronRight;
  // Cut for every islet in Réglages → Son: nothing to set here, it says so.
  if (!(input ? state.deviceAccess.microphoneEnabled : state.deviceAccess.speakersEnabled)) {
    const Off = input ? MicOff : VolumeOff;
    return <div className="flex min-h-8 items-center gap-2 text-sm text-muted-foreground">
      <span className="flex size-8 items-center justify-center"><Off className="size-4"/></span>
      {input ? 'Micro coupé pour tous les îlots' : 'Son coupé pour tous les îlots'}
    </div>;
  }
  return <div className="grid gap-1">
    <div className="grid grid-cols-[auto_1fr_auto] items-center gap-x-2 gap-y-1">
      <Hint label={mute}>
        <Button variant="ghost" size="icon-sm" disabled={disabled} aria-pressed={level.muted} aria-label={mute}
          onClick={() => void run(() => input ? api().SetMicrophoneMuted(!level.muted) : api().SetMuted(!level.muted))}><Icon/></Button>
      </Hint>
      <Slider valueText={value => `${value} pour cent`} aria-label={input ? 'Volume du micro' : 'Volume du son'} min={0} max={100} step={1} disabled={disabled || level.muted} {...volume.sliderProps}
        onValueCommit={([next]) => { volume.endEdit(); void run(() => input ? api().SetMicrophoneVolume(next) : api().SetVolume(next)); }}/>
      <div className="flex items-center">
        {/* Its test, unfolded only: a discreet icon before the arrow. */}
        {open && <Hint label={input ? (meter.active ? 'Arrêter le test du micro' : 'Tester le micro') : 'Écouter un son de test'}>
          <Button variant="ghost" size="icon-sm" aria-label={input ? (meter.active ? 'Arrêter le test du micro' : 'Tester le micro') : 'Écouter un son de test'}
            disabled={input ? !meter.active && disabled : disabled}
            onClick={() => void run(input ? meter.toggle : async () => {
              // A test is heard: muted, the sound comes back first, and stays.
              if (level.muted) await api().SetMuted(false);
              await api().PlayTestSound();
            })}>{input && meter.active ? <Square/> : <Play/>}</Button>
        </Hint>}
        <Button variant="ghost" size="icon-sm" aria-expanded={open} aria-label={choose} disabled={devices.length === 0} onClick={() => setOpen(!open)}><Arrow/></Button>
      </div>
      {/* The level of the microphone while it is tested, in the column of
          its slider: as wide, the buttons staying on the right. */}
      {input && open && meter.active && <div className="col-start-2 grid gap-1 pb-1">
        <Progress value={meter.level} aria-label="Niveau du micro" className="h-1.5 [&>[data-slot=progress-indicator]]:duration-75 [&>[data-slot=progress-indicator]]:ease-linear"/>
        <p className="text-xs text-muted-foreground">Parlez pour voir le niveau. Rien n’est enregistré.</p>
      </div>}
    </div>
    {/* Unfolded, in a group of rows across the width: the voice
        enhancement, then the choice of the speakers or of the microphones,
        a row each, as on the page Son. */}
    {open && <SettingsChoices aria-label={input ? 'Micros' : 'Sorties'} value={choice} disabled={busy || !!state.audioDevicesError}
      onValueChange={pick}>
      {input && state.voiceEnhancementAvailable && <SettingsRow title="Améliorer la voix" htmlFor="control-voice-enhancement" whole
        description={<>Ajuste la voix et réduit l’écho{state.voiceEnhancementError && <span className="block text-destructive">{state.voiceEnhancementError}</span>}</>}>
        <Switch id="control-voice-enhancement" checked={state.voiceEnhancement} disabled={busy || !!state.policyImposed?.voiceEnhancement} onCheckedChange={on => void run(() => api().SetVoiceEnhancement(on))}/>
      </SettingsRow>}
      {devices.map(device => <SettingsChoice key={device.id} id={`control-${kind}-${device.id}`} value={device.id} title={device.name}/>)}
    </SettingsChoices>}
  </div>;
}

// The Control centre, opened by the status capsule of the bar: the islet
// first, then the computer's sound and microphone, then what is touched
// less often, each tile opening the compact view that already exists,
// under its name (the copied text is in the bar; the sends of files show
// there when they need it). Turning off or locking asks its question, as
// the power key does. What the islet of the screen may not use leaves, as
// from its bar.
export function MiniControl({state, busy, run, onEditing}: {state: State; busy: boolean; run: Run; onEditing(editing: boolean): void}) {
  const wifi = state.networks.find(n => n.active);
  const wired = state.ethernet.some(e => e.connected);
  // A cable in a port that is on, even without network: the port says it.
  const plugged = state.ethernet.some(e => e.managed && e.enabled && e.carrier);
  // The Wi-Fi or the cable of the computer, apart from what the islet
  // reaches through it, the Internet and its private networks (Réseau),
  // with the icons of the bar: that of the capsule, the shield of the
  // private networks or the globe.
  const Signal = !wifi ? WifiOff : wifi.bars >= 3 ? Wifi : wifi.bars === 2 ? WifiHigh : wifi.bars === 1 ? WifiLow : WifiZero;
  const networkOwner = state.environment || hostEnvironment;
  const assignedNetworks = state.tunnels.filter(t => t.uses.some(u => u.environment === networkOwner));
  // The same aggregate as the bar, including required connections and the
  // worst state when several networks are active. Do not recompute it here.
  const shieldState = state.barIndicators?.private;
  const night = useNightActive(state.display.nightLight);
  const nightLight = state.display.nightLight;
  const nightOn = nightLight.mode !== 'off';
  const cableOn = state.ethernet.some(e => e.managed && e.enabled);
  const screensOn = state.display.outputs.filter(o => o.enabled);
  const canMirror = state.display.mirror || !!commonDisplayMode(screensOn);
  const displayWords = state.display.brightness.present ? `Luminosité ${state.display.brightness.level} %` : 'Réglages de l’écran';
  const islet = state.environments.find(e => e.id === state.environment);
  const networkID = islet?.id ?? (!state.environment ? hostEnvironment : undefined);
  const networkEnabled = networkID !== undefined && (!islet || state.environmentNetwork[networkID] !== false);
  const privateNetworks = assignedNetworks.length > 0;
  // Describe configured access, independently of connection or Internet probes.
  const configuredInternet = networkID !== undefined && (allInternet(state, networkID)
    || !state.vpn?.tunnelsOnly?.includes(networkID));
  const reach = !networkEnabled ? 'Aucun accès réseau'
    : !state.vpn?.available ? 'Configuration inconnue'
    : configuredInternet ? (privateNetworks ? 'Internet et réseaux privés' : 'Internet')
    : privateNetworks ? 'Réseaux privés' : 'Aucun accès réseau';
  // What concerns the islet shown, with the words of the sections of its
  // window (DeviceSections): waiting for a choice, used here, or available
  // to give it; never what only serves the computer, nor what is not
  // allowed here.
  const deviceWords = (devices: Peripheral[], used: string, none: string) => {
    const env = state.environment;
    const waiting = devices.filter(d => pending(d) && (asksKeyboard(d) || d.allowed.includes(env))).length;
    const here = devices.filter(d => !!env && d.attached === env).length;
    const available = devices.filter(d => d.attached !== env && !pending(d) && !d.refusal && !d.declined && d.allowed.includes(env)).length;
    const count = (n: number, word: string) => `${n} ${word}${n > 1 ? 's' : ''}`;
    return waiting ? `${waiting} en attente` : here ? count(here, used) : available ? count(available, 'disponible') : none;
  };
  // The devices that may go to the islet, USB and Bluetooth, but the camera.
  const isletDevices = state.devices.filter(d => d.kind !== 'camera' && d.connected);
  const devicesWords = deviceWords(isletDevices, 'utilisé', 'Aucun périphérique');
  // The sound, the microphone and the camera the islet may use; all of
  // them without islet.
  const sound = islet ? state.environmentAudio[islet.id] ?? {output: true, input: true} : {output: true, input: true};
  const cameras = state.devices.filter(d => d.kind === 'camera' && d.connected);
  const camera = !!islet && state.deviceAccess.usbEnabled && state.deviceAccess.cameraEnabled && cameraAllowed(state.environmentRules[islet.id]);
  // Without islet on the screen, only what is the computer's: the USB
  // devices and the camera, given to an islet, leave; Réseau then tells the
  // Internet of the computer itself.
  const cameraWords = deviceWords(cameras, 'utilisée', 'Aucune caméra');
  const battery = state.power.battery;
  const BatteryIcon = battery?.measured ? batteryIcon(battery) : state.power.source === 'mains' ? Zap : Battery;
  const energy = battery?.measured
    ? `${battery.percentage} %${battery.charging ? ' · en charge' : battery.onMains ? ' · sur secteur' : battery.minutes > 0 ? ` · ${Math.floor(battery.minutes / 60)} h ${String(battery.minutes % 60).padStart(2, '0')} restantes` : ''}`
    : state.power.source === 'mains' ? 'Sur secteur' : 'État inconnu';
  // The large tiles, two a row, only what has a view behind its arrow or
  // opens one: the network without islet, the Wi-Fi, the cable, the
  // Bluetooth, then the energy and the screens. Below them, a row of small
  // icon-only switches with no view: the airplane mode, the public place,
  // staying on, the night light.
  // The profiles of energy the computer has.
  const profiles = state.power.profiles.filter(p => p.available).map(p => p.id);
  const imposed = state.policyImposed;
  const awakeLeft = useMinutesLeft(state.lock?.stayAwakeUntil ?? 0);
  // Why « Rester allumé » is forbidden now: by the policy, usual or for a
  // public place; by the public place itself, forbidden there without
  // policy; or by the choice of the person, on the page Énergie.
  const awake = state.lock?.delays?.find(d => d.name === 'stayAwake');
  const awakeForbidden = !awake ? 'Interdit'
    : awake.limited && !awake.most || state.lock?.public && awake.publicLimited && !awake.publicMost ? 'Interdit ' + setBy(state, awake.limited && !awake.most ? 'stayAwake' : 'stayAwakePublic')
    : state.lock?.public && !awake.publicMinutes ? 'Pas en lieu public'
    : 'Coupé dans Énergie';
  const toggles = [
    // Without islet on the screen, the network of the computer itself.
    !islet && <QuickLink key="network" target="connection" icon={shieldState && shieldState !== 'off' ? <TunnelShield state={shieldState}/> : <Globe/>} title="Réseau" description={reach}/>,
    state.wifiRadio.present && <QuickToggle key="wifi" on={state.wifiRadio.enabled} busy={busy || !!imposed?.wifiOff} target="wifi" choose="Choisir un Wi-Fi"
      icon={<Signal/>} title="Wi-Fi" description={!state.wifiRadio.enabled ? (imposed?.wifiOff ? 'Coupé ' + setBy(state, 'wifi') : state.airplane ? 'Mode avion' : 'Désactivé') : wifi ? wifi.name : 'Non connecté'}
      toggle={() => void run(() => api().SetWiFiEnabled(!state.wifiRadio.enabled))}/>,
    // The network ports of the computer, all of them, as the switch of the
    // page Réseau.
    state.ethernet.length > 0 && <QuickToggle key="cable" on={cableOn} busy={busy || !!imposed?.cableOff || !state.ethernet.some(e => e.canToggle)} target="cable" choose="Prises réseau"
      icon={<EthernetPort/>} title="Câble" description={!cableOn ? (imposed?.cableOff ? 'Coupé ' + setBy(state, 'cable') : 'Désactivé') : wired ? 'Connecté' : plugged ? 'Non connecté' : 'Aucun câble'}
      toggle={() => void run(() => api().SetAllEthernetEnabled(!cableOn))}/>,
    state.bluetooth.present && <QuickToggle key="bluetooth" on={state.bluetooth.enabled} busy={busy || !!imposed?.bluetoothOff} target="bluetooth" choose="Périphériques Bluetooth"
      icon={state.bluetooth.enabled ? <Bluetooth/> : <BluetoothOff/>} title="Bluetooth" description={!state.bluetooth.enabled ? (imposed?.bluetoothOff ? 'Coupé ' + setBy(state, 'bluetooth') : state.airplane ? 'Mode avion' : 'Désactivé') : 'Activé'}
      toggle={() => void run(() => api().SetBluetoothEnabled(!state.bluetooth.enabled))}/>,
  ];
  // Then the energy and the screens, all in sight: nothing folded. The
  // battery is in the bar.
  const rare = [
    // The same picture on every screen or one wider space, with two screens
    // on at least, its arrow to the view Écran; the full page then asks to keep the new layout, as from
    // the compact display view, the previous one coming back by itself.
    // One screen alone: nothing to switch, the tile opens the view Écran.
    // The profiles of energy in turn, economy, balanced, performance, as the
    // night light: lit away from the usual one, the icon of the one in use;
    // the battery in words, its
    // arrow to the view Énergie. Without a choice, the view alone.
    profiles.length > 1 && canChooseProfile(state) ? <QuickToggle key="energy" on={state.power.activeProfile !== 'balanced'} busy={busy} target="energy" choose="Énergie"
      icon={<ProfileIcon id={state.power.activeProfile}/>} title="Énergie" description={[profileTitle(state.power.activeProfile), energy].filter(Boolean).join(' · ')}
      toggle={() => { const next = nextProfile(state.power.activeProfile, profiles); if (next) void run(() => api().SetPowerProfile(next)); }}/>
      : <QuickLink key="energy" target="energy" icon={<BatteryIcon/>} title="Énergie" description={energy + profileWords(state.power.activeProfile)}/>,
    screensOn.length <= 1 && <QuickLink key="display" target="display" icon={<Monitor/>} title="Écran" description={displayWords}/>,
    screensOn.length > 1 && <QuickToggle key="mirror" target="display" choose="Écran" on={state.display.mirror} busy={busy || state.display.confirmDeadline > 0 || !canMirror}
      icon={state.display.mirror ? <Copy/> : <ChevronsLeftRight/>} title="Écrans" description={state.display.mirror ? 'Dupliqués' : 'Étendus'}
      toggle={() => void run(async () => {
        const next = mirrorDisplayLayout(state.display.outputs, !state.display.mirror);
        if (!next) return;
        await api().SetDisplayLayout(next);
        await api().Expand('screen');
      })}/>,
  ].filter(item => !!item);
  toggles.push(...rare);
  const switches = [
    // The airplane mode first, which turns off the Wi-Fi and the Bluetooth.
    <QuickSwitch key="airplane" on={state.airplane} busy={busy || !!imposed?.airplane} icon={<Plane/>} title="Mode avion" description={imposed?.airplane ? 'Fixé ' + setBy(state, ['wifi', 'bluetooth']) : state.airplane ? 'Wi-Fi et Bluetooth coupés' : 'Désactivé'}
      toggle={() => void run(() => api().SetAirplaneMode(!state.airplane))}/>,
    // « Lieu public » (ARCHITECTURE.md 11.1.3), after the airplane mode: the
    // shorter delays of the lock; on and greyed when the policy puts the person there.
    !!state.lock?.delays?.length && <QuickSwitch key="public" on={!!state.lock.public} busy={busy || !!state.lock.publicForced || !!state.lock.publicAutomatic}
      icon={<Users/>} title="Lieu public" description={state.lock.publicForced ? 'Fixé ' + setBy(state, 'publicPlace') : state.lock.publicAutomatic ? 'Activé automatiquement' : state.lock.public ? 'Délais courts' : 'Désactivé'}
      toggle={() => void run(() => api().SetPublicPlace(!state.lock?.public))}/>,
    // « Rester allumé » (ARCHITECTURE.md 11.1.3): neither the screens turn
    // off nor the computer locks by inactivity, for the longest the policy
    // and the place let it last, the time left in its hint; osixia-atoll-agent holds
    // its end. Greyed when the policy forbids it, which osixia-atoll-agent refuses;
    // absent without the lock of osixia-atoll-agent.
    !!state.lock?.delays?.length && <QuickSwitch key="awake" on={awakeLeft > 0} busy={busy || !state.lock.stayAwakeMinutes && !awakeLeft}
      icon={<MonitorCheck/>} title="Rester allumé" description={awakeLeft > 0 ? `Encore ${hoursWords(awakeLeft)}` : !state.lock.stayAwakeMinutes ? awakeForbidden : 'Désactivé'}
      toggle={() => void run(() => api().StayAwake(!(awakeLeft > 0)))}/>,
    // The night light last, its three states in turn, as the choice of the
    // page Écran, with its icons: the clock while scheduled, the moon on;
    // its schedule kept from one turn to the next.
    <QuickSwitch key="night" on={nightOn} busy={busy || !!state.display.nightLightError}
      icon={nightLight.mode === 'schedule' ? <Clock/> : <Moon/>} title="Mode nuit" description={nightLight.mode === 'schedule' ? (night ? 'Programmé · en cours' : 'Programmé') : nightOn ? 'Activé' : 'Désactivé'}
      toggle={() => void run(() => api().SetNightLight({...nightLight, mode: nextNight[nightLight.mode]}))}/>,
  ].filter(item => !!item);
  // The islet with no network at all, by its switch or kept from the cable
  // and from the Wi-Fi: its network is not shown. Kept from the way the
  // computer goes through now, it has no network either, as its bar says.
  const noWired = !!islet && !!state.vpn?.noWired?.includes(islet.id);
  const noWifi = !!islet && !!state.vpn?.noWifi?.includes(islet.id);
  const medium = state.vpn?.medium;
  const noNetwork = !!islet && (!networkEnabled || noWired && noWifi);
  const offNow = noNetwork || medium === 'wired' && noWired || medium === 'wifi' && noWifi;
  // What the islet may not use of what the computer has and has on: a grey
  // tile each, after what it has. What the computer has off says so below,
  // by its own switch, not by the islet. One « Pas de réseau » rather than
  // the Wi-Fi and the cable both, one « Pas de périphériques » rather than
  // the USB and the Bluetooth both.
  const peripherals = islet ? state.environmentPeripherals[islet.id] : undefined;
  const computerOnline = !!wifi || wired;
  const wifiOn = state.wifiRadio.present && state.wifiRadio.enabled;
  const noUSB = state.deviceAccess.usbEnabled && peripherals?.usb === false;
  const noBluetooth = state.bluetooth.present && state.bluetooth.enabled && peripherals?.bluetooth === false;
  const missing = !islet ? [] : [
    noNetwork && computerOnline && <MissingTile key="no-network" icon={<GlobeOff/>} name="Réseau" title="Pas de réseau"/>,
    !noNetwork && noWifi && wifiOn && <MissingTile key="no-wifi" icon={<WifiOff/>} name="Wi-Fi" title="Pas de Wi-Fi"/>,
    !noNetwork && noWired && cableOn && <MissingTile key="no-cable" icon={<Unplug/>} name="Câble" title="Pas de câble"/>,
    state.deviceAccess.speakersEnabled && !sound.output && <MissingTile key="no-sound" icon={<VolumeOff/>} name="Son" title="Pas de son"/>,
    state.deviceAccess.microphoneEnabled && !sound.input && <MissingTile key="no-microphone" icon={<MicOff/>} name="Micro" title="Pas de micro"/>,
    state.deviceAccess.usbEnabled && cameras.length > 0 && state.deviceAccess.cameraEnabled && !camera
      && <MissingTile key="no-camera" icon={<CameraOff/>} name="Caméra" title="Pas de caméra"/>,
    noUSB && noBluetooth && <MissingTile key="no-devices" icon={<Cable/>} name="Périphériques" title="Pas de périphériques"/>,
    noUSB && !noBluetooth && <MissingTile key="no-usb" icon={<Usb/>} name="USB" title="Pas d’USB"/>,
    noBluetooth && !noUSB && <MissingTile key="no-bluetooth" icon={<BluetoothOff/>} name="Bluetooth" title="Pas de Bluetooth"/>,
  ].filter(Boolean);
  const color = islet?.color;
  const network = <ViewTile key="connection" target="connection" title="Réseau" description={reach} color={color}
      alert={shieldState === 'warning' || shieldState === 'failed' ? shieldState : undefined}
      icon={shieldState && shieldState !== 'off' ? <TunnelShield state={shieldState}/> : <Globe/>}/>;
  // What the islet receives, only what it may have: its network, its
  // camera, its devices. Then what sets the computer for every islet.
  const isletViews = !islet ? [] : [
    !offNow && network,
    camera && <ViewTile key="camera" target="camera" color={color} icon={cameras.length ? <Camera/> : <CameraOff/>} title="Caméra" description={cameraWords}/>,
    // Its devices, USB and Bluetooth, hidden when it may have none of
    // either, as the camera.
    (state.deviceAccess.usbEnabled && (state.environmentPeripherals[islet.id]?.usb ?? true) || (state.environmentPeripherals[islet.id]?.bluetooth ?? true))
      && <ViewTile key="devices" target="usb" color={color} icon={<Cable/>} title="Périphériques" description={devicesWords}/>,
  ].filter(Boolean);
  // The mark of the title of the computer: that of Osixia Atoll, on a small
  // square, the title of the whole view. The title opens the settings, as
  // the name of the islet opens its page.
  const computerMark = <span className="flex size-6 shrink-0 items-center justify-center rounded-md bg-primary text-primary-foreground"><OsixiaAtollLogo className="size-3.5"/></span>;
  const computerTitle = <Button variant="ghost" size="sm" className="-ml-1.5 min-w-0 gap-2 px-1.5 text-base font-semibold" onClick={() => void api().Expand('settings')}>
    {computerMark}<span className="truncate">Cet ordinateur</span>
  </Button>;
  // The computer: the sound and the microphone, a row each, as in the pages;
  // two large tiles a row, an odd last one over the whole width; then the
  // small switches in one row, a quarter of it each, however many there are.
  const computer = <>
    <SettingsGroup aria-label="Son et micro">
      <SettingsRow className="flex-col items-stretch gap-1 px-2.5 py-1.5"><AudioRow kind="output" state={state} busy={busy} run={run} onEditing={onEditing}/></SettingsRow>
      <SettingsRow className="flex-col items-stretch gap-1 px-2.5 py-1.5"><AudioRow kind="input" state={state} busy={busy} run={run} onEditing={onEditing}/></SettingsRow>
    </SettingsGroup>
    <div className="grid grid-cols-2 gap-2 [&>:last-child:nth-child(odd)]:col-span-2">{toggles.filter(Boolean)}</div>
    <div className="grid grid-cols-4 gap-2">{switches}</div>
  </>;
  // Locking at once, as from the menu of the person.
  const lock = <Hint label="Verrouiller"><Button variant="ghost" size="icon-sm" aria-label="Verrouiller" disabled={busy} onClick={() => void run(() => api().Lock())}><Lock/></Button></Hint>;
  const power = <Hint label="Éteindre"><Button variant="ghost" size="icon-sm" aria-label="Éteindre" onClick={() => void api().OpenMini('shutdown')}><Power/></Button></Hint>;
  // The compact À propos: whether things go well, whom to call, what they
  // ask; the frequent questions in its page.
  const help = <Hint label="À propos"><Button variant="ghost" size="icon-sm" aria-label="À propos" onClick={() => void api().OpenMini('about')}><Info/></Button></Hint>;
  const last = <>{help}{lock}{power}</>;
  // The computer always holds the title, locking and turning off at the same
  // place, islet on the screen or not: turning off the computer is not
  // turning off the islet. Turning off asks as the power key does, its
  // compact view offering locking and leaving the session too.
  if (!islet) return <MiniView label="Centre de contrôle" title={computerTitle} last={last}>{computer}</MiniView>;
  // The settings of the computer first, under its title; then the islet of
  // the screen, titled as the computer: its icon on a
  // small square of its colour, its name, which opens its page; then what
  // it receives, in its colour, and what it may not use.
  const parts = [...isletViews, ...missing];
  const perBar = Math.ceil(parts.length / Math.ceil(parts.length / 4));
  const bars = Array.from({length: Math.ceil(parts.length / perBar)}, (_, i) => parts.slice(i * perBar, (i + 1) * perBar));
  return <MiniView label="Centre de contrôle" title={computerTitle} last={last}>
    {computer}
    <section className="grid gap-2.5" aria-label={islet.name}>
      <h2 className="flex min-h-8 min-w-0 items-center">
        <Button variant="ghost" size="sm" className="-ml-1.5 min-w-0 gap-2 px-1.5 text-base font-semibold" aria-label={`${islet.name} : détails de l’îlot`} onClick={() => void api().Expand(islet.id as Panel)}>
          <span className="flex size-6 shrink-0 items-center justify-center rounded-md" style={{backgroundColor: islet.color}}><EnvironmentIcon environment={{...islet, color: onColor(islet.color)}} className="size-3.5"/></span>
          <span className="truncate">{islet.name}</span>
        </Button>
      </h2>
      {/* What it receives and what it may not use, in shared bars of four
          parts at most, shared out evenly (five: three and two), a thin line
          between two parts. */}
      {bars.map((parts, i) => <div key={i} className="grid overflow-hidden rounded-xl bg-foreground/[0.07] [&>*]:relative [&>*:not(:first-child)]:before:absolute [&>*:not(:first-child)]:before:inset-y-2.5 [&>*:not(:first-child)]:before:left-0 [&>*:not(:first-child)]:before:w-px [&>*:not(:first-child)]:before:bg-border"
        style={{gridTemplateColumns: `repeat(${parts.length}, minmax(0, 1fr))`}}>{parts}</div>)}
    </section>
  </MiniView>;
}
