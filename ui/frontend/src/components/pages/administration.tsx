import { useEffect, useId, useState } from 'react';
import { PersonStanding, Ban, BatteryWarning, Clock, Image, Keyboard, LifeBuoy, MemoryStick, RefreshCw, ScrollText, Unplug, Usb } from 'lucide-react';
import { api, voiceSpeedLimits, type BatteryRule, type ComputerLimit, type HardwareKind, type Panel, type State, type UpdateRule, type USBFile } from '@/bridge';
import { StartLock } from '@/components/admin-rules';
import { lockedForAll, type SettingKey } from '@/lib/organization';
import { SliderRow } from '@/components/keyboard-card';
import { AdminCodeSection, useReserved } from '@/components/admin';
import { CodeShown } from '@/components/code-shown';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import type { PageTab } from '@/components/page-tabs';
import { PersonsSection } from '@/components/persons';
import { PolicyCatalogsSection } from '@/components/policy-catalogs';
import { ExportSection, ImportSection } from '@/components/policy-transfer';
import { OrganizationFileSection } from '@/components/organization-file';
import { ComputerNameSection, InventoryNumberSection, OrganizationSection, SaveLine } from '@/components/pages/appearance';
import { daysLabel } from '@/components/pages/updates';
import { RestartButton, ReturnButton } from '@/components/restart-update';
import { EraseComputerSection } from '@/components/erase-computer';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { USBFileChooser } from '@/components/usb-file-chooser';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// The description of a setting the MDM locks for everyone, said so: its
// control greyed, the administrator mode included (ARCHITECTURE.md 8.2).
const lockedDescription = (state: State, key: SettingKey, description?: string) =>
  lockedForAll(state, key) ? `${description ? `${description} ` : ''}Réglé par votre organisation.` : description;

// The tabs of the administration, each its own panel, after those of the
// advanced settings while the administrator mode is open: the most used
// first, the persons, then the computer; what is set once after.
export const administrationTabs: PageTab[] = [
  {panel: 'persons', label: 'Personnes'},
  {panel: 'computer', label: 'Ordinateur'},
  {panel: 'organization', label: 'Organisation'},
  {panel: 'transfer', label: 'Importer et exporter'},
  {panel: 'administration', label: 'Code administrateur'},
];

// What belongs to the organisation and to this computer, never to one
// person, and that only the administrator changes (ARCHITECTURE.md 2.1 and
// 8.1); the persons, their import and export, and the code administrator
// beside. Two columns, each stacking its sections. The content of its tab
// in the advanced settings, which draw the tabs.
export function AdministrationTab({panel, state, busy, run}: {
  panel: Panel; state: State; busy: boolean; run: Run;
}) {
  const columns = (left: React.ReactNode, right: React.ReactNode) => <div className="grid items-start gap-x-6 gap-y-8 lg:grid-cols-2">
    <div className="grid min-w-0 content-start gap-8">{left}</div>
    <div className="grid min-w-0 content-start gap-8">{right}</div>
  </div>;
  return <>
    {panel === 'organization' && columns(<>
      <OrganizationSection state={state} busy={busy} run={run}/>
      <OrganizationBackgroundSection state={state} busy={busy} run={run}/>
    </>,
      <>
        <SupportSection state={state} busy={busy} run={run}/>
        <OrganizationFileSection state={state} busy={busy} run={run}/>
      </>)}
    {panel === 'computer' && columns(<>
      <ComputerNameSection state={state} busy={busy} run={run}/>
      <InventoryNumberSection state={state} busy={busy} run={run}/>
      <SettingsSection icon={<Clock/>} title="Durées">
        <LimitRow state={state} busy={busy} run={run} name="adminMinutes" title="Mode administrateur"
          description="Après la saisie du code administrateur. Réduire cette durée peut fermer le mode en cours."/>
      </SettingsSection>
      <StartAccessibilitySection state={state} busy={busy} run={run}/>
    </>, <>
      <UpdateDelaysSection state={state} busy={busy} run={run}/>
      <BatterySection state={state} busy={busy} run={run}/>
      <MemorySection state={state} busy={busy} run={run}/>
      <JournalSection state={state} busy={busy} run={run}/>
      <EraseComputerSection state={state} busy={busy}/>
    </>)}
    {panel === 'persons' && <div className="grid max-w-3xl gap-8">
      <PersonsSection state={state} busy={busy} run={run}/>
      <PolicyCatalogsSection state={state} busy={busy} run={run}/>
    </div>}
    {/* Importing first: it is what a computer being prepared looks for. */}
    {panel === 'transfer' && columns(<ImportSection state={state} busy={busy} run={run}/>, <ExportSection state={state} busy={busy} run={run}/>)}
    {panel === 'administration' && <div className="grid max-w-3xl gap-8">
      <AdminCodeSection state={state} busy={busy} run={run}/>
    </div>}
  </>;
}

// Whom the person calls for help, shown by the page À propos and on the
// start screen; one way at least, or none.
function SupportSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const given = state.organization?.support ?? {};
  const [support, setSupport] = useState({name: given.name ?? '', hours: given.hours ?? '', phone: given.phone ?? '', email: given.email ?? ''});
  const [saved, setSaved] = useState(false);
  const changed = (['name', 'hours', 'phone', 'email'] as const).some(k => support[k].trim() !== (given[k] ?? ''));
  const field = (key: keyof typeof support, label: string, type = 'text') => <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
    <Label htmlFor={`support-${key}`}>{label}</Label>
    <Input id={`support-${key}`} type={type} value={support[key]} disabled={busy || !state.organizationEditable || lockedForAll(state, 'support')}
      onChange={event => { setSupport({...support, [key]: event.target.value}); setSaved(false); }}/>
  </SettingsRow>;
  return <form onSubmit={event => {
    event.preventDefault();
    if (busy || !changed) return;
    setSaved(false);
    void run(async () => {
      await api().SetOrganizationSupport(support.name, support.hours, support.phone, support.email);
      setSaved(true);
    });
  }}>
    <SettingsSection bare icon={<LifeBuoy/>} title="Assistance" description={lockedDescription(state, 'support', 'Qui appeler en cas de problème, montré dans « À propos » et sur l’écran de démarrage. Un moyen au moins.')}>
      <div className="grid gap-3">
        <div className="overflow-hidden rounded-2xl bg-foreground/[0.045]">
          {field('name', 'Nom (facultatif)')}
          {field('hours', 'Horaires (facultatif)')}
          {field('phone', 'Téléphone (facultatif)', 'tel')}
          {field('email', 'Adresse e-mail (facultatif)', 'email')}
        </div>
        <SaveLine disabled={busy || !changed} saved={saved && !changed}/>
      </div>
    </SettingsSection>
  </form>;
}

// The Bluetooth keyboards and mice let in before a session opens, to type
// one's secret at the start (ARCHITECTURE.md 2.1). In Protection, the
// administrator mode open.
export function BeforeOpeningSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  return <SettingsSection icon={<Keyboard/>} title="Avant l’ouverture d’une session"
    description={lockedDescription(state, 'bluetoothBeforeOpening', 'Pour taper son code de déverrouillage au démarrage, avec un clavier déjà utilisé sur cet ordinateur.')}>
    <SettingsRow title="Claviers et souris Bluetooth" htmlFor="before-bluetooth" whole description="La radio reste allumée tant que l’écran de démarrage est affiché.">
      <Switch id="before-bluetooth" checked={state.bluetoothBeforeOpening ?? true} disabled={busy || lockedForAll(state, 'bluetoothBeforeOpening')} onCheckedChange={on => void run(() => api().SetBluetoothBeforeOpening(on))}/>
    </SettingsRow>
  </SettingsSection>;
}

// The accessibility of the start screen, before a person is chosen
// (ARCHITECTURE.md 10.8): the same settings as its own « Accessibilité »,
// each imposed by its lock; and whether it plays its sound when ready. A
// person who never chose hers starts with them.
function StartAccessibilitySection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const now = state.startAccessibility;
  // The slider moves freely; its value is applied when it is released.
  const [speed, setSpeed] = useState(now?.voiceSpeed ?? 100);
  useEffect(() => { if (now) setSpeed(now.voiceSpeed); }, [now?.voiceSpeed]);
  if (!now) return null;
  const set = (change: Partial<{screenReader: boolean; voiceSpeed: number; highContrast: boolean}>) => {
    const next = {screenReader: now.screenReader, voiceSpeed: now.voiceSpeed, highContrast: now.highContrast, ...change};
    void run(() => api().SetStartAccessibility(next.screenReader, next.voiceSpeed, next.highContrast));
  };
  return <SettingsSection icon={<PersonStanding/>} title="Écran de démarrage"
    description="Au premier démarrage et sur l’écran de connexion, avant qu’une personne soit choisie. Une personne qui n’a pas encore fait ses propres choix part de ceux-ci.">
    <SettingsRow title="Contraste élevé" htmlFor="start-contrast" whole description="Textes et contours plus marqués, plus faciles à lire.">
      <StartLock state={state} setting="highContrast" what="le contraste élevé" imposed={now.imposed.highContrast} busy={busy} run={run}/>
      <Switch id="start-contrast" checked={now.highContrast} disabled={busy || now.imposed.highContrast} onCheckedChange={on => set({highContrast: on})}/>
    </SettingsRow>
    <SettingsRow title="Lecteur d’écran" htmlFor="start-reader" whole description="Lit à voix haute ce qui se trouve à l’écran.">
      <StartLock state={state} setting="screenReader" what="le lecteur d’écran" imposed={now.imposed.screenReader} busy={busy} run={run}/>
      <Switch id="start-reader" checked={now.screenReader} disabled={busy || now.imposed.screenReader} onCheckedChange={on => set({screenReader: on})}/>
    </SettingsRow>
    {now.screenReader && <SliderRow id="start-voice-speed" label="Vitesse de la voix" min={voiceSpeedLimits.min} max={voiceSpeedLimits.max} step={voiceSpeedLimits.step}
      value={speed} valueText={value => `${value} pour cent`} disabled={now.imposed.voiceSpeed} ends={['Lente', 'Rapide']} onChange={setSpeed} onCommit={value => set({voiceSpeed: value})}
      lock={<StartLock state={state} setting="voiceSpeed" what="cette vitesse" imposed={now.imposed.voiceSpeed} busy={busy} run={run}/>}/>}
    <SettingsRow title="Son au démarrage" htmlFor="start-sound" whole description={lockedDescription(state, 'startSound', 'Joue un son quand l’écran de démarrage est prêt.')}>
      <Switch id="start-sound" checked={now.sound} disabled={busy || lockedForAll(state, 'startSound')} onCheckedChange={on => void run(() => api().SetStartSound(on))}/>
    </SettingsRow>
    {state.startOff && <SettingsRow title="Extinction automatique" htmlFor="start-off" description={lockedDescription(state, 'startScreenOff', 'Sans personne sur l’écran de démarrage pendant ce délai, l’ordinateur s’éteint, une minute après avoir prévenu.')}>
      <Select value={String(state.startOff.minutes)} disabled={busy || lockedForAll(state, 'startScreenOff')} onValueChange={value => void run(() => api().SetComputerStartOff(Number(value)))}>
        <SelectTrigger id="start-off" className="w-36"><SelectValue/></SelectTrigger>
        <SelectContent>{state.startOff.choices.map(m => <SelectItem key={m} value={String(m)}>{m < 60 ? `${m} min` : `${m / 60} h`}</SelectItem>)}</SelectContent>
      </Select>
    </SettingsRow>}
  </SettingsSection>;
}

function LimitRow({state, busy, run, name, title, description}: {
  state: State; busy: boolean; run: Run; name: ComputerLimit; title: string; description: string;
}) {
  const limit = state.computerLimits?.[name];
  if (!limit) return null;
  const unit = name === 'updateDownloadMiB' ? 'Mio/s' : 'min';
  return <SettingsRow title={title} htmlFor={name} description={lockedDescription(state, name, description)}>
    <Select value={String(limit.value)} disabled={busy || lockedForAll(state, name)} onValueChange={value => void run(() => api().SetComputerLimit(name, Number(value)))}>
      <SelectTrigger id={name} className="w-36"><SelectValue/></SelectTrigger>
      <SelectContent>{limit.choices.map(value => <SelectItem key={value} value={String(value)}>{name === 'updateDownloadMiB' && value === 0 ? 'Sans limite' : `${value} ${unit}`}</SelectItem>)}</SelectContent>
    </Select>
  </SettingsRow>;
}

const updateRuleKeys: Record<UpdateRule, SettingKey> = {checkHours: 'updateCheckHours', bootMinutes: 'updateBootMinutes', downloadDeferral: 'updateDownloadDeferral', maxAge: 'updateMaxAge', installDays: 'updateInstallDays'};

// The rules of the updates of the islets of this computer, the same for
// every person: when to search, and their delays (ARCHITECTURE.md 13.3).
export function UpdateDelaysSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const rules = state.updateRules;
  if (!rules) return null;
  const row = (rule: UpdateRule, title: string, description: string, choices: number[], label: (value: number) => string) => <SettingsRow title={title} htmlFor={`delay-${rule}`} description={lockedDescription(state, updateRuleKeys[rule], description)}>
    <Select value={String(rules[rule])} disabled={busy || lockedForAll(state, updateRuleKeys[rule])} onValueChange={value => void run(() => api().SetComputerUpdateRule(rule, Number(value)))}>
      <SelectTrigger id={`delay-${rule}`} className="w-36"><SelectValue/></SelectTrigger>
      <SelectContent>{choices.map(d => <SelectItem key={d} value={String(d)}>{label(d)}</SelectItem>)}</SelectContent>
    </Select>
  </SettingsRow>;
  return <SettingsSection icon={<RefreshCw/>} title="Mises à jour" description="Ces règles s’appliquent à toutes les personnes qui utilisent cet ordinateur.">
    {row('checkHours', 'Rechercher les mises à jour', state.systemUpdate ? 'Pour Osixia Atoll et les îlots.' : 'Pour les îlots de cet ordinateur.', rules.checkHoursChoices ?? [], value => value === 1 ? 'Toutes les heures' : `Toutes les ${value} h`)}
    {rules.bootMinutesChoices && row('bootMinutes', 'Retour à la version précédente',
      'Si cet ordinateur ne démarre pas après une mise à jour, il revient à la version précédente après ce délai.',
      rules.bootMinutesChoices, value => `${value} minutes`)}
    <LimitRow state={state} busy={busy} run={run} name="updateDownloadMiB" title="Vitesse des téléchargements automatiques"
      description={state.systemUpdate
        ? 'Chaque téléchargement automatique du système ou d’un îlot dispose de cette vitesse. Les téléchargements en cours gardent leur réglage.'
        : 'Maximum par fichier pour les îlots ajoutés ou mis à jour automatiquement. Le changement s’applique au prochain fichier.'}/>
    <LimitRow state={state} busy={busy} run={run} name="updateNoticeMinutes" title="Prévenir avant le téléchargement"
      description="Temps laissé pour reporter les mises à jour des îlots, quand le report est autorisé."/>
    {row('downloadDeferral', 'Reporter le téléchargement', 'Utile sur une connexion lente ou payante.', rules.deferralChoices, daysLabel)}
    {row('maxAge', 'Au plus tard', state.systemUpdate ? 'Passé ce délai depuis la dernière mise à jour réussie d’Osixia Atoll, vous ne pouvez plus reporter la suivante.' : 'Après ce délai, les mises à jour disponibles se téléchargent automatiquement.', rules.maxAgeChoices, daysLabel)}
    {rules.installDaysChoices && row('installDays', 'Obliger à redémarrer',
      'Une fois une mise à jour d’Osixia Atoll prête, passé ce délai, aucun îlot ne s’ouvre tant que cet ordinateur n’a pas redémarré. Les îlots ouverts le restent.',
      rules.installDaysChoices, value => value === 0 ? 'Jamais' : `Après ${daysLabel(value)}`)}
    {state.systemUpdate && <SettingsRow title="Autoriser à annuler une mise à jour" htmlFor="system-return" whole
      description={lockedDescription(state, 'updateReturn', 'Pour revenir à la version précédente d’Osixia Atoll si la nouvelle pose un problème.')}>
      <Switch id="system-return" checked={!!state.systemUpdate.returnAllowed} disabled={busy || lockedForAll(state, 'updateReturn')}
        onCheckedChange={next => void run(() => api().SetSystemReturn(next))}/>
    </SettingsRow>}
    <SystemReturnRows state={state} busy={busy} run={run}/>
  </SettingsSection>;
}

// Goes back to the version of the system before, gives that up before the
// restart, or installs again the version left aside, which does not come
// back by itself (ARCHITECTURE.md 13.3, « Version laissée de côté »).
function SystemReturnRows({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const system = state.systemUpdate;
  if (!system || system.downloading) return null;
  if (system.returning) return <SettingsRow role="status" title="Retour à la version précédente" description={`Osixia Atoll revient à la version ${system.returning} au prochain démarrage.`}>
    <div className="flex flex-wrap gap-2">
      <Button variant="ghost" disabled={busy} onClick={() => void run(() => api().CancelSystemReturn())}>Annuler</Button>
      <RestartButton state={state} busy={busy} run={run}/>
    </div>
  </SettingsRow>;
  const disabled = busy || !!system.checking || !!system.writing;
  const aside = system.version || system.prepared ? undefined : system.failed && !system.returnFailed ? system.failed : system.left;
  return <>
    {system.previous && system.returnAllowed && <SettingsRow title={`Version précédente d’Osixia Atoll, ${system.previous}`}
      description="Si la dernière mise à jour pose un problème. Elle ne se réinstallera pas toute seule ; la suivante s’installera normalement.">
      <ReturnButton version={system.previous} state={state} busy={disabled} run={run}/>
    </SettingsRow>}
    {aside && <SettingsRow title={`Version laissée de côté, ${aside}`}
      description={aside === system.failed ? 'Cet ordinateur n’a pas pu démarrer avec elle. Elle ne se réinstalle pas toute seule.' : 'Elle ne se réinstalle pas toute seule.'}>
      <Button disabled={disabled} onClick={() => void run(() => api().InstallLeftSystem())}>Installer</Button>
    </SettingsRow>}
  </>;
}

// The thresholds of the battery of this computer, the same for every
// person (ARCHITECTURE.md 10.3): the warning, then the emergency shutdown,
// always under it; only where there is a battery or a UPS.
function BatterySection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const rules = state.batteryRules;
  if (!rules || !state.power.battery) return null;
  const row = (rule: BatteryRule, title: string, description: string, value: number, choices: number[]) => <SettingsRow title={title} htmlFor={`battery-${rule}`} description={lockedDescription(state, rule, description)}>
    <Select value={String(value)} disabled={busy || lockedForAll(state, rule)} onValueChange={next => void run(() => api().SetComputerBatteryRule(rule, Number(next)))}>
      <SelectTrigger id={`battery-${rule}`} className="w-36"><SelectValue/></SelectTrigger>
      <SelectContent>{choices.map(d => <SelectItem key={d} value={String(d)}>{d} %</SelectItem>)}</SelectContent>
    </Select>
  </SettingsRow>;
  return <SettingsSection icon={<BatteryWarning/>} title="Batterie" description="Ces règles s’appliquent à toutes les personnes qui utilisent cet ordinateur.">
    {row('batteryWarning', 'Batterie faible', 'À cette charge, une fenêtre demande une fois de brancher l’ordinateur.', rules.warning, rules.warningChoices.filter(d => d > rules.shutdown))}
    {row('batteryShutdown', 'Extinction automatique', 'À cette charge, l’ordinateur ferme les îlots et s’éteint, une minute après avoir prévenu.', rules.shutdown, rules.shutdownChoices.filter(d => d < rules.warning))}
  </SettingsSection>;
}

// The memory kept for this computer, never given to the islets
// (ARCHITECTURE.md 11.1.1): osixia-atoll-agent refuses to open an islet that would
// take it.
function MemorySection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const reserve = state.memoryReserve;
  if (!reserve) return null;
  return <SettingsSection icon={<MemoryStick/>} title="Mémoire" description="Ces règles s’appliquent à toutes les personnes qui utilisent cet ordinateur.">
    <SettingsRow title="Mémoire gardée pour cet ordinateur" htmlFor="memory-reserve" description={lockedDescription(state, 'memoryReserve', 'Pour qu’il reste fluide ; le reste va aux îlots.')}>
      <Select value={String(reserve.gib)} disabled={busy || lockedForAll(state, 'memoryReserve')} onValueChange={value => void run(() => api().SetComputerMemoryReserve(Number(value)))}>
        <SelectTrigger id="memory-reserve" className="w-36"><SelectValue/></SelectTrigger>
        <SelectContent>{reserve.choices.map(g => <SelectItem key={g} value={String(g)}>{g} Go</SelectItem>)}</SelectContent>
      </Select>
    </SettingsRow>
  </SettingsSection>;
}

// The hardware this computer no longer uses, on our ISO only
// (ARCHITECTURE.md 10, « Modules Linux »): osixia-atoll-agent forbids the
// drivers of each kind checked. A kind whose driver is still loaded says
// to restart, read when the list shows or changes, never polled.
const hardwareLabels: Record<HardwareKind, string> = {
  nfc: 'Paiement sans contact (NFC)', firewire: 'Port FireWire', modem: 'Modem 4G/5G intégré', sdCard: 'Lecteur de cartes mémoire (SD)',
};

export function HardwareOffSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const kinds = state.hardwareOff;
  const [loaded, setLoaded] = useState<HardwareKind[]>([]);
  const key = kinds?.join(' ');
  useEffect(() => {
    if (key === undefined) return;
    let live = true;
    void api().HardwareOffLoaded().then(l => { if (live) setLoaded(l ?? []); });
    return () => { live = false; };
  }, [key]);
  if (!kinds) return null;
  const locked = lockedForAll(state, 'hardwareOff');
  return <SettingsSection icon={<Unplug/>} title="Matériel à couper"
    description={lockedDescription(state, 'hardwareOff', 'Cet ordinateur ne s’en sert plus. Le lecteur de cartes mémoire de certains ordinateurs ne peut pas être coupé.')}>
    <SettingsRow className="items-start py-3.5">
      <div className="grid gap-2">
        {(Object.keys(hardwareLabels) as HardwareKind[]).map(kind => {
          const off = kinds.includes(kind);
          return <div key={kind} className="flex items-center gap-2">
            <Checkbox id={`hardware-${kind}`} checked={off} disabled={busy || locked} onCheckedChange={on => void run(() => api().SetHardwareOff(kind, on === true))}/>
            <Label htmlFor={`hardware-${kind}`}>{hardwareLabels[kind]}{off && loaded.includes(kind) && ' · encore utilisé, redémarrez l’ordinateur'}</Label>
          </div>;
        })}
      </div>
    </SettingsRow>
  </SettingsSection>;
}

// The kernel modules forbidden on this computer, on our ISO only
// (ARCHITECTURE.md 10, « Modules Linux »): osixia-atoll-agent writes them for
// modprobe. Those still loaded, or part of the system, are read when the
// list shows or changes, never polled. In Protection, the administrator mode
// open.
export function BlockedModulesSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const names = state.blockedModules;
  const [name, setName] = useState('');
  const [escaped, setEscaped] = useState<{loaded: string[]; inside: string[]; needed: string[]}>({loaded: [], inside: [], needed: []});
  const key = names?.join(' ');
  useEffect(() => {
    if (key === undefined) return;
    let live = true;
    void api().BlockedModulesState().then(s => { if (live) setEscaped({loaded: s.loaded ?? [], inside: s.inside ?? [], needed: s.needed ?? []}); });
    return () => { live = false; };
  }, [key]);
  if (!names) return null;
  const add = () => run(async () => { await api().AddBlockedModule(name); setName(''); });
  const locked = lockedForAll(state, 'blockedModules');
  return <SettingsSection icon={<Ban/>} title="Modules interdits" description="Des parties du système que cet ordinateur ne charge jamais, désignées par leur nom, par exemple usb_storage pour les clés USB.">
    {names.map(n => <SettingsRow key={n} title={<span className="font-mono">{n}</span>}
      description={escaped.needed.includes(n) ? 'Osixia Atoll a besoin de ce module.' : escaped.inside.includes(n) ? 'Fait partie du système : ne peut pas être interdit.' : escaped.loaded.includes(n) ? 'Encore utilisé : redémarrez l’ordinateur.' : undefined}>
      <Button variant="outline" size="sm" disabled={busy || locked} aria-label={`Ne plus interdire ${n}`} onClick={() => void run(() => api().RemoveBlockedModule(n))}>Retirer</Button>
    </SettingsRow>)}
    <SettingsRow title="Interdire un module" htmlFor="blocked-module" description={lockedDescription(state, 'blockedModules')}>
      <form className="flex gap-2" onSubmit={event => { event.preventDefault(); if (name.trim()) void add(); }}>
        <Input id="blocked-module" className="w-44 font-mono" value={name} maxLength={64} spellCheck={false} autoCapitalize="none" autoComplete="off"
          placeholder="usb_storage" disabled={busy || locked} onChange={event => setName(event.target.value)}/>
        <Button type="submit" size="sm" disabled={busy || locked || !name.trim()}>Interdire</Button>
      </form>
    </SettingsRow>
  </SettingsSection>;
}

// The journal of this computer, on our ISO only (ARCHITECTURE.md 13.2): how
// long it keeps an entry, and the secure journal (« Journal sécurisé »),
// osixia-atoll-agent sealing the journal and, for an organisation that
// manages the computer, keeping a copy for it.
export function JournalSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const [journalKey, setJournalKey] = useState('');
  // Turned on here: its key shows as soon as osixia-atoll-agent has made it,
  // a moment later. Otherwise (an import, a restart before), when asked.
  const [asked, setAsked] = useState(false);
  const show = () => { setAsked(false); void run(async () => setJournalKey(await api().TakeJournalKey())); };
  useEffect(() => { if (asked && state.journalKeyWaiting && !busy) show(); }, [asked, state.journalKeyWaiting, busy]);
  if (state.secureJournal === undefined || state.secureJournal === null) return null;
  const retention = state.journalRetention;
  return <SettingsSection icon={<ScrollText/>} title="Journal">
    {retention && <SettingsRow title="Durée de conservation" htmlFor="journal-retention"
      description={lockedDescription(state, 'journalRetention', 'Ce que cet ordinateur a noté de son fonctionnement s’efface après cette durée.')}>
      <Select value={String(retention.days)} disabled={busy || lockedForAll(state, 'journalRetention')} onValueChange={value => void run(() => api().SetJournalRetention(Number(value)))}>
        <SelectTrigger id="journal-retention" className="w-36"><SelectValue/></SelectTrigger>
        <SelectContent>{retention.choices.map(days => <SelectItem key={days} value={String(days)}>{retentionWords(days)}</SelectItem>)}</SelectContent>
      </Select>
    </SettingsRow>}
    <SettingsRow title="Sceller le journal de cet ordinateur" htmlFor="secure-journal" whole
      description={lockedDescription(state, 'secureJournal', 'Une modification du journal se voit. Si une organisation gère cet ordinateur, elle en reçoit une copie.')}>
      <Switch id="secure-journal" checked={state.secureJournal} disabled={busy || lockedForAll(state, 'secureJournal')}
        onCheckedChange={next => { setAsked(next); void run(() => api().SetSecureJournal(next)); }}/>
    </SettingsRow>
    {state.journalKeyWaiting && <SettingsRow title="Clé de vérification du journal" description="Elle sert à vérifier que le journal n’a pas été modifié. Elle ne s’affiche qu’une fois.">
      <Button size="sm" disabled={busy} onClick={show}>Afficher la clé</Button>
    </SettingsRow>}
    <JournalKeyDialog code={journalKey} onClose={() => setJournalKey('')}/>
  </SettingsSection>;
}

// The verification key of the secure journal, shown once, noted as a
// recovery code: never closed by a click beside it.
function JournalKeyDialog({code, onClose}: {code: string; onClose(): void}) {
  const [noted, setNoted] = useState(false);
  const id = useId();
  useEffect(() => setNoted(false), [code]);
  const stay = (event: Event) => event.preventDefault();
  return <Dialog open={!!code} onOpenChange={next => { if (!next) onClose(); }}>
    <DialogContent onInteractOutside={stay} onEscapeKeyDown={stay}>
      <DialogHeader>
        <DialogTitle>Clé de vérification du journal</DialogTitle>
        <DialogDescription>Notez cette clé : elle ne s’affichera plus. Elle sert à vérifier que le journal de cet ordinateur n’a pas été modifié.</DialogDescription>
      </DialogHeader>
      {code && <CodeShown code={code} label="Clé de vérification" exact/>}
      <div className="flex items-center gap-3">
        <Checkbox id={id} checked={noted} onCheckedChange={value => setNoted(value === true)}/>
        <Label htmlFor={id} className="font-normal">J’ai noté cette clé et je la range loin de cet ordinateur</Label>
      </div>
      <DialogFooter>
        <Button disabled={!noted} onClick={onClose}>Terminé</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// retentionWords says days in months or years, as the choices offered
// (policy.JournalRetentionChoices) are.
function retentionWords(days: number): string {
  if (days % 365 === 0) return days === 365 ? '1 an' : `${days / 365} ans`;
  return `${Math.round(days / 30)} mois`;
}

// The picture of the organisation, behind the waves and on the start
// screen, for every person who did not choose hers; each may, or not.
function OrganizationBackgroundSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const now = state.organizationBackground ?? {given: false, own: true, version: 0, mine: false};
  const [choosing, setChoosing] = useState(false);
  const [file, setFile] = useState<USBFile | null>(null);
  const [reading, setReading] = useState(false);
  const [error, setError] = useState('');
  const choose = async (chosen: USBFile | null) => {
    setFile(chosen);
    if (!chosen) return;
    setError('');
    setReading(true);
    try {
      await api().SetOrganizationBackground(chosen);
      setChoosing(false);
      setFile(null);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Impossible de lire cette image.');
    } finally {
      setReading(false);
    }
  };
  return <SettingsSection icon={<Image/>} title="Fond d’écran" description="Derrière les vagues des pages et sur l’écran de démarrage, pour chaque personne qui n’a pas choisi le sien.">
    <SettingsRow className="flex-col items-stretch gap-3 py-3.5">
      {now.given && now.version > 0 && <img src={`/osixia-atoll/organization-background.jpg?v=${now.version}`} alt="Fond d’écran de l’organisation" className="aspect-video w-full rounded-lg border object-cover"/>}
      <p className="text-sm text-muted-foreground">{lockedDescription(state, 'background', 'Image PNG ou JPEG de moins de 16 Mo, sur une clé USB.')}</p>
      {choosing
        ? <USBFileChooser kind="wallpaper" value={file} onChange={chosen => void choose(chosen)} state={state} busy={busy || reading} run={run}/>
        : <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" size="sm" disabled={busy || lockedForAll(state, 'background')} onClick={() => { setChoosing(true); setError(''); }}><Usb/>{now.given ? 'Changer de fond' : 'Choisir sur une clé USB'}</Button>
          {now.given && <Button type="button" variant="outline" size="sm" disabled={busy || lockedForAll(state, 'background')} onClick={() => void run(() => api().RemoveOrganizationBackground())}>Retirer</Button>}
        </div>}
      {reading && <p role="status" className="text-sm text-muted-foreground">Lecture de l’image…</p>}
      {choosing && !reading && <Button type="button" variant="ghost" size="sm" className="w-fit" onClick={() => { setChoosing(false); setFile(null); }}>Annuler</Button>}
    </SettingsRow>
    {error && <SettingsRow description={<span role="alert" className="text-destructive">{error}</span>}/>}
    <SettingsRow title="Chacun peut mettre le sien" htmlFor="own-backgrounds" whole description={lockedDescription(state, 'backgroundFixed', 'Dans « Mon espace ». Sinon, celui-ci est le même pour tout le monde.')}>
      <Switch id="own-backgrounds" checked={now.own} disabled={busy || lockedForAll(state, 'backgroundFixed')} onCheckedChange={on => void run(() => api().SetOwnBackgrounds(on))}/>
    </SettingsRow>
  </SettingsSection>;
}
