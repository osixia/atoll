import { useEffect, useId, useState, type ReactNode } from 'react';
import { Check, ChevronsUpDown, Clock, Cpu, FileWarning, Globe, HardDrive, HardDriveDownload, Keyboard, Languages, LockKeyholeOpen, Power, RotateCw, TriangleAlert, Usb, Wrench, type LucideIcon } from 'lucide-react';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { Spinner } from '@/components/ui/spinner';
import { SearchSelect, type SearchOption } from '@/components/search-select';
import { fadeIn, useChangeFade } from '@/components/code-kind-choice';
import { Actions, Bare, DiscHeading, Heading, StartLoading, StartPanel, StepsWindow, startCall, startWarning, useScreenMotion, type Organization, type VaultView } from '@/components/vault-page';
import { cn } from '@/lib/utils';

// The installation (ARCHITECTURE.md 6.0, « Installation depuis notre ISO »),
// in a window of osixia-atoll-ui on the ISO (InstallWindow, cmd/osixia-atoll-ui
// install.go), and in the preview, which plays it. Without an organisation file, only the
// questions that count: language and keyboard, time zone proposed from the
// language, the disk when there are several, then « Installer », which asks
// before erasing a disk that is not empty, and says before beginning when
// the computer cannot have the strongest protection, without preventing.
// With one, no question: what it does, the same warning while it goes on
// and at its end, or why it stops. osixia-atoll-install
// decides and checks everything (the disk, the erasing, the file); this
// page only shows and passes the choices on.

// empty: neither partition nor signature: the installer never reads what a
// disk holds (ARCHITECTURE.md 6.0).
export interface Disk { id: string; size: number; model: string; empty: boolean }
// The installation as osixia-atoll-install would show it. strong: TPM and
// firmware allow the strongest protection. stopped: why it cannot go on,
// and what to do, nothing written.
export interface InstallView {
  organization: Organization | null;
  disks: Disk[];
  strong: boolean;
  // The organisation file asks for a disk protected against changes, which
  // this computer does not have.
  authenticatedDiskMissing?: boolean;
  // checking: the installer checks the key and the computer; unavailable:
  // it does not answer yet; repair: an Osixia Atoll here, which no longer
  // opens, to repair or install anew.
  phase: 'checking' | 'unavailable' | 'questions' | 'repair' | 'installing' | 'done' | 'stopped';
  // repair: Secure Boot only turned off, to turn on again in the firmware;
  // done: a repair, not an installation; done: the computer restarts on
  // the installed system rather than turns off (the strongest protection).
  secureBootOff?: boolean;
  repaired?: boolean;
  restart?: boolean;
  // written: something was already written on the disk.
  stopped?: {title: string; text: ReactNode; icon?: LucideIcon; written?: boolean};
  // fileKey: another key provides the organisation file or catalogues.
  fileKey?: boolean;
  // How far the installation is, from 0 to 100; the preview plays it.
  percent?: number;
  // While the export folder of the organisation file is copied, how far,
  // from 0 to 100.
  exportPercent?: number;
  // While the disk the organisation wants protected is prepared, how far,
  // from 0 to 100, and the minutes left, 0 or none while unknown.
  protectPercent?: number;
  protectMinutes?: number;
  // The preview only: the step shown first, the ones before it reached.
  start?: number;
}

const languages = [
  {id: 'fr', name: 'Français', zone: 'Europe/Paris'},
  {id: 'en', name: 'English', zone: 'Europe/London'},
];
const languageOf = (id: string) => languages.find(l => l.id === id)!;

// The cities of the zones, in French, and their country, by its code: the
// real list will come from the system of the ISO (zone1970.tab); here, a
// few, the others by their name. byLanguage: the zones put first for a
// language.
const cities: Record<string, [string, string, string]> = {
  'Europe/Paris': ['Paris', 'France', 'FR'], 'Europe/Brussels': ['Bruxelles', 'Belgique', 'BE'], 'Europe/Zurich': ['Genève, Zurich', 'Suisse', 'CH'],
  'Europe/Luxembourg': ['Luxembourg', 'Luxembourg', 'LU'], 'Europe/Monaco': ['Monaco', 'Monaco', 'MC'], 'America/Toronto': ['Montréal, Toronto', 'Canada', 'CA'],
  'Africa/Casablanca': ['Casablanca', 'Maroc', 'MA'], 'Africa/Algiers': ['Alger', 'Algérie', 'DZ'], 'Africa/Tunis': ['Tunis', 'Tunisie', 'TN'],
  'Africa/Dakar': ['Dakar', 'Sénégal', 'SN'], 'Africa/Abidjan': ['Abidjan', 'Côte d’Ivoire', 'CI'], 'Indian/Reunion': ['Saint-Denis', 'La Réunion', 'RE'],
  'America/Martinique': ['Fort-de-France', 'Martinique', 'MQ'], 'America/Guadeloupe': ['Pointe-à-Pitre', 'Guadeloupe', 'GP'], 'Pacific/Noumea': ['Nouméa', 'Nouvelle-Calédonie', 'NC'],
  'Europe/London': ['Londres', 'Royaume-Uni', 'GB'], 'Europe/Dublin': ['Dublin', 'Irlande', 'IE'], 'America/New_York': ['New York', 'États-Unis', 'US'],
  'America/Chicago': ['Chicago', 'États-Unis', 'US'], 'America/Los_Angeles': ['Los Angeles', 'États-Unis', 'US'], 'Australia/Sydney': ['Sydney', 'Australie', 'AU'],
  'Europe/Berlin': ['Berlin', 'Allemagne', 'DE'], 'Europe/Vienna': ['Vienne', 'Autriche', 'AT'], 'Europe/Madrid': ['Madrid', 'Espagne', 'ES'],
  'America/Mexico_City': ['Mexico', 'Mexique', 'MX'], 'America/Argentina/Buenos_Aires': ['Buenos Aires', 'Argentine', 'AR'], 'America/Bogota': ['Bogota', 'Colombie', 'CO'],
  'Europe/Rome': ['Rome', 'Italie', 'IT'], 'Europe/Amsterdam': ['Amsterdam', 'Pays-Bas', 'NL'], 'Europe/Lisbon': ['Lisbonne', 'Portugal', 'PT'],
  'America/Sao_Paulo': ['São Paulo', 'Brésil', 'BR'], 'Europe/Prague': ['Prague', 'Tchéquie', 'CZ'], 'Europe/Copenhagen': ['Copenhague', 'Danemark', 'DK'],
  'Europe/Athens': ['Athènes', 'Grèce', 'GR'], 'Europe/Helsinki': ['Helsinki', 'Finlande', 'FI'], 'Europe/Budapest': ['Budapest', 'Hongrie', 'HU'],
  'Asia/Tokyo': ['Tokyo', 'Japon', 'JP'], 'Europe/Oslo': ['Oslo', 'Norvège', 'NO'], 'Europe/Warsaw': ['Varsovie', 'Pologne', 'PL'],
  'Europe/Bucharest': ['Bucarest', 'Roumanie', 'RO'], 'Europe/Moscow': ['Moscou', 'Russie', 'RU'], 'Europe/Stockholm': ['Stockholm', 'Suède', 'SE'],
  'Europe/Istanbul': ['Istanbul', 'Turquie', 'TR'], 'Europe/Kyiv': ['Kyiv', 'Ukraine', 'UA'], 'Asia/Shanghai': ['Pékin, Shanghai', 'Chine', 'CN'],
};
const byLanguage: Record<string, string[]> = {
  fr: ['Europe/Paris', 'Europe/Brussels', 'Europe/Zurich', 'Europe/Luxembourg', 'Europe/Monaco', 'America/Toronto', 'Africa/Casablanca', 'Africa/Algiers', 'Africa/Tunis', 'Africa/Dakar', 'Africa/Abidjan', 'Indian/Reunion', 'America/Martinique', 'America/Guadeloupe', 'Pacific/Noumea'],
  en: ['Europe/London', 'Europe/Dublin', 'America/New_York', 'America/Chicago', 'America/Los_Angeles', 'America/Toronto', 'Australia/Sydney'],
};
const regions: Record<string, string> = {Africa: 'Afrique', America: 'Amérique', Antarctica: 'Antarctique', Asia: 'Asie', Atlantic: 'Atlantique', Australia: 'Océanie', Europe: 'Europe', Indian: 'Océan Indien', Pacific: 'Pacifique'};
const cityOf = (zone: string) => cities[zone]?.[0] ?? zone.split('/').slice(1).join(', ').replace(/_/g, ' ');
const zoneWords = (zone: string) => cities[zone] ? `${cities[zone][0]}, ${cities[zone][1]}` : cityOf(zone);
// Every zone of the system, but those of old names (Etc, US…).
const allZones = (Intl as unknown as {supportedValuesOf(key: string): string[]}).supportedValuesOf('timeZone').filter(z => regions[z.split('/')[0]]);

// The keyboards, and the one that goes with a language in a country: the
// language alone, or in that country where it differs.
// By their XKB layout, its variant after a « + », as the installer takes them.
const keyboards: Record<string, string> = {
  fr: 'Français (AZERTY)', be: 'Belge (AZERTY)', 'ch+fr': 'Suisse romand (QWERTZ)', ca: 'Canadien français', us: 'Anglais américain (QWERTY)',
  'us+intl': 'Anglais américain international', gb: 'Anglais britannique (QWERTY)', de: 'Allemand (QWERTZ)', ch: 'Suisse alémanique (QWERTZ)', es: 'Espagnol',
  latam: 'Espagnol d’Amérique latine', it: 'Italien', pt: 'Portugais', br: 'Portugais du Brésil', ara: 'Arabe', cz: 'Tchèque', dk: 'Danois', gr: 'Grec',
  fi: 'Finnois', hu: 'Hongrois', jp: 'Japonais', no: 'Norvégien', pl: 'Polonais', ro: 'Roumain', ru: 'Russe', se: 'Suédois', tr: 'Turc', ua: 'Ukrainien', cn: 'Chinois',
};
const keyboardRules: Record<string, Record<string, string>> = {
  fr: {'': 'fr', BE: 'be', CH: 'ch+fr', LU: 'ch+fr', CA: 'ca'},
  en: {'': 'us', GB: 'gb', IE: 'gb'},
};
const keyboardFor = (language: string, zone: string) => {
  const rules = keyboardRules[language] ?? {'': 'us'};
  return rules[cities[zone]?.[2] ?? ''] ?? rules[''];
};

const size = (bytes: number) => bytes >= 1e12
  ? `${new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 1}).format(bytes / 1e12)} To`
  : `${new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 0}).format(bytes / 1e9)} Go`;

type Step = 'language' | 'region' | 'disk' | 'install';
const stepNames: Record<Step, string> = {language: 'Langue', region: 'Heure et clavier', disk: 'Disque', install: 'Installer'};
const stepIcons: Record<Step, LucideIcon> = {language: Languages, region: Globe, disk: HardDrive, install: HardDriveDownload};
// The cards of every step, the same frame; chosen, the ones of a choice
// (language, disk) light up; their icons in a gradient of the violet of the
// actions (to try, in place of the orange of Osixia).
const card = 'rounded-xl border border-foreground/18 p-4';
const pressable = 'cursor-default font-normal transition-colors hover:bg-accent/60';
const checked = 'has-[[data-state=checked]]:border-primary has-[[data-state=checked]]:bg-primary/10 has-[[data-state=checked]]:ring-2 has-[[data-state=checked]]:ring-primary/30 has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring/50';
function CardIcon({icon: Icon}: {icon: LucideIcon}) {
  return <span aria-hidden className="flex size-10 shrink-0 items-center justify-center rounded-full bg-linear-135 from-violet-400 via-primary to-indigo-700 text-white"><Icon className="size-5"/></span>;
}

// The calls of the window of the installation (cmd/osixia-atoll-ui
// install.go); none in the preview.
type Wails = {Call: {ByName(name: string, ...args: unknown[]): Promise<unknown>}; Events: {On(name: string, callback: (event: {data: unknown}) => void): () => void}};
const wails = (window as unknown as {wails?: Wails}).wails;
const installCall = <T,>(method: string, ...args: unknown[]) => wails!.Call.ByName(`main.InstallAPI.${method}`, ...args) as Promise<T>;
// What the window says, its stop by a kind, drawn here by its icon.
type LiveView = Omit<InstallView, 'stopped'> & {stopped?: {title: string; text: string; kind: string; written: boolean}};
const stopIcons: Record<string, LucideIcon> = {disk: HardDrive, key: Usb, organizationFile: FileWarning, protection: LockKeyholeOpen, hardware: Cpu};
const shownView = (v: LiveView): InstallView => ({...v, disks: v.disks ?? [],
  stopped: v.stopped && {title: v.stopped.title, text: v.stopped.text, written: v.stopped.written, icon: stopIcons[v.stopped.kind] ?? TriangleAlert}});

// The live actions: what the installer is asked, absent in the preview,
// which plays the installation.
interface Live {
  install: (c: Choices, erase: boolean) => Promise<string>;
  // true: repair; false: install anew. What refuses, in words.
  repair: (again: boolean) => Promise<string>;
  keyboard: (layout: string) => void;
  powerOff: () => void;
}
const live: Live = {
  install: (c, erase) => installCall<InstallView>('Install', c.language, c.zone, c.keyboard, c.disk, erase).then(() => '', (error: unknown) => String((error as {message?: string})?.message ?? error)),
  repair: again => installCall<InstallView>('Repair', again).then(() => '', (error: unknown) => String((error as {message?: string})?.message ?? error)),
  keyboard: layout => void installCall('SetKeyboard', layout).catch(() => undefined),
  powerOff: () => void installCall('PowerOff').catch(() => undefined),
};

// The window of the installation on the ISO: the state osixia-atoll-install
// tells, followed by its changes.
export function InstallWindow() {
  const [view, setView] = useState<InstallView | null>(null);
  useEffect(() => {
    void installCall<LiveView>('State').then(v => setView(shownView(v)));
    return wails?.Events.On('install', event => setView(shownView(event.data as LiveView)));
  }, []);
  if (!view || view.phase === 'checking' || view.phase === 'unavailable') return <StartLoading/>;
  return <InstallScreen install={view} live={live}/>;
}

// keyboardChosen: the keyboard changed by hand, no longer proposed again.
interface Choices { language: string; zone: string; keyboard: string; keyboardChosen: boolean; disk: string }

// The window of the installation, the view given by the preview.
// live: the window on the ISO, its state that of the installer; without,
// the preview, which plays it.
export function InstallScreen({install, live}: {install: InstallView; live?: Live}) {
  const [view, setView] = useState<VaultView | null>(null);
  const [played, setPlayed] = useState(install);
  useEffect(() => { void startCall<VaultView>('State').then(setView); }, []);
  // While it loads, the spinner of the start, after half a second.
  if (!view) return <StartLoading/>;
  const state = live ? install : played;
  const shown = {...view, organization: state.organization};
  // A stop, with an organisation file or without, is the same screen, as
  // the repair.
  if (state.organization || state.phase === 'stopped' || state.phase === 'repair' || state.repaired) return <Alone view={shown} setView={setView} install={state} live={live}/>;
  return <Questions view={shown} setView={setView} install={state} setInstall={setPlayed} live={live}/>;
}

// Without an organisation file: the questions, then the installation in the
// same window, its steps done.
function Questions({view, setView, install, setInstall, live}: {view: VaultView; setView: (v: VaultView) => void; install: InstallView; setInstall: (i: InstallView) => void; live?: Live}) {
  const steps: Step[] = ['language', 'region', ...(install.disks.length > 1 ? ['disk' as const] : []), 'install'];
  const first = install.phase === 'questions' ? Math.min(install.start ?? 0, steps.length - 1) : steps.length - 1;
  const [at, setAt] = useState(first);
  const [reached, setReached] = useState(first);
  const [choices, setChoices] = useState<Choices>({language: 'fr', zone: 'Europe/Paris', keyboard: 'fr', keyboardChosen: false, disk: install.disks[0]?.id ?? ''});
  // The keyboard chosen, or proposed, typed with at once, to try it.
  useEffect(() => { live?.keyboard(choices.keyboard); }, [live, choices.keyboard]);
  const step = steps[at];
  const go = (to: number) => { setAt(to); setReached(r => Math.max(r, to)); };
  const next = () => go(at + 1);
  const back = at > 0 ? () => go(at - 1) : undefined;
  const busy = install.phase !== 'questions';
  const screen = useScreenMotion(busy ? install.phase : step, steps, true);
  const disk = install.disks.find(d => d.id === choices.disk);
  const left = useOffCountdown(install.phase === 'done');
  const restart = restarts(install, live);
  return <StepsWindow view={view} setView={setView} label="Installation" steps={steps.map(s => stepNames[s])} at={at} reached={reached} busy={busy} go={go} screen={screen}
    icon={install.phase === 'done' ? Check : stepIcons[step]} below={install.phase === 'done' ? <OffCountdown left={left} restart={restart}/> : null}>
    {install.phase === 'installing' ? <Installing percent={install.percent} fileKey={install.fileKey} onDone={() => setInstall({...install, phase: 'done'})}/>
      : install.phase === 'done' ? <Done fileKey={install.fileKey} left={left} restart={restart} powerOff={live?.powerOff}/>
      : step === 'language' ? <Language choices={choices} setChoices={setChoices} next={next}/>
      : step === 'region' ? <Region choices={choices} setChoices={setChoices} back={back} next={next}/>
      : step === 'disk' ? <DiskStep disks={install.disks} choices={choices} setChoices={setChoices} back={back} next={next}/>
      : <Summary choices={choices} disk={disk} strong={install.strong} back={back} edit={s => go(steps.indexOf(s))} several={install.disks.length > 1}
        install={live ? erase => live.install(choices, erase) : async () => { setInstall({...install, phase: 'installing'}); return ''; }}/>}
  </StepsWindow>;
}

// The keyboard proposed again with the language and the time zone, until
// changed by hand.
const withKeyboard = (c: Choices): Choices => c.keyboardChosen ? c : {...c, keyboard: keyboardFor(c.language, c.zone)};

// The language proposes a time zone and keyboard for the next step.
function Language({choices, setChoices, next}: {choices: Choices; setChoices: (c: Choices) => void; next: () => void}) {
  const id = useId();
  const choose = (l: string) => setChoices(withKeyboard({...choices, language: l, zone: languageOf(l).zone}));
  const tile = cn(card, pressable, 'relative flex h-16 flex-col items-center justify-center py-0');
  return <div className="flex flex-1 flex-col">
    <Heading title="Langue">Choisissez la langue du système. L’interface d’Atoll reste en français.</Heading>
    <RadioGroup aria-label="Langues" value={choices.language} onValueChange={choose} className="mt-9 grid w-full grid-cols-2 gap-3">
      {languages.map(l => <Label key={l.id} htmlFor={`${id}-${l.id}`} className={cn(tile, checked)}>
        <span lang={l.id} className="text-lg font-semibold tracking-tight">{l.name}</span>
        <RadioGroupItem id={`${id}-${l.id}`} value={l.id} className="sr-only"/>
      </Label>)}
    </RadioGroup>
    <Actions><Button size="lg" className="px-8" onClick={next}>Continuer</Button></Actions>
  </div>;
}

// The time zone and the keyboard the language proposes, each card opening
// its list that searches, then the place to try the keyboard.
function Region({choices, setChoices, back, next}: {choices: Choices; setChoices: (c: Choices) => void; back?: () => void; next: () => void}) {
  const proposed = byLanguage[choices.language] ?? [languageOf(choices.language).zone];
  const zone = (z: string): SearchOption => ({value: z, label: cityOf(z), text: cityOf(z), hint: cities[z]?.[1] ?? regions[z.split('/')[0]], keywords: [z]});
  const keyboard = (k: string): SearchOption => ({value: k, label: keyboards[k], text: keyboards[k]});
  const proposedKeyboards = [...new Set(proposed.map(z => keyboardFor(choices.language, z)))];
  return <div className="flex flex-1 flex-col">
    <Heading title="Heure et clavier">Vérifiez l’heure et le clavier proposés pour votre langue.</Heading>
    <div className="mt-9 grid w-full gap-3">
      <SearchSelect value={choices.zone} search="Rechercher une ville ou un pays…" empty="Aucune ville ni aucun pays de ce nom."
        onValueChange={z => setChoices(withKeyboard({...choices, zone: z}))}
        groups={[{label: 'Proposés', options: proposed.map(zone)},
          {label: 'Toutes les villes', options: allZones.filter(z => !proposed.includes(z)).sort((a, b) => cityOf(a).localeCompare(cityOf(b), 'fr')).map(zone)}]}
        trigger={<Choice icon={Clock} label="Heure" value={zoneWords(choices.zone)}/>}/>
      <SearchSelect value={choices.keyboard} search="Rechercher un clavier…" empty="Aucun clavier de ce nom."
        onValueChange={k => setChoices({...choices, keyboard: k, keyboardChosen: true})}
        groups={[{label: 'Proposés', options: proposedKeyboards.map(keyboard)}, {label: 'Tous les claviers', options: Object.keys(keyboards).filter(k => !proposedKeyboards.includes(k)).map(keyboard)}]}
        trigger={<Choice icon={Keyboard} label="Clavier" value={keyboards[choices.keyboard]}/>}/>
      <Input aria-label="Essayez votre clavier" autoComplete="off" spellCheck={false} placeholder="Essayez votre clavier : quelques lettres, des accents, des chiffres…" className="h-11"/>
    </div>
    <Actions>
      {back && <Button variant="ghost" size="lg" onClick={back}>Retour</Button>}
      <Button size="lg" className="px-8" onClick={next}>Continuer</Button>
    </Actions>
  </div>;
}

// A choice shown with its name, the whole card opening its list.
function Choice({icon: Icon, label, value, ...props}: {icon: LucideIcon; label: string; value: string} & React.ComponentProps<'button'>) {
  const fade = useChangeFade(value);
  return <button type="button" {...props} aria-label={`${label} : ${value}`} className={cn(card, pressable, 'flex w-full min-w-0 items-center gap-4 text-left focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none')}>
    <CardIcon icon={Icon}/>
    <span className="grid min-w-0 flex-1 gap-0.5">
      <span className="text-sm text-muted-foreground">{label}</span>
      <span key={value} className={cn('truncate text-[15px] font-medium', fade)}>{value}</span>
    </span>
    <ChevronsUpDown aria-hidden className="size-4 shrink-0 opacity-50"/>
  </button>;
}

const diskWords = (d: Disk) => d.empty ? 'Vide' : 'Pas vide';

// The disks as cards, the whole card chosen, its size first.
function DiskStep({disks, choices, setChoices, back, next}: {disks: Disk[]; choices: Choices; setChoices: (c: Choices) => void; back?: () => void; next: () => void}) {
  const id = useId();
  return <div className="flex flex-1 flex-col">
    <Heading title="Disque">Cet ordinateur a plusieurs disques. Choisissez celui où installer Osixia Atoll.</Heading>
    <RadioGroup aria-label="Disques" value={choices.disk} onValueChange={disk => setChoices({...choices, disk})} className="mt-9 grid w-full gap-4 sm:grid-cols-2">
      {disks.map(d => <Label key={d.id} htmlFor={`${id}-${d.id}`} className={cn(card, pressable, checked, 'relative flex items-start gap-4')}>
        <CardIcon icon={HardDrive}/>
        <span className="grid min-w-0 gap-1 pr-6">
          <span className="text-2xl font-semibold tracking-tight">{size(d.size)}</span>
          <span className="text-sm text-muted-foreground">{d.model}</span>
          <span className={cn('text-sm', d.empty ? 'text-muted-foreground' : 'text-foreground')}>{diskWords(d)}</span>
        </span>
        <RadioGroupItem id={`${id}-${d.id}`} value={d.id} className="absolute top-4 right-4"/>
      </Label>)}
    </RadioGroup>
    <Actions>
      {back && <Button variant="ghost" size="lg" onClick={back}>Retour</Button>}
      <Button size="lg" className="px-8" onClick={next}>Continuer</Button>
    </Actions>
  </div>;
}

// The computer cannot have the strongest protection (ARCHITECTURE.md 2.1,
// « Chaîne renforcée »): before beginning without an organisation file;
// with one, while it is installed, then at the end, with what to do.
// diskMissing: the organisation asks for a disk protected against changes.
function WeakerProtection({done, diskMissing, className}: {done?: boolean; diskMissing?: boolean; className?: string}) {
  return <Alert className={cn(startWarning, className)}>
    <TriangleAlert/>
    <AlertTitle>Cet ordinateur ne permet pas la protection la plus forte</AlertTitle>
    <AlertDescription>
      Osixia Atoll {done ? 'est installé' : 's’installe'} quand même, et l’espace de chaque personne reste protégé par son code de déverrouillage. Le reste de l’ordinateur ne l’est pas : qui emporterait son disque pourrait le lire.{diskMissing && ' Votre organisation demande un disque protégé contre les modifications : celui-ci ne l’est pas.'} {done
        ? 'Un réglage de démarrage de l’ordinateur peut suffire à faire mieux : une fois changé, il faut effacer cet ordinateur, puis réinstaller Osixia Atoll.'
        : 'Un ordinateur plus récent, ou un réglage de son démarrage, permet de faire mieux.'}
    </AlertDescription>
  </Alert>;
}

// What will be done, then « Installer »: a disk that is not empty asks
// first, in red, what would be lost.
// install: asked of the installer, which answers why it refuses.
function Summary({choices, disk, strong, back, edit, several, install}: {choices: Choices; disk?: Disk; strong: boolean; back?: () => void; edit: (step: Step) => void; several: boolean; install: (erase: boolean) => Promise<string>}) {
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const start = (erase: boolean) => {
    setAsking(false); setBusy(true); setError('');
    void install(erase).then(refused => { setBusy(false); setError(refused); });
  };
  // Each choice in its card, « Modifier » going back to its step.
  const rows: {icon: LucideIcon; label: string; value: string; step?: Step}[] = [
    {icon: Languages, label: 'Langue', value: languageOf(choices.language).name, step: 'language'},
    {icon: Clock, label: 'Heure', value: zoneWords(choices.zone), step: 'region'},
    {icon: Keyboard, label: 'Clavier', value: keyboards[choices.keyboard], step: 'region'},
    {icon: HardDrive, label: 'Disque', value: disk ? `${size(disk.size)}, ${disk.model}` : '', step: several ? 'disk' : undefined},
  ];
  return <div className="flex flex-1 flex-col">
    <Heading title="Prêt à installer">Vérifiez vos choix. L’installation prend quelques minutes, puis l’ordinateur {strong ? 'redémarre' : 's’éteint'}.</Heading>
    <dl className="mt-9 grid w-full gap-4 sm:grid-cols-2">
      {rows.map(r => <div key={r.label} className={cn(card, 'flex items-center gap-4')}>
        <CardIcon icon={r.icon}/>
        <div className="grid min-w-0 flex-1 gap-0.5">
          <dt className="text-sm text-muted-foreground">{r.label}</dt>
          <dd className="truncate text-[15px] font-medium">{r.value}</dd>
        </div>
        {r.step && <Button variant="ghost" size="sm" onClick={() => edit(r.step!)} aria-label={`Modifier : ${r.label}`}>Modifier</Button>}
      </div>)}
    </dl>
    {disk && !disk.empty && <p className="mt-6 text-center text-[15px] text-pretty">Ce disque n’est pas vide : tout ce qu’il contient sera effacé.</p>}
    {!strong && <WeakerProtection className="mt-6"/>}
    {error && <p className="mt-6 text-center text-sm text-destructive" role="alert">{error}</p>}
    <Actions>
      {back && <Button variant="ghost" size="lg" disabled={busy} onClick={back}>Retour</Button>}
      <Button size="lg" className="px-8" disabled={busy} onClick={() => disk && !disk.empty ? setAsking(true) : start(false)}>{busy && <Spinner/>}Installer</Button>
    </Actions>
    <Dialog open={asking} onOpenChange={setAsking}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Effacer ce disque ?</DialogTitle>
          <DialogDescription>Tout ce qu’il contient sera perdu. Ce ne sera pas possible de revenir en arrière.</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <DialogClose asChild><Button variant="ghost">Annuler</Button></DialogClose>
          <Button variant="destructive" onClick={() => start(true)}>Effacer et installer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>;
}

// The installation going on, its parts said in turn, played here. With an
// organisation file, in the window without menu, its heading as at the
// start: the disc turning.
const parts = ['Préparation du disque', 'Copie du système', 'Vérification du système', 'Copie des îlots de la clé'];

// The part going on, each a quarter: those done ticked, the one going on
// turning, the others to come, side by side and joined by a line, under a
// ring that fills, its percent inside, all centred as the heading.
function InstallProgress({percent}: {percent: number}) {
  const current = Math.min(parts.length - 1, Math.floor(percent / 25));
  const r = 66, round = 2 * Math.PI * r;
  return <div className="flex flex-col items-center gap-10" role="status" aria-label={`Installation : ${percent} %, ${parts[current].toLocaleLowerCase('fr')}.`}>
    <span className="relative flex size-40 shrink-0 items-center justify-center" aria-hidden>
      <svg viewBox="0 0 160 160" className="absolute inset-0 -rotate-90">
        <circle cx="80" cy="80" r={r} fill="none" strokeWidth="10" className="stroke-muted"/>
        <circle cx="80" cy="80" r={r} fill="none" strokeWidth="10" strokeLinecap="round" className="stroke-primary motion-safe:transition-[stroke-dashoffset] motion-safe:duration-300"
          strokeDasharray={round} strokeDashoffset={round * (1 - percent / 100)}/>
      </svg>
      <span className="text-4xl font-bold tabular-nums">{percent}<span className="text-xl font-semibold text-muted-foreground"> %</span></span>
    </span>
    <ol className="grid w-full max-w-2xl grid-cols-4" aria-hidden>
      {parts.map((p, i) => <li key={p} className={cn('relative flex flex-col items-center gap-2.5 px-2 text-center text-[15px]', i > current && 'text-muted-foreground')}>
        {i > 0 && <span className={cn('absolute top-3.5 right-[calc(50%+1.25rem)] left-[calc(-50%+1.25rem)] h-0.5 -translate-y-1/2 rounded-full', i <= current ? 'bg-primary' : 'bg-border')}/>}
        <span className={cn('flex size-7 shrink-0 items-center justify-center rounded-full', i < current ? 'bg-primary text-primary-foreground motion-safe:animate-in motion-safe:zoom-in-50' : i === current ? 'bg-linear-135 from-violet-400 via-primary to-indigo-700 text-white' : 'border')}>
          {i < current ? <Check className="size-4"/> : i === current ? <Spinner className="size-4"/> : null}
        </span>
        {p}
      </li>)}
    </ol>
  </div>;
}

// The installation going on, played here. With an organisation file, in
// the window without menu, its heading as at the start.
// The key or the keys of the installation, as many as there are.
const keysWords = (fileKey?: boolean) => fileKey ? 'les clés USB' : 'la clé USB';

// minutesWords says about how long is left, rounded to 5 minutes past 10.
export function minutesWords(minutes: number): string {
  if (minutes <= 1) return 'une minute environ';
  const rounded = minutes > 10 ? Math.ceil(minutes / 5) * 5 : minutes;
  if (rounded < 60) return `${rounded} minutes environ`;
  const hours = Math.floor(rounded / 60), rest = rounded % 60;
  return `${hours} heure${hours > 1 ? 's' : ''}${rest ? ` ${rest}` : ''} environ`;
}

// shown: how far the installer is; without, played, as in the preview.
// exportPercent: the settings of the organisation being copied, how far.
// protectPercent, protectMinutes: the protected disk being prepared, long.
// warning: with an organisation file, what this computer cannot protect.
function Installing({percent: shown, exportPercent, protectPercent, protectMinutes, onDone, organization, fileKey, warning}: {warning?: ReactNode; percent?: number; exportPercent?: number; protectPercent?: number; protectMinutes?: number; onDone?: () => void; organization?: Organization | null; fileKey?: boolean}) {
  const [played, setPercent] = useState(0);
  const percent = shown ?? played;
  useEffect(() => {
    if (shown !== undefined) return;
    const timer = setInterval(() => setPercent(p => {
      if (p >= 100) { clearInterval(timer); onDone?.(); return p; }
      return p + 1;
    }), 120);
    return () => clearInterval(timer);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  if (organization) return <div className={cn('grid', warning ? 'gap-6' : 'gap-10')}>
    <DiscHeading icon={HardDriveDownload} title="Préparation de cet ordinateur">Pour {organization.name}. Rien à faire : ne retirez pas {keysWords(fileKey)} avant la fin.</DiscHeading>
    <InstallProgress percent={percent}/>
    {protectPercent !== undefined && <div className="grid gap-1 text-center text-[15px] text-muted-foreground tabular-nums">
      <p role="status">Protection du disque… {protectPercent} %{protectMinutes ? `, encore ${minutesWords(protectMinutes)}` : ''}</p>
      <p>Votre organisation demande un disque protégé. Plus le disque est grand, plus cette étape est longue.</p>
    </div>}
    {exportPercent !== undefined && <p role="status" className="text-center text-[15px] text-muted-foreground tabular-nums">Copie des réglages de votre organisation… {exportPercent} %</p>}
    {warning}
  </div>;
  return <div className="flex flex-1 flex-col">
    <Heading title="Installation en cours">Ne retirez pas {keysWords(fileKey)} avant la fin.</Heading>
    <div className="mt-12"><InstallProgress percent={percent}/></div>
  </div>;
}

// The seconds left before the computer restarts or turns off, in one grey
// line under the pane, centred, as the other countdowns of the start. Read
// once by the screen reader, not each second.
const offAfter = 15;
// Longer when the end also warns of a weaker protection, to read it
// (offAfter of osixia-atoll-install).
const offAfterWarning = 60;
function OffCountdown({left, after = offAfter, restart}: {left: number; after?: number; restart?: boolean}) {
  const does = restart ? 'redémarre' : 's’éteint';
  return <p className={cn('mt-6 flex items-center justify-center gap-2.5 text-[15px] text-muted-foreground tabular-nums', fadeIn)} aria-label={`L’ordinateur ${does} dans ${after} secondes.`}>
    <Clock aria-hidden className="size-4 shrink-0"/>
    {left > 0 ? `L’ordinateur ${does} dans ${left} s.` : restart ? 'Redémarrage…' : 'Extinction…'}
  </p>;
}

// Whether the computer restarts at the end: as the installer says it, or,
// in the preview, with the strongest protection.
const restarts = (install: InstallView, live?: Live) => !install.repaired && (live ? !!install.restart : install.strong);

// The seconds left once the installation is done, ticking from then on.
function useOffCountdown(done: boolean, seconds = offAfter) {
  const [passed, setPassed] = useState(0);
  useEffect(() => {
    if (!done) return;
    const timer = setInterval(() => setPassed(s => s + 1), 1000);
    return () => clearInterval(timer);
  }, [done]);
  return Math.max(0, seconds - passed);
}

// The end, the same card with an organisation or without: the keys to
// take out, the computer turning off by itself, or restarting on Osixia
// Atoll with the strongest protection, its seconds under the pane.
// powerOff: asked of the installer, which restarts instead when it said
// so; absent in the preview.
function Done({fileKey, left, repaired, restart, powerOff, warning}: {warning?: ReactNode; fileKey?: boolean; left: number; repaired?: boolean; restart?: boolean; powerOff?: () => void}) {
  return <div className="flex flex-1 flex-col">
    {repaired
      ? <Heading title="Osixia Atoll est réparé" icon={Check}>Retirez {keysWords(fileKey)}. L’ordinateur s’éteint ; rallumez-le : Osixia Atoll s’ouvre de nouveau, comme avant.</Heading>
      : restart ? <Heading title="Osixia Atoll est installé" icon={Check}>L’ordinateur redémarre sur Osixia Atoll pour terminer sa protection. Vous pouvez retirer {keysWords(fileKey)}.</Heading>
      : <Heading title="Osixia Atoll est installé" icon={Check}>Retirez {keysWords(fileKey)}. L’ordinateur s’éteint ; rallumez-le pour commencer.</Heading>}
    {warning}
    <Actions>{restart
      ? <Button size="lg" className="px-8" disabled={!left} onClick={powerOff}><RotateCw/>Redémarrer maintenant</Button>
      : <Button size="lg" className="px-8" disabled={!left} onClick={powerOff}><Power/>Éteindre maintenant</Button>}</Actions>
  </div>;
}

// With an organisation file: the screen of the start (Bare), its name at
// the top, its pane with the disc and the title, what is done, or why
// it stops, nothing written.
function Alone({view, setView, install, live}: {view: VaultView; setView: (v: VaultView) => void; install: InstallView; live?: Live}) {
  const [played, setPhase] = useState(install.phase);
  const phase = live ? install.phase : played;
  // The preview: repaired once « Réparer » is chosen.
  const [fixed, setFixed] = useState(false);
  // From one phase to the next, the content moves as between the start screens.
  const screen = useScreenMotion(phase, [], true);
  const repaired = install.repaired || fixed;
  const restart = restarts({...install, repaired}, live);
  // With an organisation file only, and never for a repair.
  const warning = install.organization && !install.strong && !repaired
    ? <WeakerProtection done={phase === 'done'} diskMissing={install.authenticatedDiskMissing} className={phase === 'done' ? 'mt-8' : undefined}/> : null;
  const after = warning ? offAfterWarning : offAfter;
  const left = useOffCountdown(phase === 'done', after);
  return <Bare view={view} organization={view.organization} shutdown={phase === 'stopped'} setView={setView}>
    <main className="relative flex min-h-0 flex-1 flex-col items-center overflow-auto px-10 pb-16">
      <div className="my-auto flex w-full flex-col items-center"><StartPanel ref={screen} className="max-w-4xl">
        {phase === 'stopped' && install.stopped ? <DiscHeading icon={install.stopped.icon ?? TriangleAlert} title={install.stopped.title} alert>
            <p>{install.stopped.text}</p>
            {!install.stopped.written && <p className="mt-3 text-base">Rien n’a été modifié sur cet ordinateur.</p>}
          </DiscHeading>
          : phase === 'done' ? <Done fileKey={install.fileKey} left={left} repaired={repaired} restart={restart} powerOff={live?.powerOff} warning={warning}/>
          : phase === 'repair' ? <Repair secureBootOff={install.secureBootOff} choose={live ? live.repair : async again => { if (again) { setFixed(true); setPhase('done'); } return ''; }} powerOff={live?.powerOff}/>
          : <Installing percent={install.percent} exportPercent={install.exportPercent} protectPercent={install.protectPercent} protectMinutes={install.protectMinutes} organization={view.organization} fileKey={install.fileKey} warning={warning} onDone={() => setPhase('done')}/>}
      </StartPanel>{phase === 'done' && <OffCountdown left={left} after={after} restart={restart}/>}</div>
    </main>
  </Bare>;
}

// An Osixia Atoll already here, which no longer opens (ARCHITECTURE.md
// 6.0.1, « Récupération »): repaired without erasing anything, or
// installed anew, which then asks before erasing. Secure Boot only turned
// off, nothing to do here: turned on again, it opens as before.
function Repair({secureBootOff, choose, powerOff}: {secureBootOff?: boolean; choose: (again: boolean) => Promise<string>; powerOff?: () => void}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const pick = (again: boolean) => {
    setBusy(true);
    void choose(again).then(e => { setError(e); setBusy(false); });
  };
  const anew = <Button variant="ghost" size="lg" disabled={busy} onClick={() => pick(false)}>Réinstaller</Button>;
  return <div className="flex flex-1 flex-col">
    {secureBootOff
      ? <Heading title="Secure Boot a été coupé" icon={LockKeyholeOpen}>Osixia Atoll est déjà sur cet ordinateur, mais la protection de son démarrage, Secure Boot, a été coupée dans ses réglages : il ne s’ouvre plus. Rallumez-la, puis redémarrez sans {keysWords()} : il s’ouvrira de nouveau, sans rien effacer.</Heading>
      : <Heading title="Osixia Atoll peut être réparé" icon={Wrench}>Osixia Atoll est déjà sur cet ordinateur, mais ses réglages de démarrage ont été remis à zéro : il ne s’ouvre plus. La réparation les remet en place, sans rien effacer.</Heading>}
    {error && <p className="mt-6 text-center text-sm text-destructive" role="alert">{error}</p>}
    <Actions aside={anew}>
      {secureBootOff
        ? <Button size="lg" className="px-8" onClick={powerOff}><Power/>Éteindre</Button>
        : <Button size="lg" className="px-8" disabled={busy} onClick={() => pick(true)}><Wrench/>Réparer</Button>}
    </Actions>
  </div>;
}
