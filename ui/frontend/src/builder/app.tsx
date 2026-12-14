import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Check, CircleAlert, CircleCheck, CircleHelp, Copy, ExternalLink, FolderPlus, HardDrive, HardDriveDownload, Play, Plus, Power, Trash2, X } from 'lucide-react';
import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty';
import { Input } from '@/components/ui/input';
import { Item, ItemActions, ItemContent, ItemGroup, ItemTitle } from '@/components/ui/item';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { PageWaves } from '@/components/waves';
import { Hint } from '@/components/hint';
import { Islet } from '@/components/islet';
import { accent, themeViolet } from '@/lib/colors';
import { environmentIcon, systemIcon } from '@/lib/environment-icons';
import { IsletTile } from '@/components/environment-label';
import { cn } from '@/lib/utils';
import { Spinner } from '@/components/ui/spinner';

// parent: the islet its disk is a layer over (ARCHITECTURE.md 12.9).
interface Project { slug: string; name: string; system: 'linux' | 'windows'; guestAgentSeen: boolean; running: boolean; diskBytes: number; parent?: {name: string; version: string} }
interface Missing { packages: string[]; kvm: '' | 'off' | 'denied' }
interface Setup { refused: string; missing: Missing }
interface Options { name: string; system: string; install: string; drivers: string; from?: string }
interface Guide { name: string; system: Project['system'] }
interface PackProgress { phase: 'checking' | 'compacting' | 'writing'; percent: number }
interface ImportProgress { phase: 'copying' | 'checking' | 'finishing'; completed?: number; total?: number }
interface Destinations { atoll: boolean; canImport: boolean; reason: string }
interface DownloadProgress { received: number; total: number }
interface Native {
  Close(): Promise<void>;
  Setup(): Promise<Setup>; Projects(): Promise<Project[]>; Messages(): Promise<Record<string, string>>;
  ChooseFile(title: string): Promise<string>; ChooseFolder(): Promise<string>; ChooseOutput(name: string): Promise<string>; OpenLink(url: string): Promise<void>;
  CheckNew(name: string, system: string): Promise<void>; Create(options: Options): Promise<string>; Open(slug: string): Promise<void>; AddFiles(slug: string, folder: string): Promise<void>;
  Stop(slug: string): Promise<void>; Force(slug: string): Promise<void>;
  Pack(slug: string, out: string, description: string, withoutGuestAgent: boolean): Promise<void>; CancelPack(): Promise<void>; Delete(slug: string): Promise<void>;
  Destinations(): Promise<Destinations>; AddToAtoll(slug: string, description: string, withoutGuestAgent: boolean): Promise<void>;
  Download(url: string): Promise<string>; Browse(url: string): Promise<string>; CancelDownload(): Promise<void>; OnAtoll(): Promise<boolean>;
  // How the waves show, as Atoll says when it opens the tool: still, hidden, or empty for drifting.
  Waves(): Promise<'' | 'still' | 'hidden'>;
}

function api(): Native {
  const native = (window as unknown as {go?: {main?: {API?: Native}}}).go?.main?.API;
  if (!native) throw new Error('La liaison avec l’application est indisponible.');
  return native;
}
const message = (cause: unknown) => cause instanceof Error ? cause.message : String(cause);
const base = (path: string) => path.split('/').pop() ?? path;
const size = (bytes: number) => bytes >= 1e9 ? `${new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 1}).format(bytes / 1e9)} Go` : `${Math.round(bytes / 1e6)} Mo`;

// Where the person finds what they need: nothing is downloaded here, and nothing
// from these pages is trusted by Atoll.
const links = {
  debian: 'https://cdimage.debian.org/debian-cd/current-live/amd64/iso-hybrid/',
  ubuntu: 'https://ubuntu.com/download/desktop',
  windows: 'https://www.microsoft.com/software-download/windows11',
  drivers: 'https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso',
};

// On an Atoll station, the page opens in the browser of Atoll (onOpen); elsewhere,
// in that of this computer.
function Link({url, onOpen, disabled, children}: {url: string; onOpen?: (url: string) => void; disabled?: boolean; children: ReactNode}) {
  return <Button variant="link" size="sm" className="h-auto p-0 has-[>svg]:px-0" disabled={disabled}
    onClick={() => onOpen ? onOpen(url) : void api().OpenLink(url)}>{children}<ExternalLink/></Button>;
}

// One window, the look of the interface of Atoll: its waves, its shield, its cards.
export function BuilderApp() {
  const [setup, setSetup] = useState<Setup | null>(null);
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [failure, setFailure] = useState('');
  const [quitting, setQuitting] = useState(false);
  const [creating, setCreating] = useState(false);
  const [guide, setGuide] = useState<Guide | null>(null);
  const [waves, setWaves] = useState<'' | 'still' | 'hidden'>('');
  const refresh = useCallback(() => {
    api().Projects().then(setProjects).catch(cause => setFailure(message(cause)));
  }, []);
  useEffect(() => {
    api().Setup().then(setSetup).catch(cause => setFailure(message(cause)));
    // Opened alone, without Atoll, they drift.
    api().Waves().then(setWaves).catch(() => {});
    refresh();
    const changed = window.runtime?.EventsOn('builder:changed', refresh);
    const closing = window.runtime?.EventsOn('builder:quitting', () => setQuitting(true));
    return () => { changed?.(); closing?.(); };
  }, [refresh]);
  const lacking = !!setup && (setup.missing.packages.length > 0 || !!setup.missing.kvm);
  const blocked = !setup || !!setup.refused || lacking || quitting;
  const recheck = () => api().Setup().then(setSetup).catch(cause => setFailure(message(cause)));
  return <div className="relative flex h-dvh flex-col overflow-hidden bg-background">
    {waves !== 'hidden' && <PageWaves color="var(--primary)" seed="Osixia Atoll" still={waves === 'still'}/>}
    <header className="relative flex flex-wrap items-center justify-between gap-3 px-6 pt-6 [--wails-draggable:drag]">
        <h1 className="flex items-center gap-2 text-2xl font-semibold tracking-tight">
          <span className="-my-1 flex size-9 items-center justify-center text-primary"><OsixiaAtollLogo className="osixia-atoll-logo size-6"/></span>
          Osixia Atoll<Separator orientation="vertical" className="mx-1 data-[orientation=vertical]:h-6"/><span className="font-normal text-muted-foreground">Créer un îlot</span>
        </h1>
        <div className="ml-auto flex items-center gap-2 [--wails-draggable:no-drag]">
          {!blocked && !!projects?.length && <Button size="sm" onClick={() => setCreating(true)}><Plus/>Créer un îlot</Button>}
          <Button variant="ghost" size="icon-sm" aria-label="Fermer l’outil de création"
            onClick={() => void api().Close().catch(cause => setFailure(message(cause)))}><X className="size-4"/></Button>
        </div>
    </header>
    <main className="relative flex min-h-0 flex-1 flex-col gap-4 overflow-auto p-6">
      {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
      {quitting && <Alert><Spinner/><AlertTitle>Fermeture en cours</AlertTitle><AlertDescription>Cet outil se fermera quand votre îlot sera éteint. S’il n’y arrive pas, utilisez « Forcer ».</AlertDescription></Alert>}
      {setup?.refused && <Alert variant="destructive"><CircleAlert/><AlertTitle>Pas sur cet ordinateur</AlertTitle><AlertDescription>{setup.refused}</AlertDescription></Alert>}
      {setup && lacking && <Alert><CircleAlert/><AlertTitle>Il manque quelques éléments sur cet ordinateur</AlertTitle>
        <AlertDescription className="grid gap-3">
          {setup.missing.packages.length > 0 && <div className="grid gap-1.5">
            <p>Ouvrez un terminal et tapez cette commande :</p>
            <CopyCommand command={`sudo apt install ${setup.missing.packages.join(' ')}`}/>
          </div>}
          {setup.missing.kvm === 'denied' && <div className="grid gap-1.5">
            <p>Pour autoriser votre compte, tapez cette commande, puis fermez et rouvrez votre session :</p>
            <CopyCommand command={'sudo usermod -aG kvm "$USER"'}/>
          </div>}
          {setup.missing.kvm === 'off' && <p>La virtualisation est désactivée : activez-la dans les réglages de démarrage de cet ordinateur (le BIOS).</p>}
          <Button size="sm" className="w-fit" onClick={() => void recheck()}>Réessayer</Button>
        </AlertDescription>
      </Alert>}
      {!blocked && projects?.length === 0 && <Empty className="border bg-card/60">
        <EmptyHeader>
          <EmptyMedia variant="icon"><OsixiaAtollLogo/></EmptyMedia>
          <EmptyTitle>Votre premier îlot</EmptyTitle>
          <EmptyDescription>Installez un système dans une fenêtre, ajoutez-y ce que vous voulez, puis exportez-le pour l’ajouter dans Osixia Atoll.</EmptyDescription>
        </EmptyHeader>
        <EmptyContent><Button onClick={() => setCreating(true)}><Plus/>Créer un îlot</Button></EmptyContent>
      </Empty>}
      {!!projects?.length && <ItemGroup className="gap-3">{projects.map((p, i) => <ProjectItem key={p.slug} project={p} phase={i / projects.length} blocked={blocked} quitting={quitting} onGuide={() => setGuide(p)}/>)}</ItemGroup>}
    </main>
    <CreateDialog open={creating} onOpenChange={setCreating} onOpened={setGuide}/>
    <GuideDialog guide={guide} onClose={() => setGuide(null)}/>
  </div>;
}

// Behind each islet its drawing, as on the home of Atoll: by day when it is open,
// at night when it is off. The padding stays on the children: the ship crosses the
// width of the container, which must be that of the whole card to start out of it.
function ProjectItem({project: p, phase, blocked, quitting, onGuide}: {project: Project; phase: number; blocked: boolean; quitting: boolean; onGuide: () => void}) {
  const [failure, setFailure] = useState('');
  const [stopping, setStopping] = useState(false);
  useEffect(() => { if (!p.running) setStopping(false); }, [p.running]);
  const attempt = (action: () => Promise<void>) => { setFailure(''); action().catch(cause => setFailure(message(cause))); };
  const addFiles = () => attempt(async () => {
    const folder = await api().ChooseFolder();
    if (folder) await api().AddFiles(p.slug, folder);
  });
  const SystemIcon = environmentIcon('', systemIcon(p.system));
  const StateIcon = p.running ? Play : Power;
  const guide = <Hint label="Informations utiles"><Button variant="ghost" size="icon-sm" aria-label={`Informations utiles pour ${p.name}`} onClick={onGuide}><CircleHelp/></Button></Hint>;
  return <Item variant="outline" className="@container relative isolate min-h-36 overflow-hidden bg-card/80 px-0" style={{...accent(themeViolet), borderLeft: `4px solid ${themeViolet}`}}>
    <Islet color={themeViolet} phase={phase} sky={p.running ? 'day' : 'night'}/>
    <ItemContent className="relative z-10 pl-4">
      <ItemTitle className="mb-1 gap-3 text-lg leading-none font-semibold"><SystemTile project={p}/><span className="min-w-0 wrap-anywhere">{p.name}</span></ItemTitle>
      {/* The icons of Atoll: its disk (environment-resources), the icon of each system, and those of its closing and of what goes on (release). */}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground">
        <span className="flex items-center gap-1.5"><SystemIcon className="size-4" aria-hidden="true"/>{p.system === 'windows' ? 'Windows' : 'Linux'}</span>
        <Hint label="Place occupée sur cet ordinateur."><span className="flex items-center gap-1.5"><HardDrive className="size-4" aria-hidden="true"/>{size(p.diskBytes)}</span></Hint>
        <span className="flex items-center gap-1.5"><StateIcon className="size-4" aria-hidden="true"/>{p.running ? 'Ouvert dans sa fenêtre' : 'Éteint'}</span>
      </div>
      {p.running && <p className="mt-1 text-sm text-muted-foreground">
        {p.guestAgentSeen && 'Le service Osixia Atoll répond. '}
        Quand vous avez terminé, éteignez le système : sa fenêtre se fermera toute seule. Pendant une installation, utilisez « Éteindre » ici.
      </p>}
      {p.parent && <p className="mt-1 text-sm text-muted-foreground">Part de « {p.parent.name} » ({p.parent.version})</p>}
      {!p.running && !p.guestAgentSeen && <p className="mt-1 text-sm text-muted-foreground">Pas encore terminé : rouvrez-le pour continuer l’installation.</p>}
      {!p.running && p.guestAgentSeen && <p className="mt-1 flex items-center gap-1.5 text-sm text-muted-foreground"><CircleCheck className="size-4 text-primary"/>Prêt à exporter</p>}
      {failure && <p role="alert" className="mt-1 text-sm text-destructive">{failure}</p>}
    </ItemContent>
    <ItemActions className="relative z-10 flex-wrap justify-end pr-4">
      {p.running ? <>
        <Button variant="ghost" size="sm" onClick={addFiles}><FolderPlus/>Ajouter des fichiers</Button>
        {stopping || quitting
          ? <ForceDialog project={p}/>
          : <Button variant="outline" size="sm" onClick={() => attempt(async () => { await api().Stop(p.slug); setStopping(true); })}><Power/>Éteindre</Button>}
        <Separator orientation="vertical" className="mx-1 data-[orientation=vertical]:h-6"/>
        {guide}
      </> : <>
        <Button variant={p.guestAgentSeen ? 'outline' : 'default'} size="sm" disabled={blocked} onClick={() => attempt(() => api().Open(p.slug))}>Ouvrir</Button>
        <PackDialog project={p} disabled={blocked}/>
        <Separator orientation="vertical" className="mx-1 data-[orientation=vertical]:h-6"/>
        {guide}
        <DeleteDialog project={p}/>
      </>}
    </ItemActions>
  </Item>;
}

// The icon beside the name, as Atoll shows an islet its policy and its
// person leave alone (ARCHITECTURE.md 8.5): the icon of its system on the
// violet of Osixia. The image carries no appearance.
function SystemTile({project: p}: {project: Project}) {
  return <IsletTile environment={{id: '', color: themeViolet, icon: systemIcon(p.system)}} className="size-10"/>;
}

// A command to type, with a way not to.
function CopyCommand({command}: {command: string}) {
  const [copied, setCopied] = useState(false);
  const copy = () => void window.runtime?.ClipboardSetText?.(command).then(setCopied);
  return <div className="flex items-center gap-2 rounded-md bg-muted px-3 py-1.5">
    <code className="min-w-0 flex-1 text-xs break-all text-foreground">{command}</code>
    <Hint label={copied ? 'Copié' : 'Copier'}><Button variant="ghost" size="icon-xs" aria-label="Copier la commande" onClick={copy}>{copied ? <Check/> : <Copy/>}</Button></Hint>
  </div>;
}

const Command = ({children}: {children: ReactNode}) => <code className="rounded bg-muted px-1 py-0.5 text-xs whitespace-nowrap">{children}</code>;

function Step({title, children}: {title: string; children: ReactNode}) {
  return <li><span className="font-medium">{title}</span> <span className="text-muted-foreground">{children}</span></li>;
}

// What to do once the window of the islet is open: shown when it first opens, and
// kept behind a button on the line of the islet while the person does it.
function NextSteps({system}: {system: Project['system']}) {
  return <ol className="grid list-decimal gap-2 pl-5 text-sm">
    {system === 'windows' ? <>
      <Step title="Installez Windows.">
        Quand il ne trouve aucun disque : « Charger un pilote », puis, sur le disque des pilotes, le dossier <Command>viostor\w11\amd64</Command>. S’il réclame Internet sans en trouver : « Installer le pilote », puis le dossier <Command>NetKVM\w11\amd64</Command>.
      </Step>
      <Step title="Installez le service Osixia Atoll.">
        Sur le bureau, lancez d’abord <Command>virtio-win-guest-tools</Command> depuis le disque des pilotes. Puis, sur le disque OSIXIA-ATOLL, faites un clic droit sur <Command>osixia-atoll-install-guest-agent.cmd</Command> et « Exécuter en tant qu’administrateur ».
      </Step>
    </> : <>
      <Step title="Installez le système.">Suivez ce que sa fenêtre vous propose. S’il montre d’abord un bureau, cherchez-y « Installer ».</Step>
      <Step title="Installez le service Osixia Atoll.">Ouvrez un terminal dans le disque OSIXIA-ATOLL et tapez <Command>sudo sh osixia-atoll-install-guest-agent.sh</Command></Step>
    </>}
    <Step title="Ajoutez ce que vous voulez.">Logiciels, comptes, documents. Pour apporter des fichiers de cet ordinateur, utilisez « Ajouter des fichiers » : ils y apparaissent comme un disque.</Step>
    {system === 'windows'
      ? <Step title="Éteignez, puis exportez.">Coupez d’abord le chiffrement, s’il est actif (Paramètres, Confidentialité et sécurité, Chiffrement de l’appareil) : sinon le fichier ne pourra pas être fait. Éteignez Windows, sa fenêtre se ferme, puis utilisez « Exporter ».</Step>
      : <Step title="Éteignez, puis exportez.">Pour donner le fichier à quelqu’un, tapez d’abord <Command>sudo sh osixia-atoll-prepare-share.sh</Command> depuis le même disque. Éteignez le système, sa fenêtre se ferme, puis utilisez « Exporter ».</Step>}
  </ol>;
}

function GuideDialog({guide, onClose}: {guide: Guide | null; onClose: () => void}) {
  return <Dialog open={!!guide} onOpenChange={next => { if (!next) onClose(); }}>
    <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto outline-none">
      <DialogHeader>
        <DialogTitle className="pr-6">Informations utiles</DialogTitle>
        <DialogDescription className="break-words">Ce qu’il y a à faire pour {guide?.name}, dans sa propre fenêtre.</DialogDescription>
      </DialogHeader>
      {guide && <NextSteps system={guide.system}/>}
      <DialogFooter><Button onClick={onClose}>Compris</Button></DialogFooter>
    </DialogContent>
  </Dialog>;
}

function FileChoice({label, title, path, disabled, onChoose}: {label: string; title: string; path: string; disabled: boolean; onChoose: (title: string) => void}) {
  return <div className="grid gap-2">
    <Label>{label}</Label>
    <div className="flex items-center gap-2">
      <Button variant="outline" size="sm" disabled={disabled} onClick={() => onChoose(title)}>Choisir…</Button>
      <span className="min-w-0 truncate text-sm text-muted-foreground">{path ? base(path) : 'Aucun fichier choisi'}</span>
    </div>
  </div>;
}

// The address of the file: downloaded by this tool away from Atoll; on an Atoll
// station, opened in the browser of Atoll (atoll), which gives back the file
// downloaded there. Nothing of the page is trusted, only the file, as one chosen.
function DownloadChoice({url, setUrl, progress, downloading, atoll, disabled, onStart, onCancel}: {url: string; setUrl: (url: string) => void; progress: DownloadProgress | null;
  downloading: boolean; atoll: boolean; disabled: boolean; onStart: () => void; onCancel: () => void}) {
  const id = useId();
  const received = progress?.received ?? 0, total = progress?.total ?? 0;
  const text = total > 0 ? `${size(received)} sur ${size(total)}` : received > 0 ? `${size(received)} reçus` : 'Connexion…';
  return <div className="grid gap-2">
    <Label htmlFor={id}>Ou son adresse sur Internet</Label>
    {downloading && atoll
      ? <div className="flex items-center gap-2">
        <Spinner/>
        <p className="text-sm text-muted-foreground" aria-live="polite">Le navigateur d’Atoll est ouvert. Téléchargez-y le fichier : il arrivera ici tout seul.</p>
        <Button variant="ghost" size="sm" className="ml-auto" onClick={onCancel}>Annuler</Button>
      </div>
      : downloading
      ? <div className="grid gap-2">
        <Progress value={total > 0 ? Math.min(100, received / total * 100) : 0} aria-label="Téléchargement"/>
        <div className="flex items-center gap-2">
          <p className="text-sm text-muted-foreground" aria-live="polite">{text}</p>
          <Button variant="ghost" size="sm" className="ml-auto" onClick={onCancel}>Annuler</Button>
        </div>
      </div>
      : <div className="flex items-center gap-2">
        <Input id={id} value={url} placeholder="https://…" disabled={disabled} autoComplete="off" spellCheck={false}
          onChange={event => setUrl(event.target.value)} onKeyDown={event => { if (event.key === 'Enter' && url.trim()) { event.preventDefault(); onStart(); } }}/>
        <Button disabled={disabled || !url.trim()} onClick={onStart}>{atoll ? 'Ouvrir' : 'Télécharger'}</Button>
      </div>}
  </div>;
}

function Help({title, children}: {title: string; children: ReactNode}) {
  return <Item variant="muted">
    <ItemContent>
      <ItemTitle>{title}</ItemTitle>
      <div className="grid gap-2 text-sm text-muted-foreground">{children}</div>
    </ItemContent>
  </Item>;
}

// One dialog for the whole window: the islet it creates fills the list, which must
// not take the dialog away while it opens that islet.
function CreateDialog({open, onOpenChange, onOpened}: {open: boolean; onOpenChange: (open: boolean) => void; onOpened: (guide: Guide) => void}) {
  const [step, setStep] = useState(0);
  const [name, setName] = useState('');
  // Or from an islet, a system ready that several islets share.
  const [system, setSystem] = useState<Project['system'] | 'islet'>('linux');
  const [install, setInstall] = useState('');
  const [drivers, setDrivers] = useState('');
  // The islet once created: an opening that failed is tried again on it.
  const [created, setCreated] = useState('');
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  // The addresses pasted, the file being downloaded and how far it is.
  const [installURL, setInstallURL] = useState('');
  const [driversURL, setDriversURL] = useState(links.drivers);
  const [downloading, setDownloading] = useState<'' | 'install' | 'drivers'>('');
  const [downloaded, setDownloaded] = useState<DownloadProgress | null>(null);
  const cancelled = useRef(false);
  useEffect(() => window.runtime?.EventsOn('builder:download-progress', value => setDownloaded(value as DownloadProgress)), []);
  // On an Atoll station, pages open in the browser of Atoll.
  const [atoll, setAtoll] = useState(false);
  useEffect(() => { if (open) api().OnAtoll().then(setAtoll).catch(() => setAtoll(false)); }, [open]);
  const id = useId();
  const windows = system === 'windows';
  const onIslet = system === 'islet';
  const steps = onIslet ? ['about', 'islet'] : windows ? ['about', 'install', 'drivers'] : ['about', 'install'];
  const current = steps[step];
  const label = windows ? 'Windows' : 'Linux';
  const reset = () => { setStep(0); setName(''); setSystem('linux'); setInstall(''); setDrivers(''); setCreated(''); setFailure(''); setInstallURL(''); setDriversURL(links.drivers); };
  const busy = pending || !!downloading;
  const close = (next: boolean) => {
    if (busy) return;
    onOpenChange(next);
    if (!next) reset();
  };
  const go = (next: number) => { setFailure(''); setStep(next); };
  const choose = (set: (path: string) => void) => (title: string) => {
    api().ChooseFile(title).then(path => { if (path) { set(path); setFailure(''); } }).catch(cause => setFailure(message(cause)));
  };
  const download = async (which: 'install' | 'drivers', address = which === 'install' ? installURL : driversURL) => {
    cancelled.current = false;
    setDownloading(which); setDownloaded(null); setFailure('');
    try {
      const path = atoll ? await api().Browse(address.trim()) : await api().Download(address.trim());
      // A browser closed before a download gives nothing.
      if (path && which === 'install') { setInstall(path); setInstallURL(''); } else if (path) setDrivers(path);
    } catch (cause) { if (!cancelled.current) setFailure(message(cause)); }
    finally { setDownloading(''); setDownloaded(null); }
  };
  const cancelDownload = () => { cancelled.current = true; void api().CancelDownload(); };
  const leaveAbout = async () => {
    setPending(true); setFailure('');
    try { await api().CheckNew(name, onIslet ? 'linux' : system); setStep(1); }
    catch (cause) { setFailure(message(cause)); }
    finally { setPending(false); }
  };
  const start = async () => {
    setPending(true); setFailure('');
    try {
      let slug = created;
      if (!slug) {
        slug = await api().Create({name, system: onIslet ? 'linux' : system, install: onIslet ? '' : install, from: onIslet ? install : '', drivers: windows ? drivers : ''});
        setCreated(slug);
      }
      await api().Open(slug);
      onOpened({name: name.trim(), system: onIslet ? 'linux' : system});
      onOpenChange(false); reset();
    } catch (cause) { setFailure(message(cause)); }
    finally { setPending(false); }
  };
  const canGoOn = current === 'about' ? !!name.trim() : current === 'install' || current === 'islet' ? !!install : !!drivers;
  const next = () => {
    if (!canGoOn || busy) return;
    if (current === 'about') void leaveAbout();
    else if (step === steps.length - 1) void start();
    else go(step + 1);
  };
  const titles: Record<string, string> = {about: 'Créer un îlot', install: `Le fichier d’installation de ${label}`, drivers: 'Les pilotes pour Windows', islet: 'L’îlot de départ'};
  return <>
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto outline-none">
        <DialogHeader>
          <DialogTitle className="pr-6">{titles[current]}</DialogTitle>
          <DialogDescription>Étape {step + 1} sur {steps.length}</DialogDescription>
          <Progress value={(step + 1) / steps.length * 100} aria-label="Progression" className="h-1"/>
        </DialogHeader>
        <div className="grid min-w-0 gap-4">
          {current === 'about' && <>
            <div className="grid gap-2">
              <Label htmlFor={`${id}-name`}>Son nom</Label>
              <Input id={`${id}-name`} value={name} maxLength={64} placeholder="Travail"
                onChange={event => { setName(event.target.value); setFailure(''); }}
                onKeyDown={event => { if (event.key === 'Enter') next(); }}/>
            </div>
            <div className="grid gap-2">
              <Label>Son système</Label>
              <ToggleGroup type="single" variant="outline" value={system} className="justify-start"
                onValueChange={value => { if (value) { setSystem(value as Project['system']); setInstall(''); setDrivers(''); setInstallURL(''); } }}>
                <ToggleGroupItem value="linux">Linux</ToggleGroupItem>
                <ToggleGroupItem value="windows">Windows</ToggleGroupItem>
                <ToggleGroupItem value="islet">Depuis un îlot</ToggleGroupItem>
              </ToggleGroup>
            </div>
          </>}
          {current === 'install' && <>
            <FileChoice label="Le fichier d’installation" title={`Fichier d’installation de ${label}`} path={install} disabled={!!created || busy} onChoose={choose(setInstall)}/>
            <DownloadChoice url={installURL} setUrl={url => { setInstallURL(url); setFailure(''); }} progress={downloaded} downloading={downloading === 'install'} atoll={atoll}
              disabled={!!created || busy} onStart={() => void download('install')} onCancel={cancelDownload}/>
            <Separator/>
            {windows
              ? <Help title="Vous ne l’avez pas encore ?">
                {atoll
                  ? <p>Microsoft le propose sur son site, qui s’ouvre dans le navigateur d’Atoll. Descendez jusqu’à l’image disque (ISO), choisissez la langue, puis téléchargez : le fichier arrive ici tout seul.</p>
                  : <p>Microsoft le propose sur son site. Sur la page, descendez jusqu’à l’image disque (ISO) et choisissez la langue. Faites ensuite un clic droit sur le bouton du téléchargement, « Copier le lien », et collez-le ci-dessus : il reste valable une journée.</p>}
                <p><Link url={links.windows} disabled={busy} onOpen={atoll ? url => void download('install', url) : undefined}>Page de Windows 11</Link></p>
                <p>Il pèse plusieurs Go : le téléchargement peut prendre un moment. Il vous faudra aussi une licence Windows.</p>
              </Help>
              : <Help title="Vous ne l’avez pas encore ?">
                {atoll
                  ? <p>Linux est gratuit. Ouvrez la page de l’un des deux, dans le navigateur d’Atoll, et téléchargez le fichier : il arrive ici tout seul.</p>
                  : <p>Linux est gratuit. Prenez l’un des deux, depuis son site officiel. Faites un clic droit sur le lien du fichier, « Copier le lien », et collez-le ci-dessus.</p>}
                <p className="flex flex-wrap gap-x-3">
                  <Link url={links.debian} disabled={busy} onOpen={atoll ? url => void download('install', url) : undefined}>Page de Debian</Link>
                  <Link url={links.ubuntu} disabled={busy} onOpen={atoll ? url => void download('install', url) : undefined}>Page d’Ubuntu</Link>
                </p>
                <p>Pour Debian, prenez le fichier qui finit par <span className="font-medium">amd64-gnome.iso</span>. Il pèse plusieurs Go : le téléchargement peut prendre un moment.</p>
              </Help>}
          </>}
          {current === 'islet' && <>
            <FileChoice label="Le fichier de l’îlot" title="Fichier de l’îlot de départ" path={install} disabled={!!created || busy} onChoose={choose(setInstall)}/>
            <Separator/>
            <Help title="Partir d’un îlot ?">
              <p>Votre îlot part d’un îlot prêt, un fichier .atoll qu’on vous a donné ou que vous avez exporté : il ne garde que ce qui lui est propre, en quelques Mo, et l’îlot de départ sert à tous ceux qui en partent.</p>
            </Help>
          </>}
          {current === 'drivers' && <>
            <FileChoice label="Le fichier des pilotes" title="Fichier des pilotes pour Windows" path={drivers} disabled={!!created || busy} onChoose={choose(setDrivers)}/>
            <DownloadChoice url={driversURL} setUrl={url => { setDriversURL(url); setFailure(''); }} progress={downloaded} downloading={downloading === 'drivers'} atoll={atoll}
              disabled={!!created || busy} onStart={() => void download('drivers')} onCancel={cancelDownload}/>
            <Separator/>
            <Help title="Pourquoi ce fichier ?">
              <p>Sans lui, Windows ne voit ni son disque ni Internet dans cet îlot. Il s’utilise pendant l’installation : on vous dira comment à l’ouverture.</p>
              <p>Son adresse officielle est déjà remplie : « {atoll ? 'Ouvrir' : 'Télécharger'} » suffit. Le fichier s’appelle <span className="font-medium">virtio-win.iso</span>.</p>
            </Help>
          </>}
          {failure && <p role="alert" className="text-sm text-destructive">{failure}</p>}
        </div>
        <DialogFooter>
          {step === 0
            ? <Button variant="ghost" onClick={() => close(false)}>Annuler</Button>
            : !created && <Button variant="ghost" disabled={busy} onClick={() => go(step - 1)}>Retour</Button>}
          <Button disabled={!canGoOn || busy} onClick={next}>
            {pending && <Spinner/>}
            {step < steps.length - 1 ? 'Suivant' : created ? 'Réessayer' : <span className="max-w-56 truncate">Ouvrir {name.trim()}</span>}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}

const phases: Record<PackProgress['phase'], string> = {checking: 'Vérification…', compacting: 'Compression du disque…', writing: 'Écriture du fichier…'};

function PackDialog({project: p, disabled}: {project: Project; disabled: boolean}) {
  const [open, setOpen] = useState(false);
  const [description, setDescription] = useState('');
  const [pending, setPending] = useState(false);
  const [progress, setProgress] = useState<PackProgress | null>(null);
  const [failure, setFailure] = useState('');
  const [noGuestAgent, setNoGuestAgent] = useState(false);
  const [written, setWritten] = useState('');
  const [added, setAdded] = useState(false);
  const [destinations, setDestinations] = useState<Destinations | null>(null);
  const [destination, setDestination] = useState<'atoll' | 'file'>('file');
  const [importProgress, setImportProgress] = useState<ImportProgress | null>(null);
  const id = useId();
  useEffect(() => window.runtime?.EventsOn('builder:progress', value => setProgress(value as PackProgress)), []);
  useEffect(() => window.runtime?.EventsOn('builder:import-progress', value => setImportProgress(value as ImportProgress)), []);
  useEffect(() => {
    if (!open) return;
    let stopped = false;
    setDestinations(null);
    api().Destinations().then(value => {
      if (stopped) return;
      setDestinations(value);
      setDestination(value.canImport ? 'atoll' : 'file');
    }).catch(cause => { if (!stopped) setFailure(message(cause)); });
    return () => { stopped = true; };
  }, [open]);
  const pack = async (withoutGuestAgent: boolean) => {
    if (!destinations || (destination === 'atoll' && !destinations.canImport)) return;
    setFailure(''); setNoGuestAgent(false); setProgress(null); setImportProgress(null);
    try {
      if (destination === 'atoll') {
        setPending(true);
        await api().AddToAtoll(p.slug, description.trim(), withoutGuestAgent);
        setAdded(true);
      } else {
        const out = await api().ChooseOutput(p.slug);
        if (!out) return;
        setPending(true);
        await api().Pack(p.slug, out, description.trim(), withoutGuestAgent);
        setWritten(out);
      }
    } catch (cause) {
      const text = message(cause);
      const words = await api().Messages();
      setNoGuestAgent(text === words.noGuestAgent);
      setFailure(text);
    } finally { setPending(false); }
  };
  const close = (next: boolean) => {
    if (pending) return;
    setOpen(next);
    if (!next) { setWritten(''); setAdded(false); setFailure(''); setNoGuestAgent(false); setProgress(null); setImportProgress(null); }
  };
  const imported = importProgress && (importProgress.total ?? 0) > 0 ? Math.min(100, Math.round((importProgress.completed ?? 0) / importProgress.total! * 100)) : 0;
  const importPhase = importProgress?.phase === 'copying' ? 'Ajout à Atoll…' : importProgress?.phase === 'checking' ? 'Vérification…' : 'Finalisation…';
  return <>
    <Button variant={p.guestAgentSeen ? 'default' : 'outline'} size="sm" disabled={disabled} onClick={() => setOpen(true)}><HardDriveDownload/>Exporter</Button>
    <Dialog open={open} onOpenChange={close}>
      <DialogContent style={accent(themeViolet)}>
        <DialogHeader>
          <DialogTitle>{added ? 'Ajout terminé' : written ? 'Export terminé' : `Exporter ${p.name}`}</DialogTitle>
          <DialogDescription>{added ? 'Vous pouvez maintenant l’ouvrir depuis l’accueil d’Osixia Atoll.' : written ? 'Ce fichier peut être ajouté dans Osixia Atoll, sur cet ordinateur ou un autre.' : p.parent ? `Il ne contiendra que ce qui diffère de « ${p.parent.name} », dont il part.` : 'Il contiendra tout ce qui est dans cet îlot.'}</DialogDescription>
        </DialogHeader>
        {added ? <p className="flex items-center gap-2 text-sm"><CircleCheck className="size-4 text-primary"/>{`${p.name} a été ajouté.`}</p> : written ? <div className="grid gap-3">
          <p className="break-all text-sm">{written}</p>
          <Alert>
            <CircleAlert/>
            <AlertTitle>Avant de le donner à quelqu’un</AlertTitle>
            <AlertDescription>{p.system === 'windows'
              ? 'Ce fichier contient votre Windows et sa licence : gardez-le pour vous.'
              : 'Ce fichier contient vos comptes et vos documents. Lancez d’abord osixia-atoll-prepare-share.sh depuis le disque OSIXIA-ATOLL de l’îlot, puis exportez-le de nouveau.'}</AlertDescription>
          </Alert>
        </div> : pending ? <div className="grid gap-2" role="status">
          <p className="text-sm">{importProgress ? importPhase : progress ? phases[progress.phase] : 'Préparation…'}</p>
          <Progress value={importProgress ? imported : progress?.phase === 'compacting' ? progress.percent : progress?.phase === 'writing' ? progress.percent : 0} aria-label="Progression"/>
        </div> : <div className="grid gap-4">
          {!destinations && !failure && <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>Recherche des destinations…</p>}
          {destinations?.atoll && <div className="grid gap-2">
            <Label id={`${id}-destination`}>Destination</Label>
            <ToggleGroup type="single" variant="outline" value={destination} aria-labelledby={`${id}-destination`}
              onValueChange={value => { if (value === 'file' || (value === 'atoll' && destinations.canImport)) setDestination(value); }}>
              <ToggleGroupItem value="atoll" disabled={!destinations.canImport}><OsixiaAtollLogo className={cn('size-4', destination === 'atoll' && 'text-primary')}/>Atoll</ToggleGroupItem>
              <ToggleGroupItem value="file"><HardDriveDownload className={cn('size-4', destination === 'file' && 'text-primary')}/>Fichier ou clé USB</ToggleGroupItem>
            </ToggleGroup>
            {!destinations.canImport && destinations.reason && <p className="text-sm text-muted-foreground">{destinations.reason}</p>}
          </div>}
          <div className="grid gap-2">
            <Label htmlFor={`${id}-description`}>Sa description, si vous voulez</Label>
            <Input id={`${id}-description`} value={description} maxLength={280} onChange={event => setDescription(event.target.value)}/>
          </div>
          {destination === 'atoll' && destinations?.canImport && <Alert>
            <CircleAlert/>
            <AlertTitle>Un îlot créé par vous</AlertTitle>
            <AlertDescription>Il n’est pas signé par un éditeur vérifié. Ajoutez-le si vous faites confiance au système et aux logiciels que vous y avez installés.</AlertDescription>
          </Alert>}
          {failure && <p role="alert" className="text-sm text-destructive">{failure}</p>}
        </div>}
        <DialogFooter>
          {written || added ? <Button onClick={() => close(false)}>Terminé</Button>
            : pending ? <Button variant="ghost" onClick={() => void api().CancelPack()}>Annuler</Button>
            : <>
              <Button variant="ghost" onClick={() => close(false)}>Annuler</Button>
              {noGuestAgent && <Button onClick={() => void pack(true)}>Faire quand même</Button>}
              {!noGuestAgent && <Button disabled={!destinations} onClick={() => void pack(false)}>{destination === 'atoll' ? 'Ajouter à Atoll' : 'Enregistrer sous…'}</Button>}
            </>}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}

// Stopping asks the system, which may wait for a window of its own; forcing
// loses what it did not save, so that it asks.
function ForceDialog({project: p}: {project: Project}) {
  const [open, setOpen] = useState(false);
  return <>
    <span role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>Extinction…</span>
    <Button variant="ghost" size="sm" onClick={() => setOpen(true)}>Forcer</Button>
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Forcer l’extinction de {p.name} ?</DialogTitle>
          <DialogDescription>Ce qui n’est pas enregistré dans l’îlot sera perdu, et son système peut en souffrir.</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={() => setOpen(false)}>Annuler</Button>
          <Button variant="outline" onClick={() => { setOpen(false); void api().Force(p.slug); }}>Forcer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}

function DeleteDialog({project: p}: {project: Project}) {
  const [open, setOpen] = useState(false);
  const [failure, setFailure] = useState('');
  const remove = async () => {
    try { await api().Delete(p.slug); setOpen(false); }
    catch (cause) { setFailure(message(cause)); }
  };
  return <>
    <Hint label="Supprimer"><Button variant="ghost" size="icon-sm" aria-label={`Supprimer ${p.name}`} onClick={() => setOpen(true)}><Trash2/></Button></Hint>
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Supprimer {p.name} ?</DialogTitle>
          <DialogDescription>Son installation sera effacée de cet ordinateur. Les fichiers déjà faits restent.</DialogDescription>
        </DialogHeader>
        {failure && <p role="alert" className="text-sm text-destructive">{failure}</p>}
        <DialogFooter>
          <Button variant="ghost" onClick={() => setOpen(false)}>Annuler</Button>
          <Button variant="outline" onClick={() => void remove()}>Supprimer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}
