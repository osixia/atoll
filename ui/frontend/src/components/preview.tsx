import { ChevronLeft, ChevronRight, Cpu, FileWarning, HardDrive, LockKeyholeOpen, PersonStanding, Usb, X, type LucideIcon } from 'lucide-react';
import { useEffect, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { LockedStart, PausedNotice, StartLoading, Veil, startCall, type VaultView } from '@/components/vault-page';
import type { KeyCheck } from '@/bridge';
import { ShutdownScreen, type LeavingHow, type ShutdownStep } from '@/components/shutdown-screen';
import { InstallScreen, type Disk, type InstallView } from '@/components/install-page';
import { KeyboardWaitingCorner, type WaitingKeyboard } from '@/components/keyboard-waiting';
import { Brand } from '@/components/brand';
import { IdleWarning, OtherScreenMessage, ScreenNumber } from '@/components/veil';
import { PageFailure } from '@/components/page-guard';
import { Skeleton } from '@/components/ui/skeleton';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Separator } from '@/components/ui/separator';
import { headerLeave, headerRound } from '@/components/header-buttons';

// The preview (make preview): the screens outside the window of Osixia
// Atoll, the installation (a mockup), the start, the locked screen and the shutdown, in a browser,
// without Wails, so without osixia-atoll-ui nor osixia-atoll-agent. The screens of the
// vault come from the views below, and their buttons from answers played
// here; the others are drawn alone from their props (render). Nothing is
// checked, sent or written. Under Wails, the page always has its runtime
// and never reaches this file's answers.

const base: VaultView = {mode: 'open', first: false, welcome: false, admission: false, admitted: false, forAdministrator: false, organization: null,
  secret: false, retryAfter: 0, error: '',
  keyboard: 'fr', layouts: [{id: 'fr', name: 'Français (AZERTY)'}, {id: 'us', name: 'Anglais (QWERTY)'}],
  moving: false, done: 0, total: 0, background: 0, recoveryCode: '', persons: null, minSecret: 8,
  accessibility: {screenReader: false, voiceSpeed: 100, highContrast: false, sound: true, by: {}, imposed: {screenReader: false, voiceSpeed: false, highContrast: false}}};
const firstStart: Partial<VaultView> = {mode: 'welcome', first: true, welcome: true, secret: true};
// The enrollment of a new computer by a key at its step, the other file
// offered while its response is awaited.
const enrolling = (e: Partial<NonNullable<VaultView['enrollment']>>): Partial<VaultView> =>
  ({mode: 'enroll', organizationFile: e.step === 'write' || e.step === 'response', enrollment: {step: 'write', code: 'K7QM4XHP', error: '', reading: false, ...e}});
const wrongSecret = 'Ce code n’ouvre pas votre espace.';
const wrongCode = 'Ce code n’est pas le bon.';

// A screen of the shutdown, its buttons doing nothing.
const shutdown = (step: ShutdownStep, how: LeavingHow = 'off', cancellable = true, person?: string) => () =>
  <ShutdownScreen step={step} how={how} person={person} framed organization={withOrganization ? organization : null} onCancel={cancellable ? () => {} : undefined} onForce={() => {}}/>;

// A made-up organisation, its logo drawn here, its help desk complete.
const logo = `data:image/svg+xml,${encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#0e7490"/><path d="M14 42c6-8 12-8 18 0s12 8 18 0" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round"/><circle cx="32" cy="22" r="7" fill="#fde68a"/></svg>')}`;
const organization = {name: 'Lagune Conseil', logo, support: 'Service informatique', hours: 'Du lundi au vendredi, de 9 h à 18 h', phone: '01 23 45 67 89', email: 'support@lagune-conseil.example'};

// A new keyboard that waits (keyboard-waiting.tsx), its answers doing
// nothing: over the full window, drawn roughly, or the locked screen; over
// the start by its view (keyboards).
const waitingKeyboard = (k: Partial<WaitingKeyboard> = {}): WaitingKeyboard[] => [{id: 'usbvm-1-1', code: '482913', typed: '', failures: 0, ...k}];
const noAnswer = () => later(undefined);
const keyboardOverWindow = (k?: Partial<WaitingKeyboard>) => () => <>
  <FullWindowDecor/><KeyboardWaitingCorner keyboards={waitingKeyboard(k)} answer={noAnswer}/>
</>;
const keyboardOverLock = (k?: Partial<WaitingKeyboard>) => () => <>
  <LockedStart view={{...view, mode: 'locked', secret: true, lockDeadline: Date.now() + 42 * 60_000}} setView={() => {}} calls={startCall} framed/>
  <KeyboardWaitingCorner keyboards={waitingKeyboard(k)} unlock answer={noAnswer}/>
</>;

const otherScreen = (message: ReactNode) => () => <Veil>
  <main className="relative flex flex-1 items-center justify-center p-8">{message}</main>
</Veil>;

// The full window, drawn roughly behind the card: its header (the tabs,
// « Accessibilité », « Fermer ») and the cards of « Mes îlots » as shapes.
function FullWindowDecor() {
  return <Veil>
    <header className="relative z-10 grid h-18 shrink-0 grid-cols-[1fr_auto_1fr] items-center gap-4 px-8">
      <Brand organization={null}/>
      <Tabs value="home">
        <TabsList className="h-11! rounded-full border border-foreground/15 bg-transparent p-1">
          {['Mes îlots', 'Cet ordinateur', 'À propos'].map((title, i) => <TabsTrigger key={title} value={i === 0 ? 'home' : title}
            className="rounded-full px-5 text-[15px] data-[state=active]:bg-foreground/12 data-[state=active]:shadow-none dark:data-[state=active]:border-transparent dark:data-[state=active]:bg-foreground/12">{title}</TabsTrigger>)}
        </TabsList>
      </Tabs>
      <div className="flex items-center justify-end gap-2">
        <Button variant="ghost" size="icon" className={headerRound} aria-label="Accessibilité"><PersonStanding/></Button>
        <Separator orientation="vertical" className="data-[orientation=vertical]:h-5"/>
        <Button variant="outline" className={headerLeave}><X/>Fermer</Button>
      </div>
    </header>
    <main className="relative mx-auto grid w-full max-w-5xl flex-1 content-start gap-6 px-10 pt-24 opacity-60">
      <Skeleton className="h-8 w-48"/>
      <div className="grid grid-cols-3 gap-5">
        {[0, 1, 2].map(i => <Skeleton key={i} className="h-44 rounded-2xl"/>)}
      </div>
    </main>
  </Veil>;
}

// The installation, MAQUETTE (install-page.tsx): one empty disk, or two
// with something on them; what stops one with an organisation file.
const oneDisk: Disk[] = [{id: 'nvme0', size: 512e9, model: 'Samsung SSD 980', empty: true}];
const twoDisks: Disk[] = [{id: 'nvme0', size: 512e9, model: 'Samsung SSD 980', empty: false},
  {id: 'sda', size: 2e12, model: 'Seagate BarraCuda', empty: false}];
const install = (i: Partial<InstallView>) => () => <InstallScreen install={{organization: null, disks: oneDisk, strong: true, phase: 'questions', ...i}}/>;
const stopped = (title: string, text: string, icon: LucideIcon) => install({organization, phase: 'stopped', stopped: {title, text, icon}});

// keyCheck: what the security key answers, once read, in place of one key
// alone without code.
const screens: {group: string; items: {id: string; label: string; view?: () => Partial<VaultView>; keyCheck?: Partial<KeyCheck>; render?: () => ReactNode}[]}[] = [
  {group: 'Installation', items: [
    {id: 'installation', label: 'Questions, un seul disque, vide', render: install({})},
    {id: 'installation-heure', label: 'Heure et clavier', render: install({start: 1})},
    {id: 'installation-disques', label: 'Plusieurs disques', render: install({disks: twoDisks, start: 2})},
    {id: 'installation-resume', label: 'Prêt à installer, disque vide', render: install({start: 2})},
    {id: 'installation-effacer', label: 'Prêt à installer, disque à effacer', render: install({disks: twoDisks, start: 3})},
    {id: 'installation-protection', label: 'Sans la protection la plus forte', render: install({strong: false, start: 2})},
    {id: 'installation-copie', label: 'En cours', render: install({phase: 'installing'})},
    {id: 'installation-fin', label: 'Terminée', render: install({phase: 'done'})},
    {id: 'installation-reparer', label: 'Osixia Atoll à réparer', render: install({phase: 'repair'})},
    {id: 'installation-secure-boot', label: 'Osixia Atoll, Secure Boot coupé', render: install({phase: 'repair', secureBootOff: true})},
    {id: 'installation-reparee', label: 'Réparation terminée', render: install({phase: 'done', repaired: true})},
    {id: 'installation-organisation', label: 'Fichier d’organisation, en cours', render: install({organization, phase: 'installing'})},
    {id: 'installation-organisation-fin', label: 'Fichier d’organisation, terminée', render: install({organization, phase: 'done'})},
    {id: 'installation-organisation-cle', label: 'Fichier sur une autre clé, en cours', render: install({organization, fileKey: true, phase: 'installing'})},
    {id: 'installation-organisation-disque', label: 'Fichier d’organisation, disque protégé', render: install({organization, phase: 'installing', percent: 0, protectPercent: 34, protectMinutes: 23})},
    {id: 'installation-organisation-protection', label: 'Fichier d’organisation, sans la protection la plus forte', render: install({organization, strong: false, phase: 'installing'})},
    {id: 'installation-organisation-protection-fin', label: 'Fichier d’organisation, sans la protection la plus forte, terminée', render: install({organization, strong: false, phase: 'done'})},
    {id: 'installation-organisation-disque-absent', label: 'Fichier d’organisation, disque protégé demandé et impossible', render: install({organization, strong: false, authenticatedDiskMissing: true, phase: 'installing'})},
    {id: 'installation-organisation-disque-absent-fin', label: 'Fichier d’organisation, disque protégé demandé et impossible, terminée', render: install({organization, strong: false, authenticatedDiskMissing: true, phase: 'done'})},
    {id: 'installation-organisation-reglages', label: 'Fichier sur une autre clé, copie des réglages', render: install({organization, fileKey: true, phase: 'installing', percent: 75, exportPercent: 40})},
    {id: 'installation-organisation-cle-fin', label: 'Fichier sur une autre clé, terminée', render: install({organization, fileKey: true, phase: 'done'})},
    {id: 'installation-deux-fichiers', label: 'Arrêt : deux fichiers d’organisation', render: stopped('Deux fichiers d’organisation', 'Les clés USB branchées portent chacune un fichier d’organisation. Ne laissez que la clé du bon fichier, puis redémarrez sur la clé d’installation.', Usb)},
    {id: 'installation-fichier-refuse', label: 'Arrêt : fichier d’une autre organisation', render: stopped('Ce fichier d’organisation ne convient pas', 'Le fichier de la clé USB n’est pas signé par l’organisation de cette clé d’installation. Retirez-le, ou utilisez la clé d’installation qui va avec, puis recommencez.', FileWarning)},
    {id: 'installation-exigence', label: 'Arrêt : protection exigée impossible', render: stopped('Cet ordinateur ne permet pas la protection exigée', 'Votre organisation exige la protection la plus forte. Dans les réglages de démarrage de l’ordinateur (BIOS ou UEFI), mettez Secure Boot en mode Setup, puis recommencez.', LockKeyholeOpen)},
    {id: 'installation-chargement', label: 'Chargement', render: () => <StartLoading/>},
    {id: 'installation-iommu', label: 'Arrêt : virtualisation des périphériques coupée', render: stopped('Un réglage de cet ordinateur manque', 'Osixia Atoll a besoin de la virtualisation des périphériques, souvent appelée VT-d ou AMD-Vi, dans les réglages de démarrage de l’ordinateur. Activez-la, puis recommencez l’installation. Sinon, Osixia Atoll peut s’ajouter à un ordinateur qui a déjà Linux.', Cpu)},
    {id: 'installation-disque', label: 'Arrêt : disque trop petit', render: stopped('Le disque est trop petit', 'Votre organisation prévoit un disque d’au moins 256 Go ; celui de cet ordinateur fait 128 Go.', HardDrive)},
  ]},
  {group: 'Premier démarrage', items: [
    {id: 'bienvenue', label: 'Bienvenue, choix du code de déverrouillage', view: () => firstStart},
    {id: 'bienvenue-organisation', label: 'Ordinateur neuf, fichier d’organisation proposé', view: () => ({...firstStart, organizationFile: true})},
    {id: 'bienvenue-code', label: 'Avec un code d’activation', view: () => ({...firstStart, admission: true})},
    {id: 'bienvenue-administrateur', label: 'Code de secours pour l’administrateur', view: () => ({...firstStart, forAdministrator: true})},
    {id: 'bienvenue-cle', label: 'Clé de sécurité proposée : le choix, puis le code', view: () => ({...firstStart, welcome: false, keyOffered: true})},
    {id: 'bienvenue-cle-impossible', label: 'Clé de sécurité exigée, impossible ici', view: () => ({mode: 'create', keyRequired: true})},
  ]},
  {group: 'Inscription par clé', items: [
    {id: 'inscription-demande', label: 'Écrire la demande sur la clé', view: () => enrolling({step: 'write'})},
    {id: 'inscription-sans-cle', label: 'Pas de clé de l’organisation', view: () => enrolling({step: 'write', error: 'Branchez la clé de votre organisation, celle qui porte son fichier, puis réessayez.'})},
    {id: 'inscription-code', label: 'Clé à porter, code à comparer', view: () => enrolling({step: 'response'})},
    {id: 'inscription-lecture', label: 'Clé avec la réponse branchée', view: () => enrolling({step: 'response', reading: true})},
    {id: 'inscription-autre', label: 'Réponse pour un autre ordinateur', view: () => enrolling({step: 'response', error: 'Cette réponse est pour un autre ordinateur. Vérifiez le code avec votre service informatique.'})},
    {id: 'inscription-expiree', label: 'Réponse expirée', view: () => enrolling({step: 'write', error: 'Cette réponse a expiré, refaites la demande. Cet ordinateur indique le 22/12/2026 à 10:42 : si ce n’est pas l’heure qu’il est, faites-la corriger par votre service informatique.'})},
    {id: 'inscription-application', label: 'Application après une coupure', view: () => enrolling({step: 'applying'})},
    {id: 'inscription-prete', label: 'Ordinateur prêt', view: () => enrolling({step: 'ready'})},
  ]},
  {group: 'Connexion', items: [
    {id: 'connexion-chargement', label: 'Chargement', render: () => <StartLoading/>},
    {id: 'connexion-indisponible', label: 'Pas encore prêt', view: () => ({mode: 'unavailable'})},
    {id: 'connexion-impossible', label: 'Espace indisponible', view: () => ({mode: 'missing'})},
    {id: 'connexion-creation', label: 'Choisir son code de déverrouillage', view: () => ({mode: 'create'})},
    {id: 'connexion', label: 'Code à taper', view: () => ({})},
    {id: 'connexion-session', label: 'Session ajoutée à un Linux', view: () => ({personName: 'Camille Martin'})},
    {id: 'connexion-cle', label: 'Clé de sécurité, lue puis son code', view: () => ({key: true})},
    {id: 'connexion-cle-absente', label: 'Clé de sécurité absente', view: () => ({key: true}), keyCheck: {plugged: 'none'}},
    {id: 'connexion-cle-plusieurs', label: 'Plusieurs clés de sécurité', view: () => ({key: true}), keyCheck: {plugged: 'several'}},
    {id: 'connexion-batterie', label: 'Batterie trop faible', view: () => ({battery: {warning: 15, shutdown: 5, low: true, offAt: Date.now() + 60_000, turningOff: false, forcedAt: 0}})},
    {id: 'connexion-extinction', label: 'Écran laissé seul, dernière minute', view: () => ({startOffAt: Date.now() + 45_000})},
    {id: 'connexion-cle-erreur', label: 'Trop de codes faux de suite sur la clé', view: () => ({key: true}), keyCheck: {plugged: 'one', error: 'Après plusieurs codes faux, votre clé de sécurité doit être rebranchée : retirez-la, rebranchez-la, puis réessayez.'}},
    {id: 'connexion-erreur', label: 'Code faux', view: () => ({error: wrongSecret})},
    {id: 'connexion-attente', label: 'Trop d’essais', view: () => ({error: wrongSecret, retryAfter: Math.floor(Date.now() / 1000) + 5 * 60})},
    {id: 'connexion-administrateur', label: 'Code oublié, l’administrateur récupère', view: () => ({administratorRecovers: true})},
    {id: 'connexion-tpm', label: 'Trop d’essais sur l’ordinateur', view: () => ({error: 'Trop d’essais sur cet ordinateur : réessayez dans quelques minutes.', tpmWaiting: true})},
    {id: 'connexion-provisoire', label: 'Protection du démarrage pas active', view: () => ({provisionalLock: true})},
    {id: 'connexion-disque-echec', label: 'Protection du disque en échec', view: () => ({provisionalLock: true, firstStartFailed: true})},
    {id: 'qui', label: 'Qui êtes-vous ?', view: () => ({mode: 'who', persons: [{id: '5f0c1a2b3d4e6f70', name: 'Camille'}, {id: '81a2b3c4d5e6f708', name: 'Léo'}, {id: 'c3d4e5f60718293a', name: 'Inès'}]})},
    {id: 'nouveau-code', label: 'Nouveau code de secours', view: () => ({mode: 'recovered', recoveryCode: fakeCode})},
  ]},
  {group: 'Reprise', items: [
    {id: 'reprise', label: 'Reprise en cours', view: () => ({mode: 'restore', moving: true, importPending: true, canCancelImport: true, done: 4, total: 10})},
    {id: 'reprise-interrompue', label: 'Reprise interrompue', view: () => ({mode: 'restore', importPending: true, error: 'La reprise des données n’est pas disponible.'})},
    {id: 'reprise-fin', label: 'Reprise faite, des réglages non repris', view: () => ({mode: 'importNotice'})},
  ]},
  {group: 'Verrouillage', items: [
    {id: 'verrou', label: 'Une seule personne', view: () => ({mode: 'locked', lockDeadline: Date.now() + 42 * 60_000})},
    {id: 'verrou-personne', label: 'Plusieurs personnes', view: () => ({mode: 'locked', person: '81a2b3c4d5e6f708', personName: 'Camille', lockDeadline: Date.now() + 42 * 60_000})},
    {id: 'verrou-cle', label: 'Clé de sécurité, lue puis son code', view: () => ({mode: 'locked', key: true, lockDeadline: Date.now() + 42 * 60_000})},
    {id: 'verrou-erreur', label: 'Code faux', view: () => ({mode: 'locked', error: wrongSecret, lockDeadline: Date.now() + 42 * 60_000})},
    {id: 'verrou-attente', label: 'Une tâche se termine avant la protection', view: () => ({mode: 'locked', lockWaiting: true, lockDeadline: Date.now() + 42 * 60_000})},
    {id: 'verrou-tpm', label: 'Trop d’essais sur l’ordinateur', view: () => ({mode: 'locked', error: 'Trop d’essais sur cet ordinateur : réessayez dans quelques minutes.', tpmWaiting: true, lockDeadline: Date.now() + 42 * 60_000})},
    {id: 'verrou-batterie', label: 'Batterie presque vide', view: () => ({mode: 'locked', lockDeadline: Date.now() + 42 * 60_000, battery: {warning: 15, shutdown: 5, low: true, offAt: Date.now() + 45_000, turningOff: false, forcedAt: 0}})},
    {id: 'verrou-extinction', label: 'Extinction pour la batterie', view: () => ({mode: 'locked', lockDeadline: Date.now() + 42 * 60_000, battery: {warning: 15, shutdown: 5, low: true, offAt: 0, turningOff: true, forcedAt: Date.now() + 120_000}})},
    {id: 'verrou-pause', label: 'Ordinateur en pause, capot fermé', render: () => <LockedStart view={{...view, mode: 'locked'}} setView={() => {}} calls={startCall} framed><PausedNotice/></LockedStart>},

    {id: 'verrou-inactivite', label: 'Avant le verrouillage automatique', render: () => <>
      <FullWindowDecor/><div className="fixed inset-0 z-50"><IdleWarning/></div>
    </>},
  ]},
  {group: 'Extinction', items: [
    {id: 'extinction-fermeture', label: 'Fermeture des îlots', render: shutdown({kind: 'closing', names: ['Travail', 'Windows']})},
    {id: 'extinction-personne', label: 'Fermeture des îlots, plusieurs personnes', render: shutdown({kind: 'closing', names: ['Travail', 'Windows']}, 'off', true, '81a2b3c4d5e6f708')},
    {id: 'extinction-bloque', label: 'Un îlot ne se ferme pas', render: shutdown({kind: 'stuck', names: ['Windows']})},
    {id: 'extinction-fin', label: 'Extinction', render: shutdown({kind: 'ending'})},
    {id: 'redemarrage-fin', label: 'Redémarrage', render: shutdown({kind: 'ending'}, 'restart')},
    {id: 'session-fermeture', label: 'Fermeture de la session', render: shutdown({kind: 'closing', names: ['Travail']}, 'session')},
  ]},
  {group: 'Nouveau clavier', items: [
    {id: 'clavier', label: 'Sur la grande fenêtre, code à taper', render: keyboardOverWindow()},
    {id: 'clavier-saisie', label: 'Sur la grande fenêtre, deux chiffres tapés', render: keyboardOverWindow({typed: '48'})},
    {id: 'clavier-erreur', label: 'Sur la grande fenêtre, code erroné', render: keyboardOverWindow({code: '715204', failures: 1})},
    {id: 'clavier-bloque', label: 'Sur la grande fenêtre, trop de codes erronés', render: keyboardOverWindow({code: '', failures: 5})},
    {id: 'clavier-verrou', label: 'Écran verrouillé, code à taper', render: keyboardOverLock()},
    {id: 'clavier-verrou-saisie', label: 'Écran verrouillé, quatre chiffres tapés', render: keyboardOverLock({typed: '4829'})},
    {id: 'clavier-demarrage', label: 'Démarrage, code à taper', view: () => ({keyboards: waitingKeyboard()})},
    {id: 'clavier-demarrage-personnes', label: 'Démarrage, qui êtes-vous ?', view: () => ({mode: 'who', persons: [{id: '5f0c1a2b3d4e6f70', name: 'Camille'}, {id: '81a2b3c4d5e6f708', name: 'Léo'}], keyboards: waitingKeyboard()})},
  ]},
  {group: 'Autre écran', items: [
    {id: 'autre-demarrage', label: 'Au démarrage', render: otherScreen(<OtherScreenMessage start/>)},
    {id: 'autre-libre', label: 'Écran libre', render: otherScreen(<OtherScreenMessage/>)},
    {id: 'autre-ilot', label: 'Îlot ouvert', render: otherScreen(<OtherScreenMessage islet="Internet"/>)},
    {id: 'autre-verrou', label: 'Ordinateur verrouillé', render: otherScreen(<OtherScreenMessage locked/>)},
  ]},
  {group: 'Affichage', items: [
    {id: 'erreur-affichage', label: 'Un problème est survenu', render: () => <PageFailure retry={() => location.reload()}/>},
    {id: 'numero-principal', label: 'Numéro sur la grande fenêtre', render: () => <>
      <FullWindowDecor/><ScreenNumber dim number={1} label="Écran intégré"/>
    </>},
    {id: 'numero-autre', label: 'Numéro sur l’autre écran', render: () => <Veil><ScreenNumber number={2} label="Écran externe"/></Veil>},
  ]},
];
const all = screens.flatMap(s => s.items);
const fakeCode = '7KQ4M2XD9PLAR6TE3HWNB8VC';


// The screen chosen, by the address: preview.html#connexion, and
// preview.html#connexion&organisation with the organisation.
const [hashScreen, ...hashOptions] = location.hash.slice(1).split('&');
const chosen = () => all.find(s => s.id === hashScreen) ?? all[0];
// The page of the screen shown, its variants in the second list.
const group = () => screens.find(s => s.items.includes(chosen()))!;
const withOrganization = hashOptions.includes('organisation');
let view: VaultView = {...base, ...(withOrganization ? {organization} : {}), ...chosen().view?.()};
const show = (id: string, org: boolean) => { location.hash = org ? `${id}&organisation` : id; location.reload(); };

const later = <T,>(value: T, ms = 600) => new Promise<T>(resolve => setTimeout(() => resolve(value), ms));

// A drawing that has the size of a QR code, not its content: the real
// one is drawn by osixia-atoll-ui.
function fakeQR() {
  let path = '';
  for (let y = 0; y < 25; y++) for (let x = 0; x < 25; x++) if ((x * 7 + y * 13 + x * y) % 3 === 0) path += `M${x} ${y}h1v1H${x}z`;
  return {size: 25, path};
}

// The answers of osixia-atoll-ui to the page, played: the next screen, an error,
// or the same view when the real window would close.
export function previewCall(method: string, ...args: unknown[]): Promise<unknown> {
  const set = (next: Partial<VaultView>) => (view = {...view, ...next});
  switch (method) {
    case 'State': return Promise.resolve(view);
    case 'SetKeyboard': return Promise.resolve(set({keyboard: String(args[0])}));
    // No voice in the preview: the reader follows the focus, silent.
    case 'SetScreenReader': return Promise.resolve(set({accessibility: {...view.accessibility, screenReader: !!args[0]}}));
    case 'SetVoiceSpeed': return Promise.resolve(set({accessibility: {...view.accessibility, voiceSpeed: Number(args[0])}}));
    case 'SetHighContrast': return Promise.resolve(set({accessibility: {...view.accessibility, highContrast: !!args[0]}}));
    case 'Speak': return Promise.resolve();
    case 'Admit': return later(set(String(args[0]).trim() === '' ? {error: wrongCode} : {admitted: true, error: ''}));
    case 'Open': return later(set({error: wrongSecret}));
    case 'Recover': return later(set({mode: 'recovered', recoveryCode: fakeCode, error: ''}));
    case 'RecoveryCode': return later(set({recoveryCode: fakeCode}), 300);
    case 'RecoveryQR': return Promise.resolve(fakeQR());
    case 'Choose': return later(set({mode: 'open', persons: null, error: ''}));
    // The key of the screen, by default one alone without code: at once
    // none or several, one being read otherwise, then what was read, then
    // no change.
    case 'CheckKey': {
      const seen = args[0] as KeyCheck;
      const read: KeyCheck = {plugged: 'one', hasCode: false, reading: false, error: '', inIslets: [], ...chosen().keyCheck};
      if (seen.plugged === '') return Promise.resolve(read.plugged === 'one' ? {...read, hasCode: false, error: '', reading: true} : read);
      return seen.reading ? later(read, 3000) : new Promise(() => {});
    }
    // A key with a file, one taken: the window would start again.
    case 'OrganizationFiles': return later({files: [{busId: '1-1', path: '/osixia-atoll.atollorg', size: 512, name: 'osixia-atoll.atollorg', device: 'Stockage USB'}], unreadable: []}, 600);
    case 'UseOrganizationFile': return later(view);
    // The request written, the key read: a response for this computer, the
    // computer ready.
    case 'WriteEnrollmentRequest': return later(set({enrollment: {step: 'response', code: view.enrollment?.code ?? '', error: '', reading: false}}), 900);
    case 'ReadEnrollmentResponse': return later(set({enrollment: {step: 'ready', code: view.enrollment?.code ?? '', error: '', reading: false}}), 2000);
    case 'ResetTPM': return later(set(String(args[0]) === '' ? {error: 'Ce n’est pas le code de l’administrateur.'} : {tpmWaiting: false, error: ''}));
    default: return later(view);
  }
}

// The screen of the interface chosen, drawn alone in place of the vault.
export const previewScreen = (): ReactNode => chosen().render?.() ?? null;

// The screen before or after the one shown, round the list.
const step = (by: number) => show(all[(all.indexOf(chosen()) + by + all.length) % all.length].id, withOrganization);

// The page and its screen shown, and whether an organisation manages the computer, to
// change at the top of the preview, above the window and the screen of the
// shutdown (z-[60]); the previous and next screens also by Page up and
// Page down, keys no screen uses.
export function PreviewPicker() {
  useEffect(() => {
    const key = (event: KeyboardEvent) => {
      if (event.key !== 'PageUp' && event.key !== 'PageDown') return;
      event.preventDefault();
      step(event.key === 'PageUp' ? -1 : 1);
    };
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, []);
  return <div className="fixed bottom-1.5 left-1/2 z-[70] flex -translate-x-1/2 items-center gap-2 rounded-lg border bg-background/90 p-1 pl-3 text-sm shadow-lg">
    <span className="text-muted-foreground">Aperçu</span>
    <Button variant="ghost" size="icon" className="size-7" aria-label="Écran précédent" onClick={() => step(-1)}><ChevronLeft/></Button>
    <Select value={group().group} onValueChange={g => show(screens.find(s => s.group === g)!.items[0].id, withOrganization)}>
      <SelectTrigger aria-label="Page de l’aperçu" className="h-7 w-44"><SelectValue/></SelectTrigger>
      <SelectContent className="z-[70]">{screens.map(s => <SelectItem key={s.group} value={s.group}>{s.group}</SelectItem>)}</SelectContent>
    </Select>
    <Select value={chosen().id} onValueChange={id => show(id, withOrganization)}>
      <SelectTrigger aria-label="Écran de l’aperçu" className="h-7 w-80"><SelectValue/></SelectTrigger>
      <SelectContent className="z-[70]">{group().items.map(i => <SelectItem key={i.id} value={i.id}>{i.label}</SelectItem>)}</SelectContent>
    </Select>
    <Button variant="ghost" size="icon" className="size-7" aria-label="Écran suivant" onClick={() => step(1)}><ChevronRight/></Button>
    <div className="flex items-center gap-2 px-2">
      <Switch id="preview-organization" checked={withOrganization} onCheckedChange={on => show(chosen().id, on)}/>
      <Label htmlFor="preview-organization" className="font-normal">Organisation</Label>
    </div>
  </div>;
}
