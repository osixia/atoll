import { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, Check, Mail, Phone, RotateCcw, TriangleAlert, CircleAlert } from 'lucide-react';
import { administrationShown } from '@/lib/admin';
import { size } from '@/components/add-islet-dialog';
import { setBy } from '@/lib/organization';
import { api, type AboutComponent, type AboutReport, type AboutStatus, type Panel, type State } from '@/bridge';
import { secureSummary } from '@/components/network-control';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { RestartDialog } from '@/components/restart-update';
import { TileButton, tileClass } from '@/components/page-tile';
import { Clock } from '@/components/clock';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import { cn } from '@/lib/utils';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// The state of an element, in words, and whether it is a problem.
const statuses: Record<AboutStatus, {label: string; tone?: 'bad' | 'warn'}> = {
  ready: {label: 'En service'},
  off: {label: 'Arrêté'},
  starting: {label: 'Mise en route'},
  stopping: {label: 'Arrêt en cours'},
  failed: {label: 'En échec', tone: 'bad'},
  unavailable: {label: 'Ne répond pas', tone: 'bad'},
  disabled: {label: 'Non utilisé'},
  unknown: {label: 'État indisponible', tone: 'warn'},
};
const statusOf = (c: AboutComponent) => statuses[c.state] ?? statuses.unknown;
const toneText = (tone?: 'bad' | 'warn') => tone === 'bad' ? 'text-destructive' : tone === 'warn' ? 'text-warning' : 'text-muted-foreground';

// What goes wrong first, in one sentence, with what to do and, when it
// helps, a button. Which problem comes first, and whether it is grave, is
// osixia-atoll-ui's (state.problem, about.FirstProblem), the same as the
// anomaly of the bars (ARCHITECTURE.md 10.7): here only its words.
interface Problem { tone: 'bad' | 'warn'; text: string; advice: string; action?: {label: string; run(): Promise<void>; free?: boolean}; restart?: boolean; more?: {label: string; run(): Promise<void>} }
// Whom to turn to: the help desk of the organisation when it is known,
// else the administrator of this computer.
export const helpWords = (state: State) => state.organization?.support ? 'contactez votre assistance' : 'demandez à l’administrateur';
// What an open islet that does not answer lacks, here and on its page.
export const silentText = 'Il est ouvert, mais sans réseau ni périphériques tant qu’il ne répond pas. Une grosse mise à jour peut le ralentir.';
// An islet whose network could not be plugged, a device it did not get.
export const networklessTitle = (name: string) => `Le réseau de ${name} n’a pas pu être branché`;
export const networklessText = 'Cet ordinateur réessaie tout seul chaque minute. Si cela dure, fermez l’îlot, puis rouvrez-le.';
export const deviceFailedTitle = (device: string, name: string) => `« ${device} » n’a pas pu être donné à ${name}`;
export const deviceFailedText = 'Débranchez ce périphérique, puis rebranchez-le.';
// The network settings of the person do not read (ARCHITECTURE.md 9).
export const settingsUnreadTitle = 'Vos réglages du réseau ne peuvent pas être lus';
export const settingsUnreadText = (state: State) => `Par sécurité, vos îlots n’ont pas de réseau. Redémarrez cet ordinateur. Si cela recommence, ${helpWords(state)}.`;
// An islet paused because the computer has almost no room left.
export const roomPausedText = 'Il ne reste presque plus de place sur cet ordinateur. Votre travail est gardé. Vous pouvez le rouvrir pour y supprimer des fichiers.';
// Where room is freed: the updates page, for who finds something there.
export function freeRoom(state: State) {
  const see = (label: string) => ({label, run: () => api().ShowPanel('updates')});
  if (administrationShown(state)) return see('Libérer de la place');
  return state.isletUpdates?.previous?.length ? see('Voir les anciennes versions') : undefined;
}
function firstProblem(state: State): Problem | null {
  const problem = state.problem;
  if (!problem) return null;
  const help = helpWords(state);
  const tone = problem.bad ? 'bad' as const : 'warn' as const;
  const seeNetwork = {label: 'Voir le réseau', run: () => api().OpenMini('wifi')};
  switch (problem.kind) {
    case 'broken': return {tone, text: `${problem.name} ${problem.state === 'failed' ? 'ne fonctionne pas' : 'ne répond pas'}.`, advice: `Redémarrez cet ordinateur. Si cela recommence, ${help}.`};
    // Libvirt no longer answers (ARCHITECTURE.md 10.7, « Ordinateur
    // bloqué »): neither waiting nor trying again helps.
    case 'blocked': return {tone, text: 'Cet ordinateur est bloqué et doit redémarrer.', advice: `Internet, les périphériques et les îlots peuvent ne plus marcher. Enregistrez votre travail, puis redémarrez. Si cela recommence, ${help}.`, restart: true};
    // On our ISO, the lock of the modules not set (ARCHITECTURE.md 6.0.1):
    // a restart sets it again.
    case 'modules': return {tone, text: 'La protection de cet ordinateur est réduite.', advice: `Redémarrez cet ordinateur. Si cela recommence, ${help}.`};
    // In an added session, AppArmor off on the Linux of the person
    // (ARCHITECTURE.md 10): the islets open, less protected, until it is
    // turned on again at the start of Linux.
    case 'apparmor': return {tone, text: 'Une protection des îlots est coupée sur cet ordinateur.', advice: `Les îlots s’ouvrent, mais sont moins bien protégés. Réactivez AppArmor au démarrage de Linux, ou ${help}.`};
    // The agent refuses every islet: a setting of this computer gives the
    // account of the session too much on them (ARCHITECTURE.md 11.1); no
    // restart changes it.
    case 'islets': return {tone, text: 'Les îlots ne peuvent pas s’ouvrir.', advice: `Un réglage de cet ordinateur les en empêche, par sécurité : ${help}.`};
    // The VPN VM or the firewall VM without its image, which no restart
    // brings: the islets run without network (ARCHITECTURE.md 11.6.5).
    case 'missing': return {tone, text: 'Le réseau des îlots n’est pas installé sur cet ordinateur.', advice: `${help[0].toUpperCase()}${help.slice(1)}.`};
    case 'airplane': return state.policyImposed?.airplane
      ? {tone, text: 'Le mode avion est activé.', advice: `Le Wi-Fi et le Bluetooth sont coupés ${setBy(state, ['wifi', 'bluetooth'])}.`}
      : {tone, text: 'Le mode avion est activé.', advice: 'Le Wi-Fi et le Bluetooth sont coupés.', action: {label: 'Désactiver', run: () => api().SetAirplaneMode(false)}};
    case 'offline': return {tone, text: 'Cet ordinateur n’a pas de réseau.', advice: 'Choisissez un Wi-Fi ou branchez un câble.', more: seeNetwork};
    case 'tunnels': return {tone, text: 'Un réseau privé ne marche pas.', advice: (secureSummary(state)?.text ?? '').replace(/^Elle ne fonctionne pas\. /, ''), action: {label: 'Réessayer', run: () => api().RetryTunnels()}, more: seeNetwork};
    // No restart brings back a damaged file: the help is the way out.
    case 'network-unread': return {tone, text: `${settingsUnreadTitle}.`, advice: settingsUnreadText(state)};
    // An open islet its system does not start in, or too slowly: kept
    // without network nor devices until it answers (ARCHITECTURE.md 11.1).
    case 'islet': return {tone, text: `${problem.name} ne répond pas.`, advice: `${silentText} Fermez-le, puis rouvrez-le. Si cela recommence, ${help}.`, more: {label: `Voir ${problem.name}`, run: () => api().ShowPanel(problem.component as Panel)}};
    case 'islet-network': return {tone, text: `${networklessTitle(problem.name ?? '')}.`, advice: networklessText, more: {label: `Voir ${problem.name}`, run: () => api().ShowPanel(problem.component as Panel)}};
    case 'islet-device': return {tone, text: `${deviceFailedTitle(problem.device ?? '', problem.name ?? '')}.`, advice: deviceFailedText, more: {label: `Voir ${problem.name}`, run: () => api().ShowPanel(problem.component as Panel)}};
    // Little room left, then almost none (ARCHITECTURE.md 11.2.3): nothing
    // is deleted without the person.
    case 'storage-low': return {tone, text: `Il reste peu de place ${problem.ownSpace ? 'dans votre espace' : 'sur cet ordinateur'} : ${size(problem.free ?? 0)}.`, advice: `Supprimez des sauvegardes, d’anciennes versions ou des fichiers dans vos îlots. Si cela ne suffit pas, ${help}.`, more: freeRoom(state)};
    case 'storage-full': return {tone, text: `Il ne reste presque plus de place ${problem.ownSpace ? 'dans votre espace' : 'sur cet ordinateur'} : ${size(problem.free ?? 0)}.`,
      advice: `${state.storagePaused?.length ? 'Vos îlots sont en pause pour protéger votre travail. ' : ''}Supprimez des sauvegardes ou d’anciennes versions, ou ouvrez un îlot à la fois pour y supprimer des fichiers. Si cela ne suffit pas, ${help}.`, more: freeRoom(state)};
    // An authenticated disk refused a sector, damaged or changed
    // (ARCHITECTURE.md 6.0.1): a file may no longer open.
    case 'disk': return {tone, text: 'Une partie du disque de cet ordinateur est abîmée ou a été modifiée.', advice: `Des fichiers peuvent ne plus s’ouvrir. Copiez votre travail important ailleurs, puis ${help}.`};
    // The journal of the computer no longer written (ARCHITECTURE.md
    // 13.2): nothing is refused.
    case 'journal': return {tone, text: 'Cet ordinateur ne garde plus la trace de ce qui s’y passe.', advice: `Vous pouvez continuer à travailler. Dès que possible, redémarrez-le. Si cela recommence, ${help}.`};
    // Back to the version before, by itself or as asked: what that version
    // could not read is as before the update (ARCHITECTURE.md 13.3).
    case 'returned': return {tone, text: 'Cet ordinateur est revenu à la version précédente d’Atoll. Des changements récents ont été perdus.', advice: `Vérifiez vos îlots et vos réglages. S’il manque quelque chose, ${help}.`};
    case 'storage-unread': return {tone, text: 'La place qui reste sur cet ordinateur ne peut pas être lue.', advice: `Redémarrez cet ordinateur. Si cela recommence, ${help}.`};
    case 'unsupported': return {tone, text: 'Cette version de Linux n’est pas encore prise en charge par Atoll.', advice: 'Certaines fonctions peuvent ne pas marcher.'};
  }
  return null;
}

// The report of the computer, read when the view opens and when it shows
// again, never on a timer: the page asks again only on its own button.
export function useReport() {
  const [report, setReport] = useState<AboutReport | null>(null);
  const [failed, setFailed] = useState(false);
  const mounted = useRef(true);
  const read = useCallback(async () => {
    if (document.visibilityState === 'hidden') return;
    try {
      const next = await api().About();
      if (mounted.current && next.checkedAt > 0) { setReport(next); setFailed(false); }
    } catch {
      if (mounted.current) setFailed(true);
    }
  }, []);
  useEffect(() => {
    mounted.current = true;
    void read();
    const visible = () => { if (document.visibilityState === 'visible') void read(); };
    document.addEventListener('visibilitychange', visible);
    return () => { mounted.current = false; document.removeEventListener('visibilitychange', visible); };
  }, [read]);
  return {report, failed};
}

// How many elements were looked at, or are to check.
const countWords = (n: number, words: string) => `${n} élément${n > 1 ? 's' : ''} ${words}`;

// The square of the state in the compact view, tinted, and its disc on the
// page, full as that of the person; the amber stays away from the orange of
// Osixia, which that disc may take.
const tints = {fine: 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400', warn: 'bg-warning/15 text-warning', bad: 'bg-destructive/15 text-destructive'};
const discs = {fine: 'from-emerald-400 via-emerald-600 to-teal-700', warn: 'from-amber-300 via-amber-500 to-yellow-700', bad: 'from-rose-400 via-rose-600 to-rose-800'};

// Whether things go well, in one sentence, with what to do and its buttons,
// tinted by how serious it is: a banner in the compact view, on the page a
// tall tile (navigate), which opens the details. With a problem, only its
// button opens them, beside those that help.
export function StateBanner({state, report, failed, busy, run, navigate, className}: {state: State; report: AboutReport | null; failed: boolean; busy: boolean; run: Run; navigate?(panel: Panel): void; className?: string}) {
  const problem = firstProblem(state);
  const [restarting, setRestarting] = useState(false);
  const support = state.organization?.support;
  const compact = !navigate;
  // An element whose state is not known is no problem of its own: the tile
  // counts it, and its page names it.
  const check = compact || problem || failed ? 0 : (report?.components ?? []).filter(c => statusOf(c).tone).length;
  const tone = problem?.tone ?? (failed || check ? 'warn' : 'fine');
  if (!report && !failed) return <Skeleton className={cn('w-full', compact ? 'h-18 rounded-2xl' : 'h-full min-h-64 rounded-3xl', className)}/>;
  const content = <>
    <span className={cn('relative flex shrink-0 items-center justify-center', compact ? 'size-9 self-start rounded-xl [&_svg]:size-4.5' : 'osixia-atoll-state-disc mb-5 size-24 rounded-full bg-linear-135 text-white [&_svg]:size-12 [&_svg]:overflow-visible', (compact ? tints : discs)[tone])}>
      {tone === 'fine' ? <Check className="osixia-atoll-state-check" strokeWidth={2.2}/> : tone === 'bad' ? <TriangleAlert className="osixia-atoll-state-alert"/> : <CircleAlert className="osixia-atoll-state-alert"/>}
      {/* Seen only when the tile is hovered or focused (styles.css). */}
      {!compact && <Activity aria-hidden="true" className="osixia-atoll-state-pulse absolute" strokeWidth={2.2}/>}
    </span>
    <span className={cn('grid min-w-0', compact ? 'flex-1 gap-0.5' : 'gap-1')}>
      <span className={cn('font-semibold tracking-tight', !compact && 'text-xl text-balance')}>{problem?.text ?? (failed ? 'L’état de cet ordinateur ne peut pas être lu.' : check ? `${countWords(check, 'à vérifier')}.` : 'Tout fonctionne.')}</span>
      <span className={cn('text-sm text-muted-foreground', !compact && 'text-pretty')}>{problem?.advice ?? (failed ? `Réessayez dans un moment. Si cela continue, ${helpWords(state)}.` : check ? 'Voir les détails' : !compact ? countWords(report!.components.length, report!.components.length > 1 ? 'vérifiés' : 'vérifié') : support ? 'Si quelque chose vous gêne quand même, contactez votre assistance.' : 'Une question ? Les plus fréquentes ont leur réponse dans la page À propos.')}</span>
    </span>
  </>;
  const tile = 'items-center justify-center text-center';
  if (navigate && !problem && !failed) return <TileButton panel="details" motion="state" notice={check ? {kind: 'warning', text: ''} : undefined} navigate={navigate} className={cn(tile, className)}>{content}</TileButton>;
  return <section aria-label="État de cet ordinateur" data-icon-motion={compact ? undefined : 'state'} className={cn('flex', compact ? 'flex-wrap items-center gap-3 rounded-2xl bg-linear-to-r p-4' : cn(tileClass, 'flex-col', tile),
    tone === 'bad' ? (compact ? 'from-destructive/15 to-destructive/5' : 'ring-1 ring-destructive/60 ring-inset')
      : tone === 'warn' ? (compact ? 'from-warning/15 to-warning/5' : 'ring-1 ring-warning/60 ring-inset') : 'from-emerald-500/12 to-emerald-500/3', className)}>
    {content}
    {(problem?.action || problem?.restart || problem?.more || navigate && report) && <div className={cn('flex flex-wrap gap-2', compact ? 'w-full justify-end' : 'mt-4 justify-center')}>
      {problem?.action && !compact && <Button size="sm" disabled={busy} onClick={() => void run(problem.action!.run)}>{problem.action.label}</Button>}
      {problem?.more && <Button variant="ghost" size="sm" onClick={() => void run(problem.more!.run)}>{problem.more.label}</Button>}
      {problem?.action && compact && <Button size="sm" disabled={busy} onClick={() => void run(problem.action!.run)}>{problem.action.label}</Button>}
      {problem?.restart && <Button size="sm" disabled={busy} onClick={() => setRestarting(true)}><RotateCcw/>Redémarrer</Button>}
      {navigate && report && <Button variant="ghost" size="sm" onClick={() => navigate('details')}>Voir les détails</Button>}
    </div>}
    {problem?.restart && <RestartDialog open={restarting} onOpenChange={setRestarting} state={state} busy={busy} run={run}/>}
  </section>;
}

// Whom to call, as the organisation gives it: its logo or its initial, its
// name and hours, then its phone and email, the same size; in the tile of the
// page, on its own layer in the compact view. Plain text that
// can be selected, never a link: this computer has no browser, and its
// clipboard reaches no islet. Nothing without an assistance. The request of
// help (ARCHITECTURE.md 7.3) waits for the MDM.
export function SupportCard({state, compact = false, className}: {state: State; compact?: boolean; className?: string}) {
  const organization = state.organization;
  const support = organization?.support;
  if (!support) return null;
  const name = support.name || organization?.name || '';
  return <div className={cn('grid', compact ? 'gap-3.5 rounded-2xl bg-foreground/[0.045] p-4' : 'gap-3.5', className)}>
    <div className="flex items-center gap-3.5">
      {organization?.logo
        ? <img src={organization.logo} alt="" className="size-11 shrink-0 rounded-xl object-contain"/>
        : <span aria-hidden="true" className="flex size-11 shrink-0 items-center justify-center rounded-xl bg-linear-135 from-violet-500 to-violet-700 text-lg font-bold text-white">{name.slice(0, 1).toUpperCase()}</span>}
      <div className="grid min-w-0 gap-0.5">
        {name && <p className="font-semibold">{name}</p>}
        {support.hours && <p className="text-sm text-muted-foreground">{support.hours}</p>}
      </div>
    </div>
    {(support.phone || support.email) && <div className="grid gap-2.5 text-sm [&_svg]:size-4.5 [&_svg]:shrink-0 [&_svg]:text-muted-foreground">
      {support.phone && <p className="flex items-center gap-2.5"><Phone aria-label="Téléphone"/><span className="tabular-nums select-text">{support.phone}</span></p>}
      {support.email && <p className="flex items-center gap-2.5"><Mail aria-label="E-mail"/><span className="break-all select-text">{support.email}</span></p>}
    </div>}
  </div>;
}

// What a help desk asks first, to read out; no title, each row says what
// it is, with an organisation or without.
export function ComputerFacts({state, report}: {state: State; report: AboutReport | null}) {
  const version = report?.components.find(c => c.id === 'osixia-atoll-ui')?.version;
  return <SettingsGroup aria-label="Cet ordinateur" className="h-full rounded-3xl">
    <SettingsRow className="min-h-11 flex-1" title={<span className="select-text">{state.publicName || 'Sans nom'}</span>} description="Nom de cet ordinateur"/>
    <SettingsRow className="min-h-11 flex-1" title={<span className="tabular-nums select-text">{version ?? '…'}</span>} description="Version d’Osixia Atoll"/>
    <SettingsRow className="min-h-11 flex-1" title={<Clock/>} description="Heure de cet ordinateur"/>
  </SettingsGroup>;
}

// The page « Détails »: each element of the computer and its state in words,
// the problems first. Identifiers, versions and fingerprints are not shown.
export function DetailsPage({state}: {state: State}) {
  const {report, failed} = useReport();
  if (!report) return failed ? <p className="text-sm text-muted-foreground">L’état de cet ordinateur ne peut pas être lu. Réessayez dans un moment. Si cela continue, {helpWords(state)}.</p> : <Skeleton className="h-64 w-full rounded-2xl"/>;
  const problems = report.components.filter(c => statusOf(c).tone);
  return <SettingsGroup>
    {[...problems, ...report.components.filter(c => !statusOf(c).tone)].map(c => <SettingsRow key={c.id} title={c.name} description={statusOf(c).tone && c.description}>
      <span className={cn('text-sm', toneText(statusOf(c).tone))}>{statusOf(c).label}</span>
    </SettingsRow>)}
  </SettingsGroup>;
}
