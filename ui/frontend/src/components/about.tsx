import { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, Check, ChevronDown, Mail, Phone, TriangleAlert, CircleAlert } from 'lucide-react';
import { administrationShown } from '@/lib/admin';
import { size } from '@/components/add-islet-dialog';
import { setBy } from '@/lib/organization';
import { api, type AboutComponent, type AboutReport, type AboutStatus, type Panel, type State } from '@/bridge';
import { secureSummary } from '@/components/network-control';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { Clock } from '@/components/clock';
import { Button } from '@/components/ui/button';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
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
interface Problem { tone: 'bad' | 'warn'; text: string; advice: string; action?: {label: string; run(): Promise<void>; free?: boolean}; more?: {label: string; run(): Promise<void>} }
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

// Whether things go well, in one sentence, with what to do and its buttons;
// across the page, tinted by how serious it is.
export function StateBanner({state, report, failed, busy, run, compact = false}: {state: State; report: AboutReport | null; failed: boolean; busy: boolean; run: Run; compact?: boolean}) {
  const problem = firstProblem(state);
  const support = state.organization?.support;
  const tone = problem?.tone ?? (failed ? 'warn' : 'fine');
  if (!report && !failed) return <Skeleton className={cn('w-full rounded-2xl', compact ? 'h-18' : 'h-21')}/>;
  return <section aria-label="État de cet ordinateur" className={cn('flex flex-wrap items-center rounded-2xl bg-linear-to-r', compact ? 'gap-3 p-4' : 'gap-4 p-5',
    tone === 'bad' ? 'from-destructive/15 to-destructive/5' : tone === 'warn' ? 'from-warning/15 to-warning/5' : 'from-emerald-500/12 to-emerald-500/3')}>
    <span className={cn('flex shrink-0 items-center justify-center rounded-xl', compact ? 'size-9 self-start [&_svg]:size-4.5' : 'size-11 [&_svg]:size-5.5',
      tone === 'bad' ? 'bg-destructive/15 text-destructive' : tone === 'warn' ? 'bg-warning/15 text-warning' : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400')}>
      {tone === 'fine' ? <Check strokeWidth={2.2}/> : tone === 'bad' ? <TriangleAlert/> : <CircleAlert/>}
    </span>
    <div className="grid min-w-0 flex-1 gap-0.5">
      <p className={cn('font-semibold tracking-tight', !compact && 'text-lg')}>{problem?.text ?? (failed ? 'L’état de cet ordinateur ne peut pas être lu.' : 'Tout fonctionne.')}</p>
      <p className="text-sm text-muted-foreground">{problem?.advice ?? (failed ? `Réessayez dans un moment. Si cela continue, ${helpWords(state)}.` : support ? 'Si quelque chose vous gêne quand même, contactez votre assistance.' : compact ? 'Une question ? Les plus fréquentes ont leur réponse dans la page À propos.' : 'Une question ? Les plus fréquentes ont leur réponse ci-dessous.')}</p>
    </div>
    {(problem?.action || problem?.more) && <div className={cn('flex flex-wrap gap-2', compact && 'w-full justify-end')}>
      {problem.more && <Button variant="ghost" size={compact ? 'sm' : 'default'} onClick={() => void run(problem.more!.run)}>{problem.more.label}</Button>}
      {problem.action && <Button size={compact ? 'sm' : 'default'} disabled={busy} onClick={() => void run(problem.action!.run)}>{problem.action.label}</Button>}
    </div>}
  </section>;
}

// Whom to call, as the organisation gives it: its logo or its initial, its
// name and hours, then its phone and email, the same size. Plain text that
// can be selected, never a link: this computer has no browser, and its
// clipboard reaches no islet. Nothing without an assistance. The request of
// help (ARCHITECTURE.md 7.3) waits for the MDM.
export function SupportCard({state, compact = false}: {state: State; compact?: boolean}) {
  const organization = state.organization;
  const support = organization?.support;
  if (!support) return null;
  const name = support.name || organization?.name || '';
  return <div className={cn('grid rounded-2xl bg-foreground/[0.045]', compact ? 'gap-3.5 p-4' : 'gap-4.5 p-5')}>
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
  return <SettingsGroup aria-label="Cet ordinateur">
    <SettingsRow className="min-h-11" title={<span className="select-text">{state.publicName || 'Sans nom'}</span>} description="Nom de cet ordinateur"/>
    <SettingsRow className="min-h-11" title={<span className="tabular-nums select-text">{version ?? '…'}</span>} description="Version d’Osixia Atoll"/>
    <SettingsRow className="min-h-11" title={<Clock/>} description="Heure de cet ordinateur"/>
  </SettingsGroup>;
}

// Each element of the computer and its state in words, the problems first;
// folded, how many and whether all work. Identifiers, versions and
// fingerprints are no longer shown.
export function Details({report}: {report: AboutReport | null}) {
  const [open, setOpen] = useState(false);
  const components = report?.components ?? [];
  const problems = components.filter(c => statusOf(c).tone);
  const sorted = [...problems, ...components.filter(c => !statusOf(c).tone)];
  const summary = !report ? 'Lecture…' : problems.length ? `${problems.length} élément${problems.length > 1 ? 's' : ''} à vérifier` : `${components.length} éléments, tous en ordre`;
  return <Collapsible open={open} onOpenChange={setOpen}>
    <CollapsibleTrigger asChild>
      <button type="button" className="flex min-h-13 w-full items-center gap-3.5 px-4 py-2.5 text-left outline-none hover:bg-accent focus-visible:bg-accent">
        <Activity aria-hidden="true" className="size-4 text-muted-foreground"/>
        <span className="grid min-w-0 flex-1"><span className="text-sm font-medium">Détails</span><span className={cn('text-sm', problems.length ? toneText(statusOf(problems[0]).tone) : 'text-muted-foreground')}>{summary}</span></span>
        <ChevronDown aria-hidden="true" className={cn('size-4 text-muted-foreground transition-transform', open && 'rotate-180')}/>
      </button>
    </CollapsibleTrigger>
    <CollapsibleContent>
      <ul className="grid pb-1">{sorted.map(c => <li key={c.id} className="relative flex items-start gap-3 py-2 pr-4 pl-12 before:absolute before:top-0 before:right-0 before:left-12 before:h-px before:bg-border">
        <span className="grid min-w-0 flex-1"><span className="text-sm">{c.name}</span>{statusOf(c).tone && <span className="text-xs text-muted-foreground">{c.description}</span>}</span>
        <span className={cn('shrink-0 text-xs', toneText(statusOf(c).tone))}>{statusOf(c).label}</span>
      </li>)}</ul>
    </CollapsibleContent>
  </Collapsible>;
}

