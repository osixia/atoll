import { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, Check, ChevronDown, Mail, Phone, TriangleAlert, CircleAlert } from 'lucide-react';
import { setBy } from '@/lib/organization';
import { api, type AboutComponent, type AboutReport, type AboutStatus, type State } from '@/bridge';
import { online, secureSummary } from '@/components/network-control';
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
  fallback: {label: 'Mode de secours', tone: 'warn'},
  unknown: {label: 'État indisponible', tone: 'warn'},
};
const statusOf = (c: AboutComponent) => statuses[c.state] ?? statuses.unknown;
const toneText = (tone?: 'bad' | 'warn') => tone === 'bad' ? 'text-destructive' : tone === 'warn' ? 'text-warning' : 'text-muted-foreground';

// What goes wrong first, in one sentence, with what to do and, when it
// helps, a button: the protection of the computer, then its network, its
// private networks, its devices, its sound, and last, a Linux whose version
// this version of Atoll does not declare (ARCHITECTURE.md 13.3).
interface Problem { tone: 'bad' | 'warn'; text: string; advice: string; action?: {label: string; run(): Promise<void>; free?: boolean}; more?: {label: string; run(): Promise<void>} }
// Whom to turn to: the help desk of the organisation when it is known,
// else the administrator of this computer.
const helpWords = (state: State) => state.organization?.support ? 'contactez votre assistance' : 'demandez à l’administrateur';
function firstProblem(state: State, report: AboutReport | null): Problem | null {
  const help = helpWords(state);
  const restart = `Redémarrez cet ordinateur. Si cela recommence, ${help}.`;
  const broken = (ids: string[]) => {
    for (const id of ids) {
      const c = report?.components.find(c => c.id === id);
      if (c && (c.state === 'failed' || c.state === 'unavailable')) return {tone: 'bad' as const, text: `${c.name} ${c.state === 'failed' ? 'ne fonctionne pas' : 'ne répond pas'}.`, advice: restart};
    }
    return null;
  };
  const seeNetwork = {label: 'Voir le réseau', run: () => api().OpenMini('wifi')};
  const usb = report?.components.find(c => c.id === 'usbvm');
  const tunnels = secureSummary(state);
  // A protection whose VM kept failing, the network, the USB or the
  // Bluetooth, the only ones that may fall back: the computer took over,
  // which works but protects less (ARCHITECTURE.md 11.6.5). The firewall and
  // the VPN never do: without them, the islets have no network.
  const fallen = state.holdings?.find(h => h.fallen);
  // The VPN VM or the firewall VM without its image, which no restart
  // brings: the islets run without network (ARCHITECTURE.md 11.6.5).
  const missing: Problem | null = report?.components.some(c => (c.id === 'fwvm' || c.id === 'vpnvm') && c.state === 'unavailable' && !c.fingerprint)
    ? {tone: 'bad', text: 'Le réseau des îlots n’est pas installé sur cet ordinateur.', advice: `${help[0].toUpperCase()}${help.slice(1)}.`} : null;
  const stopped: Problem | null = fallen ? {tone: 'warn', text: 'Une protection s’est arrêtée.', advice: 'Cet ordinateur a repris le relais : tout fonctionne, mais moins protégé.',
    action: {label: 'Réessayer', run: () => api().RetryHolder(fallen.function)}, more: {label: 'Voir la protection', run: () => api().Expand('protection')}} : null;
  // The agent refuses every islet: a setting of this computer gives the
  // account of the session too much on them (ARCHITECTURE.md 11.1); no
  // restart changes it.
  const islets: Problem | null = report?.components.some(c => c.id === 'islets' && c.state === 'failed')
    ? {tone: 'bad', text: 'Les îlots ne peuvent pas s’ouvrir.', advice: `Un réglage de cet ordinateur les en empêche, par sécurité : ${help}.`} : null;
  return broken(['osixia-atoll-agent'])
    ?? islets
    ?? missing
    ?? broken(['fwvm', 'netvm', 'NetworkManager', 'osixia-atoll-guest-gateway'])
    ?? stopped
    ?? (state.airplane ? (state.policyImposed?.airplane ? {tone: 'warn', text: 'Le mode avion est activé.', advice: `Le Wi-Fi et le Bluetooth sont coupés ${setBy(state, ['wifi', 'bluetooth'])}.`}
      : {tone: 'warn', text: 'Le mode avion est activé.', advice: 'Le Wi-Fi et le Bluetooth sont coupés.', action: {label: 'Désactiver', run: () => api().SetAirplaneMode(false)}}) : null)
    ?? (!online(state) ? {tone: 'bad', text: 'Cet ordinateur n’a pas de réseau.', advice: 'Choisissez un Wi-Fi ou branchez un câble.', more: seeNetwork} : null)
    ?? broken(['vpnvm'])
    ?? (tunnels?.failed ? {tone: 'bad', text: 'Un réseau privé ne marche pas.', advice: tunnels.text.replace(/^Elle ne fonctionne pas\. /, ''), action: {label: 'Réessayer', run: () => api().RetryTunnels()}, more: seeNetwork} : null)
    ?? (usb?.state === 'fallback' ? {tone: 'warn', text: 'Les périphériques USB fonctionnent en mode de secours.', advice: `Seuls les claviers et les souris restent disponibles. ${restart}`} : null)
    ?? broken(['usbvm', 'bluetooth', 'pipewire', 'upower'])
    ?? (state.unsupportedLinux ? {tone: 'warn', text: 'Cette version de Linux n’est pas encore prise en charge par Atoll.', advice: 'Certaines fonctions peuvent ne pas marcher.'} : null);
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
  const problem = firstProblem(state, report);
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

