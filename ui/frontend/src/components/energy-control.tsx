import { FixLock, settingChange, settingRules } from '@/components/admin-rules';
import { Activity, Battery as BatteryIcon, BatteryCharging, BatteryFull, BatteryLow, BatteryMedium, Gauge, Leaf, Zap, type LucideIcon } from 'lucide-react';
import { api, type Battery, type PowerProfileID, type PowerSource, type State } from '@/bridge';
import { organizationName, setBy } from '@/lib/organization';
import { cn, segment } from '@/lib/utils';
import { Switch } from '@/components/ui/switch';
import { Progress } from '@/components/ui/progress';
import { Hint } from '@/components/hint';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { SettingsRow } from '@/components/settings-group';
import type { ReactNode } from 'react';

type Run = (action: () => Promise<void>) => Promise<void>;

// Parts shared by the energy page and the compact energy window
// (ARCHITECTURE.md 10.3).

export const sourceTitles: Record<PowerSource, string> = {battery: 'Batterie', ups: 'Onduleur', mains: 'Secteur', '': 'Alimentation'};

// A time estimate is never precise: rounded to five minutes under an hour,
// to a quarter of an hour above.
export function duration(minutes: number, {clock = false} = {}): string {
  const q = minutes < 58 ? Math.max(5, Math.floor((minutes + 2) / 5) * 5) : Math.floor((minutes + 7) / 15) * 15;
  if (clock) return `${String(Math.floor(q / 60)).padStart(2, '0')}h${String(q % 60).padStart(2, '0')}`;
  if (q < 60) return `environ ${q} min`;
  return q % 60 ? `environ ${Math.floor(q / 60)} h ${String(q % 60).padStart(2, '0')}` : `environ ${q / 60} h`;
}

export function batteryIcon(b: Pick<Battery, 'percentage' | 'measured' | 'onMains'>): LucideIcon {
  if (!b.measured) return BatteryIcon;
  if (b.onMains) return BatteryCharging;
  // Level and warning are independent: a policy can warn early.
  if (b.percentage <= 10) return BatteryIcon;
  if (b.percentage < 35) return BatteryLow;
  return b.percentage < 75 ? BatteryMedium : BatteryFull;
}

// The power source: the charge of the laptop battery or of the UPS, or mains
// without any reserve. An unknown charge is never shown as zero. rows: the
// rows of a settings group, under a section whose title names the source and
// its charge (powerHeading), as on the energy page.
export function PowerStatus({state, rows = false}: {state: State; rows?: boolean}) {
  const {source, battery, ups, threshold, batteryError} = state.power;
  const unknown = batteryError || 'Alimentation inconnue.';
  const mainsOnly = 'Cet ordinateur n’a ni batterie ni onduleur : une coupure de courant l’éteint sans sauvegarde.';
  if (!source) return rows ? <SettingsRow description={<span className={cn(batteryError && 'text-destructive')}>{unknown}</span>}/>
    : <p className={cn('text-sm', batteryError ? 'text-destructive' : 'text-muted-foreground')}>{unknown}</p>;
  if (source === 'mains' || !battery) return rows ? <SettingsRow description={mainsOnly}/> : <div className="grid gap-1">
    <p className="flex items-center gap-2 font-medium"><Zap className="size-4"/>Sur secteur</p>
    <p className="text-sm text-muted-foreground">{mainsOnly}</p>
  </div>;
  const Icon = batteryIcon(battery);
  const bar = battery.measured && <Progress value={battery.percentage} aria-label={source === 'ups' ? 'Charge de l’onduleur' : 'Charge de la batterie'}
    getValueLabel={value => [`${value} pour cent`, rows && battery.status].filter(Boolean).join(', ')} tabIndex={rows ? 0 : undefined}/>;
  const line = <p className={cn('flex items-baseline justify-between gap-4 text-sm', battery.low ? 'text-destructive' : 'text-muted-foreground')}>
    <span><span aria-hidden={rows && battery.measured ? true : undefined}>{battery.status}</span>
      {battery.low && (source === 'ups' ? ' · réserve faible' : ' · branchez l’ordinateur')}</span>
    {battery.minutes > 0 && (battery.charging || !battery.onMains) && <span className="ml-auto text-right">
      {battery.charging ? `Pleine dans ${duration(battery.minutes, {clock: true})}` : `${duration(battery.minutes, {clock: true})} restantes ${threshold > 0 ? 'avant l’extinction' : 'avant décharge complète'}`}
    </span>}
  </p>;
  const error = batteryError && <p className="text-sm text-destructive">{batteryError}</p>;
  const shutdown = !battery.onMains && threshold > 0 && `L’ordinateur s’éteindra de lui-même à ${threshold} %${organizationName(state) ? `, selon ${organizationName(state)}` : ''}.`;
  if (rows) return <>
    <SettingsRow className="flex-col items-stretch gap-2 py-3.5">{bar}{line}{error}</SettingsRow>
    {shutdown && <SettingsRow description={shutdown}/>}
    {ups && <SettingsRow title="Onduleur" description={ups.status}>{ups.measured && <span className="text-sm font-semibold tabular-nums">{ups.percentage} %</span>}</SettingsRow>}
  </>;
  return <div className="grid gap-2">
    <div className="flex items-center gap-2">
      <Icon className={cn('size-5', !battery.measured && 'opacity-50', battery.low && 'text-destructive')} aria-hidden="true"/>
      <span className="font-medium">{sourceTitles[source]}</span>
      {battery.measured && <span className="ml-auto text-2xl font-semibold tabular-nums">{battery.percentage} %</span>}
    </div>
    {bar}
    {line}
    {error}
    {shutdown && <p className="text-sm text-muted-foreground">{shutdown}</p>}
  </div>;
}

// The title of the section of the power source, its icon and its charge.
export function powerHeading(state: State): {title: string; icon: ReactNode; charge?: number} {
  const {source, battery} = state.power;
  if (!source) return {title: 'Alimentation', icon: <Zap/>};
  if (source === 'mains' || !battery) return {title: 'Sur secteur', icon: <Zap/>};
  const Icon = batteryIcon(battery);
  return {title: sourceTitles[source], icon: <Icon className={cn(!battery.measured && 'opacity-50', battery.low && 'text-destructive!')}/>, charge: battery.measured ? battery.percentage : undefined};
}

// What the profile in use does, said under the choice on the energy page.
export const profileDescription = (id: string) => (profiles as Record<string, {description: string} | undefined>)[id]?.description ?? '';

// color is that of the icon of the profile in use.
const profiles: Record<PowerProfileID, {title: string; description: string; icon: LucideIcon; color: string}> = {
  performance: {title: 'Performance', description: 'Plus rapide, la batterie se vide plus vite.', icon: Gauge, color: 'text-red-600 dark:text-red-400'},
  balanced: {title: 'Équilibré', description: 'Le bon choix la plupart du temps.', icon: Activity, color: 'text-primary'},
  'power-saver': {title: 'Économie', description: 'La batterie dure plus longtemps.', icon: Leaf, color: 'text-green-600 dark:text-green-400'},
};

const order: PowerProfileID[] = ['power-saver', 'balanced', 'performance'];

// The name of a profile, and the next of those available in their order, for
// the tile Énergie of the Control centre, which goes through them in turn.
// Whether the computer offers profiles to choose: none without
// power-profiles-daemon, and then no section for them.
export const hasProfiles = (state: State) => state.power.profiles.some(p => p.available);
export const profileTitle = (id: string) => (profiles as Record<string, {title: string} | undefined>)[id]?.title ?? '';
// The icon of a profile, as on the energy page; none for an unknown one.
export function ProfileIcon({id, className}: {id: string; className?: string}) {
  const Icon = (profiles as Record<string, {icon: LucideIcon} | undefined>)[id]?.icon;
  return Icon ? <Icon className={className}/> : null;
}
export function nextProfile(active: string, available: PowerProfileID[]): PowerProfileID | undefined {
  const turn = order.filter(id => available.includes(id));
  return turn[(turn.indexOf(active as PowerProfileID) + 1) % turn.length];
}

// In the bar, only a profile away from the usual one shows.
const marked = (id: string): id is 'performance' | 'power-saver' => id === 'performance' || id === 'power-saver';
export const profileWords = (id: string) => marked(id) ? ` · ${profiles[id].title}` : '';
// Its mark on the power icon of the bar: its icon in its colour, the leaf
// green, the gauge red, without background, at the bottom right; none for the
// usual profile.
export function ProfileMark({id}: {id: string}) {
  if (!marked(id)) return null;
  const {icon: Icon, color} = profiles[id];
  return <span aria-hidden="true" className="absolute -right-1.5 -bottom-1 flex size-3 items-center justify-center">
    <Icon className={cn('size-2.5!', color)} strokeWidth={3}/>
  </span>;
}

export function batteryOptimizationActive(state: State) {
  return !!state.batteryGuard?.onLaptopBattery && !!state.batteryGuard.optimizeOnBattery;
}

export function canChooseProfile(state: State) {
  return !!state.batteryGuard?.usualProfile && state.power.canSet && !state.policyImposed?.powerProfile
    && !(batteryOptimizationActive(state) && state.policyImposed?.optimizeOnBattery);
}

export function BatteryOptimization({state, busy, run, compact = false}: {state: State; busy: boolean; run: Run; compact?: boolean}) {
  const guard = state.batteryGuard;
  if (state.power.source !== 'battery' || !guard?.usualProfile) return null;
  const imposed = !!state.policyImposed?.optimizeOnBattery;
  const available = state.power.profiles.some(p => p.id === 'power-saver' && p.available);
  const checked = settingRules(state) ? guard.policyOptimization ?? !!guard.optimizeOnBattery : !!guard.optimizeOnBattery;
  const description = !available ? 'Le mode Économie est indisponible.'
    : checked !== guard.optimizeOnBattery ? 'Réglage par défaut. Votre choix personnel reste actif.'
    : batteryOptimizationActive(state) && state.power.activeProfile !== 'power-saver' && !guard.profileFailed && !imposed
      ? 'Votre choix est temporaire, jusqu’au prochain branchement.'
      : 'Passe en mode Économie quand vous débranchez cet ordinateur.';
  const id = compact ? 'mini-optimize-on-battery' : 'optimize-on-battery';
  return <SettingsRow title="Optimiser sur batterie" htmlFor={id} whole
    description={imposed ? `${description} Réglé ${setBy(state, 'optimizeOnBattery')}.` : description}>
    {!compact && <FixLock state={state} setting="optimizeOnBattery" what="l’optimisation sur batterie" imposed={imposed} busy={busy} run={run}/>}
    <Switch id={id} checked={checked} disabled={busy || imposed || !available || !state.power.canSet}
      onCheckedChange={on => void run(() => settingChange(state, 'optimizeOnBattery', value => api().SetOptimizeOnBattery(value))(on))}/>
  </SettingsRow>;
}

// The profiles in one segmented bar, each with its icon, the same on the page
// and in the compact window: one click; the one in use framed in violet, its
// icon in its colour.
export function ProfileChoice({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {activeProfile} = state.power;
  const activeTitle = profileTitle(activeProfile);
  // From the most saving to the fastest, left to right.
  const available = state.power.profiles.filter(p => p.available).sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
  // In the administrator mode, the profile is the default of the policy too (FixLock).
  const set = (id: string) => void run(() => (settingRules(state) && !batteryOptimizationActive(state) ? api().SetPolicyPowerProfile : api().SetPowerProfile)(id as PowerProfileID));
  return <ToggleGroup type="single" variant="outline" value={activeProfile} disabled={busy || !canChooseProfile(state)}
    onValueChange={id => !busy && id && id !== activeProfile && set(id)} className="grid w-full auto-cols-fr grid-flow-col" aria-label="Profil d’énergie" data-reader-position="off">
    {available.map(p => {
      const Icon = profiles[p.id].icon;
      return <Hint key={p.id} label={profiles[p.id].description}>
        <ToggleGroupItem value={p.id} className={segment}
          aria-label={`Profil d’énergie, ${profiles[p.id].title}${p.id !== activeProfile && activeTitle ? `, profil actif ${activeTitle}` : ''}`}>
          <Icon aria-hidden="true" className={cn(p.id === activeProfile && profiles[p.id].color)}/>{profiles[p.id].title}
        </ToggleGroupItem>
      </Hint>;
    })}
  </ToggleGroup>;
}
