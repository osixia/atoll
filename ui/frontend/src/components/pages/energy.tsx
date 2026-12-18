import { Gauge, HeartPulse, MonitorOff } from 'lucide-react';
import { BatteryCountdown } from '@/components/battery-countdown';
import { api, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { FixLock, settingChange, settingRules } from '@/components/admin-rules';
import { BatteryOptimization, hasProfiles, PowerStatus, powerHeading, ProfileChoice, profileDescription, profileTitle } from '@/components/energy-control';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';
import { Progress } from '@/components/ui/progress';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';

type Run = (action: () => Promise<void>) => Promise<void>;

const delayLabel = (minutes: number) => minutes === 0 ? 'Jamais' : minutes === 1 ? 'Après 1 minute' : `Après ${minutes} minutes`;

// A percentage beside the title of a section, as large as the title.
const Charge = ({value}: {value?: number}) => value === undefined ? null : <span className="text-lg font-semibold tabular-nums">{value} %</span>;

// One grid of two columns: the power source and, on a laptop, the health of
// its battery; then the profile and the screen. Without battery, the source,
// the profile, then the screen.
export function EnergyPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {source, battery, activeProfile} = state.power;
  const {screenOff, screenOffChoices, screenOffError} = state.display;
  // Keep a delay set elsewhere visible.
  const choices = screenOffChoices.includes(screenOff) ? screenOffChoices : [...screenOffChoices, screenOff];
  const health = battery?.health;
  const healthKnown = typeof health === 'number' && Number.isFinite(health) && health >= 0 && health <= 100;
  const activeTitle = profileTitle(activeProfile);
  const heading = powerHeading(state);
  const defaultProfile = settingRules(state) && state.batteryGuard?.policyProfile;
  const profileNote = state.policyImposed?.powerProfile
    ? `Profil habituel ${profileTitle(state.batteryGuard?.usualProfile ?? activeProfile)}, fixé ${setBy(state, 'powerProfile')}.`
    : defaultProfile && defaultProfile !== activeProfile ? `Profil par défaut · ${profileTitle(defaultProfile)}` : undefined;
  return <div className="grid items-start gap-x-6 gap-y-8 lg:grid-cols-2">
    {(state.batteryGuard?.offAt || state.batteryGuard?.turningOff) ? <div className="lg:col-span-2"><BatteryCountdown guard={state.batteryGuard}/></div> : null}
    <SettingsSection icon={heading.icon} title={heading.title} action={<Charge value={heading.charge}/>}>
      <PowerStatus state={state} rows/>
      {/* The charge shown beside the battery of the bar. */}
      {battery && <SettingsRow title="Pourcentage dans la barre" htmlFor="page-battery-percentage" whole description={state.appearanceImposed?.batteryPercentage ? `Fixé ${setBy(state, 'batteryPercentage')}` : undefined}>
        <FixLock state={state} setting="batteryPercentage" what="le pourcentage dans la barre" imposed={!!state.appearanceImposed?.batteryPercentage} busy={busy} run={run}/>
        <Switch id="page-battery-percentage" checked={state.batteryPercentage} disabled={busy || !!state.appearanceImposed?.batteryPercentage}
          onCheckedChange={on => void run(() => settingChange(state, 'batteryPercentage', value => api().SetBatteryPercentage(value))(on))}/>
      </SettingsRow>}
    </SettingsSection>
    {source === 'battery' && <SettingsSection icon={<HeartPulse/>} title="Santé de la batterie" action={healthKnown ? <Charge value={health}/> : undefined}>
      {healthKnown
        ? <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
          <Progress value={health} tabIndex={0} aria-label="Santé de la batterie"
            getValueLabel={value => `${value} pour cent de sa capacité d’origine`}
            className="focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"/>
          <p className="text-sm text-muted-foreground">Capacité conservée par rapport à une batterie neuve. Estimation fournie par la batterie.</p>
        </SettingsRow>
        : <SettingsRow><p role="note" tabIndex={0} aria-label="Santé de la batterie, information indisponible.">Information indisponible.</p></SettingsRow>}
    </SettingsSection>}
    {hasProfiles(state) && <SettingsSection icon={<Gauge/>} title={<>Profil d’énergie{profileTitle(activeProfile) && <span className="sr-only">, profil actif {profileTitle(activeProfile)}</span>}</>}
      action={<FixLock state={state} setting="powerProfile" what="ce profil d’énergie" imposed={!!state.policyImposed?.powerProfile} busy={busy} run={run}/>}
      description={profileNote}>
      <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
        <ProfileChoice state={state} busy={busy} run={run}/>
        {state.batteryGuard?.profileFailed && <p role="alert" className="text-sm text-destructive">Le profil demandé n’a pas pu être appliqué.</p>}
        {state.power.degraded && state.power.activeProfile === 'performance' && <p className="text-sm text-muted-foreground">Les performances sont momentanément limitées.</p>}
        <p role="note" tabIndex={0} aria-label={activeTitle ? `Profil d’énergie actif, ${activeTitle}` : 'Profil d’énergie actif inconnu'}
          className="rounded-sm text-center text-sm text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring">
          {activeTitle ? <><span className="font-medium text-foreground">{activeTitle}</span> · {profileDescription(activeProfile)}</> : 'Profil actif inconnu'}
        </p>
      </SettingsRow>
      <BatteryOptimization state={state} busy={busy} run={run}/>
    </SettingsSection>}
    <SettingsSection icon={<MonitorOff/>} title="Écran"
      action={<FixLock state={state} setting="screenOff" what="ce délai" imposed={!!state.policyImposed?.screenOff} busy={busy} run={run}/>}
      description="L’ordinateur ne se met jamais en veille : seul l’écran s’éteint, et toucher le clavier ou la souris le rallume.">
      {screenOffError && <SettingsRow description={<span className="text-destructive">{screenOffError}</span>}/>}
      <SettingsRow title="Éteindre l’écran en cas d’inactivité" htmlFor="screen-off" description={state.policyImposed?.screenOff ? `Fixé ${setBy(state, 'screenOff')}` : undefined}>
        <Select value={String(screenOff)} disabled={busy || !!screenOffError || !!state.policyImposed?.screenOff}
          onValueChange={value => void run(() => (settingRules(state) ? api().SetPolicyScreenOff : api().SetScreenOff)(Number(value)))}>
          <SelectTrigger id="screen-off" className="w-44"><SelectValue/></SelectTrigger>
          <SelectContent>{choices.map(m => <SelectItem key={m} value={String(m)}>{delayLabel(m)}</SelectItem>)}</SelectContent>
        </Select>
      </SettingsRow>
    </SettingsSection>
  </div>;
}
