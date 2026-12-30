import { Gauge, HeartPulse } from 'lucide-react';
import { BatteryCountdown } from '@/components/battery-countdown';
import { api, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { FixLock, settingChange, settingRules } from '@/components/admin-rules';
import { BatteryOptimization, hasProfiles, PowerStatus, powerHeading, ProfileChoice, profileDescription, profileTitle } from '@/components/energy-control';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';
import { Progress } from '@/components/ui/progress';

type Run = (action: () => Promise<void>) => Promise<void>;

// A percentage beside the title of a section, as large as the title.
const Charge = ({value}: {value?: number}) => value === undefined ? null : <span className="text-xl font-semibold tabular-nums">{value} %</span>;

// Two columns: what is read on the left, the power source and, on a laptop,
// the health of its battery under it; what is set on the right, the profile.
// Without profiles, the source and the health side by side. The delay before
// the screen turns off is on the page Écran.
export function EnergyPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {source, battery, activeProfile} = state.power;
  const health = battery?.health;
  const healthKnown = typeof health === 'number' && Number.isFinite(health) && health >= 0 && health <= 100;
  const activeTitle = profileTitle(activeProfile);
  const heading = powerHeading(state);
  const defaultProfile = settingRules(state) && state.batteryGuard?.policyProfile;
  const profileNote = state.policyImposed?.powerProfile
    ? `Profil habituel ${profileTitle(state.batteryGuard?.usualProfile ?? activeProfile)}, fixé ${setBy(state, 'powerProfile')}.`
    : defaultProfile && defaultProfile !== activeProfile ? `Profil par défaut · ${profileTitle(defaultProfile)}` : undefined;
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2">
    {(state.batteryGuard?.offAt || state.batteryGuard?.turningOff) ? <div className="lg:col-span-2"><BatteryCountdown guard={state.batteryGuard}/></div> : null}
    <div className={hasProfiles(state) ? 'grid min-w-0 gap-y-8' : 'contents'}>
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
    </div>
    {hasProfiles(state) && <SettingsSection bare icon={<Gauge/>} title={<>Profil d’énergie{profileTitle(activeProfile) && <span className="sr-only">, profil actif {profileTitle(activeProfile)}</span>}</>}
      action={<FixLock state={state} setting="powerProfile" what="ce profil d’énergie" imposed={!!state.policyImposed?.powerProfile} busy={busy} run={run}/>}
      description={profileNote}>
      <SettingsGroup><SettingsRow className="flex-col items-stretch gap-2 py-3.5">
        <ProfileChoice state={state} busy={busy} run={run}/>
        {state.batteryGuard?.profileFailed && <p role="alert" className="text-sm text-destructive">Le profil demandé n’a pas pu être appliqué.</p>}
        {state.power.degraded && state.power.activeProfile === 'performance' && <p className="text-sm text-muted-foreground">Les performances sont momentanément limitées.</p>}
        <p role="note" tabIndex={0} aria-label={activeTitle ? `Profil d’énergie actif, ${activeTitle}` : 'Profil d’énergie actif inconnu'}
          className="rounded-sm text-center text-sm text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring">
          {activeTitle ? <><span className="font-medium text-foreground">{activeTitle}</span> · {profileDescription(activeProfile)}</> : 'Profil actif inconnu'}
        </p>
      </SettingsRow></SettingsGroup>
      {/* Apart from the profile: it changes it by itself, later. */}
      <SettingsGroup className="mt-2 empty:hidden"><BatteryOptimization state={state} busy={busy} run={run}/></SettingsGroup>
    </SettingsSection>}
  </div>;
}
