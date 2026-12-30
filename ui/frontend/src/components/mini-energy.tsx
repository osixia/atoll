import { settingChange } from '@/components/admin-rules';
import { BatteryCountdown } from '@/components/battery-countdown';
import { api, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { BatteryOptimization, hasProfiles, PowerStatus, powerHeading, ProfileChoice, profileDescription, profileTitle } from '@/components/energy-control';
import { MiniView } from '@/components/mini-view';
import { SettingsGroup, SettingsLabel, SettingsRow } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// Compact window opened from the energy indicator of the Osixia Atoll bar
// (ARCHITECTURE.md 10.3), in the rows of the energy page: the power source
// and its charge, then the energy profile.
export function MiniEnergy({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const heading = powerHeading(state);
  return <MiniView title="Énergie" page="energy">
    <BatteryCountdown guard={state.batteryGuard}/>
    <section className="grid gap-2" aria-label={heading.title}>
      <SettingsLabel className="flex items-center justify-between">{heading.title}{heading.charge !== undefined && <span className="text-sm font-semibold text-foreground tabular-nums">{heading.charge} %</span>}</SettingsLabel>
      <SettingsGroup>
        <PowerStatus state={state} rows/>
        {state.power.battery && <SettingsRow title="Pourcentage dans la barre" htmlFor="battery-percentage" whole description={state.appearanceImposed?.batteryPercentage ? `Fixé ${setBy(state, 'batteryPercentage')}` : undefined}>
          <Switch id="battery-percentage" checked={state.batteryPercentage} disabled={busy || !!state.appearanceImposed?.batteryPercentage} onCheckedChange={on => void run(() => settingChange(state, 'batteryPercentage', value => api().SetBatteryPercentage(value))(on))}/>
        </SettingsRow>}
      </SettingsGroup>
    </section>
    {hasProfiles(state) && <section className="grid gap-2" aria-label="Profil d’énergie">
      <SettingsLabel>Profil d’énergie{profileTitle(state.power.activeProfile) && <span className="sr-only">, profil actif {profileTitle(state.power.activeProfile)}</span>}</SettingsLabel>
      <SettingsGroup>
        <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
          <ProfileChoice state={state} busy={busy} run={run}/>
          {state.batteryGuard?.profileFailed && <p role="alert" className="text-sm text-destructive">Le profil demandé n’a pas pu être appliqué.</p>}
          {state.power.degraded && state.power.activeProfile === 'performance' && <p className="text-sm text-muted-foreground">Les performances sont momentanément limitées.</p>}
          {profileDescription(state.power.activeProfile) && <p className="text-center text-sm text-muted-foreground">{profileDescription(state.power.activeProfile)}</p>}
        </SettingsRow>
      </SettingsGroup>
      {/* Apart from the profile, as on the energy page. */}
      <SettingsGroup className="mt-1 empty:hidden"><BatteryOptimization state={state} busy={busy} run={run} compact/></SettingsGroup>
    </section>}
  </MiniView>;
}
