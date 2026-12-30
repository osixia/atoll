import { MonitorOff, Sunset, TriangleAlert } from 'lucide-react';
import { api, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { FixLock, settingRules } from '@/components/admin-rules';
import { LendActions, lending } from '@/components/device-control';
import { DisplaySections } from '@/components/display-card';
import { NightLightSettings, nightLightDescription } from '@/components/night-light';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';

type Run = (action: () => Promise<void>) => Promise<void>;

const delayLabel = (minutes: number) => minutes === 0 ? 'Jamais' : minutes === 1 ? 'Après 1 minute' : `Après ${minutes} minutes`;

// The delay before the screens turn off, whatever the power source.
function ScreenOffSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {screenOff, screenOffChoices, screenOffError} = state.display;
  // Keep a delay set elsewhere visible.
  const choices = screenOffChoices.includes(screenOff) ? screenOffChoices : [...screenOffChoices, screenOff];
  return <SettingsSection icon={<MonitorOff/>} title="Extinction de l’écran"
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
  </SettingsSection>;
}

// A screen plugged into a DisplayLink dock needs a closed driver on the
// computer (ARCHITECTURE.md 10.2): the dock lent to the computer, its screens
// show; else the person is told why, and offered to use it when the policy
// allows (ARCHITECTURE.md 11.6.1). osixia-atoll-agent tells which devices need it,
// by their lending.
const displayLink = (state: State) => state.devices.find(d => d.bus === 'usb' && d.connected && !!d.lend);

// One grid of two columns: the arrangement over the whole width, a section
// per screen, which holds its brightness, then the night light and the delay
// before the screens turn off; the changes to apply in a bar at the bottom.
export function ScreenPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const dock = displayLink(state);
  const canLend = !!dock?.lend && dock.lend !== 'refused';
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2">
    {dock && !lending(dock) && <Alert className="lg:col-span-2">
      <TriangleAlert aria-hidden="true"/>
      {canLend ? <>
        <AlertTitle>Un écran branché sur la station d’accueil ne s’affiche pas</AlertTitle>
        <AlertDescription>
          Il ne s’affiche qu’avec la protection de base pour cette station.
          <div className="mt-2 w-full"><LendActions device={dock} state={state} busy={busy} run={run}/></div>
        </AlertDescription>
      </> : <>
        <AlertTitle>Un écran branché sur la station d’accueil ne peut pas s’afficher</AlertTitle>
        <AlertDescription>Cette station d’accueil envoie l’image par USB{dock.lend === 'refused' && dock.lendReason ? ` (${dock.lendReason})` : ', ce que cet ordinateur ne prend pas en charge'}. Branchez l’écran directement sur l’ordinateur, ou utilisez une station d’accueil USB-C ou Thunderbolt qui transmet la vidéo.</AlertDescription>
      </>}
    </Alert>}
    <DisplaySections state={state} busy={busy} run={run}/>
    {/* The night light always on a row of its own on the left, the
        delay at its right, whatever the number of screens above. */}
    <SettingsSection icon={<Sunset/>} title="Mode nuit" description={nightLightDescription} bare className="lg:col-start-1">
      <SettingsGroup><NightLightSettings state={state} busy={busy} run={run}/></SettingsGroup>
    </SettingsSection>
    <ScreenOffSection state={state} busy={busy} run={run}/>
  </div>;
}
