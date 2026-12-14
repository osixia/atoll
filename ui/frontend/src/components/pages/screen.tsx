import { useEffect, useState } from 'react';
import { Sun, SunDim, SunMedium, Sunset, TriangleAlert } from 'lucide-react';
import { api, type State } from '@/bridge';
import { LendActions, lending } from '@/components/device-control';
import { DisplaySections } from '@/components/display-card';
import { NightLightSettings, nightLightDescription } from '@/components/night-light';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Label } from '@/components/ui/label';
import { Slider } from '@/components/ui/slider';

type Run = (action: () => Promise<void>) => Promise<void>;

// Brightness of the built-in screen; an external screen is set with its own
// buttons. Shared with the compact display view, where its label has an
// icon, as the rows around it (icon); the section of the page has its own.
export function Brightness({state, busy, run, icon, hideLabel = false}: {state: State; busy: boolean; run: Run; icon?: boolean; hideLabel?: boolean}) {
  const {brightness} = state.display;
  // The slider moves freely; the brightness is applied when it is released.
  const [level, setLevel] = useState(brightness.level);
  useEffect(() => setLevel(brightness.level), [brightness.level]);
  if (!brightness.present) return <p className="text-sm text-muted-foreground">La luminosité d’un écran externe se règle avec ses propres boutons.</p>;
  return <div className="grid gap-3">
    <Label id="brightness" className={hideLabel ? 'sr-only' : 'flex items-center gap-2'}>{icon && <Sun className="size-4 shrink-0"/>}Luminosité de l’écran intégré</Label>
    <Slider valueText={value => `${value} pour cent`} aria-labelledby="brightness" min={1} max={100} step={1} value={[level]} disabled={busy}
      onValueChange={([value]) => setLevel(value)} onValueCommit={([value]) => void run(() => api().SetBrightness(value))}/>
  </div>;
}

// Brightness of the built-in screen, between a dim and a bright sun;
// inactivity is set on the energy page.
function BrightnessSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {brightness, brightnessError} = state.display;
  return <SettingsSection icon={<SunMedium/>} title="Luminosité">
    {brightnessError && <SettingsRow description={<span className="text-destructive">{brightnessError}</span>}/>}
    {brightness.present
      ? <>
        <SettingsRow className="gap-3">
          <SunDim aria-hidden="true" className="size-4 shrink-0 text-muted-foreground"/>
          <div className="min-w-0 flex-1"><Brightness state={state} busy={busy} run={run} hideLabel/></div>
          <Sun aria-hidden="true" className="size-4 shrink-0 text-muted-foreground"/>
        </SettingsRow>
        <SettingsRow description="Celle de l’écran intégré. Un écran externe se règle avec ses propres boutons."/>
      </>
      : <SettingsRow description="La luminosité d’un écran externe se règle avec ses propres boutons."/>}
  </SettingsSection>;
}

// A screen plugged into a DisplayLink dock needs a closed driver on the
// computer (ARCHITECTURE.md 10.2): the dock lent to the computer, its screens
// show; else the person is told why, and offered to use it when the policy
// allows (ARCHITECTURE.md 11.6.1). osixia-atoll-agent tells which devices need it,
// by their lending.
const displayLink = (state: State) => state.devices.find(d => d.bus === 'usb' && d.connected && !!d.lend);

// One grid of two columns: the arrangement over the whole width, a section
// per screen, then the night light and the brightness; the changes to apply
// in a bar at the bottom.
export function ScreenPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const dock = displayLink(state);
  const canLend = !!dock?.lend && dock.lend !== 'refused';
  return <div className="grid items-start gap-x-6 gap-y-8 lg:grid-cols-2">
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
        brightness at its right, whatever the number of screens above. */}
    <SettingsSection icon={<Sunset/>} title="Mode nuit" description={nightLightDescription} bare className="lg:col-start-1">
      <SettingsGroup><NightLightSettings state={state} busy={busy} run={run}/></SettingsGroup>
    </SettingsSection>
    <BrightnessSection state={state} busy={busy} run={run}/>
  </div>;
}
