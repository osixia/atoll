import { useEffect, useState } from 'react';
import { CircleOff, Clock, Moon, type LucideIcon } from 'lucide-react';
import { api, nightLimits, type NightLight, type NightMode, type State } from '@/bridge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { cn, segment } from '@/lib/utils';
import { Slider } from '@/components/ui/slider';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { SettingsRow } from '@/components/settings-group';

type Run = (action: () => Promise<void>) => Promise<void>;

// The icon of the mode chosen takes its colour, violet for the usual one,
// as the balanced energy profile.
const modes: [NightMode, string, LucideIcon, string][] = [
  ['off', 'Désactivé', CircleOff, 'text-primary'],
  ['schedule', 'Programmé', Clock, 'text-pink-600 dark:text-pink-400'],
  ['always', 'Activé', Moon, 'text-orange-600 dark:text-orange-400'],
];

// What the night light does, under its title.
export const nightLightDescription = 'Des couleurs plus chaudes sur tous les écrans, pour moins fatiguer les yeux le soir.';

const clock = (minutes: number) => `${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
const parse = (value: string) => { const [h, m] = value.split(':').map(Number); return h * 60 + m; };

// The slider measures the warmth, its bar growing from the left: a lower
// temperature is warmer. The same mapping turns a position back into a
// temperature.
const warmth = (value: number) => nightLimits.minTemperature + nightLimits.maxTemperature - value;

// The night light, as the rows of a settings group under its title: off,
// scheduled or on; its hours when scheduled, the one place where they
// change; then its warmer colours on all the screens, with their warmth.
export function NightLightSettings({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {nightLight: current, nightLightError: error} = state.display;
  // The slider moves freely; the colour is applied when it is released.
  const [temperature, setTemperature] = useState(current.temperature);
  useEffect(() => setTemperature(current.temperature), [current.temperature]);
  const set = (change: Partial<NightLight>) => void run(() => api().SetNightLight({...current, ...change}));
  const disabled = busy || !!error;
  return <>
    {error && <SettingsRow description={<span className="text-destructive">{error}</span>}/>}
    <SettingsRow>
      <span id="night-mode" className="sr-only">Mode nuit</span>
      <ToggleGroup type="single" variant="outline" value={current.mode} disabled={disabled} aria-labelledby="night-mode"
        onValueChange={mode => mode && mode !== current.mode && set({mode: mode as NightMode})} className="grid w-full auto-cols-fr grid-flow-col">
        {modes.map(([value, label, Icon, color]) => <ToggleGroupItem key={value} value={value} className={segment}><Icon className={cn(value === current.mode && color)}/>{label}</ToggleGroupItem>)}
      </ToggleGroup>
    </SettingsRow>
    {current.mode === 'schedule' && <SettingsRow title="Heures">
      <div className="flex items-center gap-2 text-sm text-muted-foreground">
        <Label htmlFor="night-from" className="font-normal text-muted-foreground">De</Label>
        <Input id="night-from" type="time" step={60} className="w-28" value={clock(current.from)} disabled={disabled} onChange={event => event.target.value && set({from: parse(event.target.value)})}/>
        <Label htmlFor="night-to" className="font-normal text-muted-foreground">à</Label>
        <Input id="night-to" type="time" step={60} className="w-28" value={clock(current.to)} disabled={disabled} onChange={event => event.target.value && set({to: parse(event.target.value)})}/>
      </div>
    </SettingsRow>}
    {current.mode !== 'off' && <>
      <SettingsRow title="Couleurs plus chaudes" htmlFor="night-colors" whole>
        <Switch id="night-colors" checked={current.colors} disabled={disabled} onCheckedChange={colors => set({colors})}/>
      </SettingsRow>
      {current.colors && <SettingsRow className="flex-col items-stretch gap-3 py-3.5">
        <Label id="night-temperature">Couleur de l’écran</Label>
        <Slider aria-labelledby="night-temperature" min={nightLimits.minTemperature} max={nightLimits.maxTemperature} step={100}
          value={[warmth(temperature)]} valueText={value => `Chaleur, ${Math.round((value - nightLimits.minTemperature) * 100 / (nightLimits.maxTemperature - nightLimits.minTemperature))} pour cent`} disabled={disabled}
          onValueChange={([value]) => setTemperature(warmth(value))} onValueCommit={([value]) => set({temperature: warmth(value)})}/>
        <div className="flex justify-between text-xs text-muted-foreground"><span>Moins chaude</span><span>Plus chaude</span></div>
      </SettingsRow>}
    </>}
  </>;
}
