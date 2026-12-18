import { setBy } from '@/lib/organization';
import { useEffect, useState, type ReactNode } from 'react';
import { Keyboard } from 'lucide-react';
import { api, keyboardLimits, type InputOption, type KeyboardSettings, type State } from '@/bridge';
import { listNames } from '@/lib/environments';
import { FixLock, settingRules } from '@/components/admin-rules';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Slider } from '@/components/ui/slider';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// In the administrator mode, the keyboard is set in the policy too, as its
// default (FixLock); otherwise it is the person's.
const keyboardSetter = (state: State) => settingRules(state) ? api().SetPolicyKeyboard : api().SetKeyboard;

// Whether the policy imposes an option of the keyboard or the mouse, and its
// lock for the administrator, in the row of the option.
export const inputImposed = (state: State, option: InputOption) => !!state.policyImposed?.input?.[option];
export const someInputImposed = (state: State, options: InputOption[]) => options.some(o => inputImposed(state, o));
export function InputLock({state, option, what, busy, run}: {state: State; option: InputOption; what: string; busy: boolean; run: Run}) {
  return <FixLock state={state} setting={option} what={what} imposed={inputImposed(state, option)} busy={busy} run={run}/>;
}

// A slider in a row of its own, its label above it and its two ends below.
export function SliderRow({id, label, lock, min, max, step, value, disabled, ends, valueText, onChange, onCommit}: {
  id: string; label: string; lock?: ReactNode; min: number; max: number; step: number; value: number; disabled: boolean; ends: [string, string]; valueText?: (value: number) => string; onChange(value: number): void; onCommit(value: number): void;
}) {
  return <SettingsRow className="flex-col items-stretch gap-3 py-3.5">
    <div className="flex min-h-8 items-center gap-1"><Label id={id}>{label}</Label>{lock}</div>
    <Slider valueText={valueText} aria-labelledby={id} min={min} max={max} step={step} value={[value]} disabled={disabled}
      onValueChange={([next]) => onChange(next)} onValueCommit={([next]) => onCommit(next)}/>
    <div className="flex justify-between text-xs text-muted-foreground"><span>{ends[0]}</span><span>{ends[1]}</span></div>
  </SettingsRow>;
}

// Keyboard settings, as GNOME presents them: layout and key repeat, plus the
// backlight when the station has one, the repeat in the advanced settings
// of the page (KeyboardRepeat). The layout and the repeat apply to the host;
// each environment keeps its own layout (ARCHITECTURE.md 10.6).
export function KeyboardSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {error, layouts, backlight, ...current} = state.keyboard;
  // The slider moves freely; its value is applied when it is released.
  const [level, setLevel] = useState(backlight.level);
  useEffect(() => setLevel(backlight.level), [backlight.level]);
  const set = (change: Partial<KeyboardSettings>) => void run(() => keyboardSetter(state)({...current, ...change}));
  const disabled = busy || !!error || inputImposed(state, 'keyboardLayout');
  return <SettingsSection icon={<Keyboard/>} title="Clavier"
    description={`Ces réglages s’appliquent sur cet ordinateur${someInputImposed(state, ['keyboardLayout', 'keyboardRepeat']) ? `, certains fixés ${setBy(state, (['keyboardLayout', 'keyboardRepeat'] as const).filter(key => state.policyImposed?.input?.[key]))}` : ''} ; ${listNames(state.environments)} ${state.environments.length > 1 ? 'ont chacun leur' : 'a son'} propre réglage de clavier.`}>
    {error && <SettingsRow description={<span className="text-destructive">{error}</span>}/>}
    <SettingsRow title="Disposition" htmlFor="keyboard-layout">
      <InputLock state={state} option="keyboardLayout" what="la disposition" busy={busy} run={run}/>
      <Select value={current.layout} disabled={disabled} onValueChange={layout => set({layout})}>
        <SelectTrigger id="keyboard-layout" className="w-56"><SelectValue/></SelectTrigger>
        <SelectContent>{layouts.map(l => <SelectItem key={l.id} value={l.id}>{l.name}</SelectItem>)}</SelectContent>
      </Select>
    </SettingsRow>
    <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
      <Label htmlFor="keyboard-try">Essayer</Label>
      <Input id="keyboard-try" placeholder="Tapez ici pour essayer la disposition" autoComplete="off" spellCheck={false}/>
    </SettingsRow>
    {backlight.present && <SliderRow id="keyboard-backlight" label="Rétroéclairage" min={0} max={backlight.max} step={1} value={level} disabled={busy}
      valueText={value => value === 0 ? 'Éteint' : value === backlight.max ? 'Maximal' : `Niveau ${value} sur ${backlight.max}`} ends={['Éteint', 'Maximal']} onChange={setLevel} onCommit={value => void run(() => api().SetKeyboardBacklight(value))}/>}
  </SettingsSection>;
}

// The repeat of a held key, for the advanced settings of the page.
export function KeyboardRepeat({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {error, layouts: _layouts, backlight: _backlight, ...current} = state.keyboard;
  // The sliders move freely; their value is applied when they are released.
  const [delay, setDelay] = useState(current.delay);
  const [rate, setRate] = useState(current.rate);
  useEffect(() => setDelay(current.delay), [current.delay]);
  useEffect(() => setRate(current.rate), [current.rate]);
  const set = (change: Partial<KeyboardSettings>) => void run(() => keyboardSetter(state)({...current, ...change}));
  const disabled = busy || !!error || inputImposed(state, 'keyboardRepeat');
  const repeatDisabled = disabled || !current.repeat;
  const {minDelay, maxDelay, minRate, maxRate} = keyboardLimits;
  return <>
    {/* One lock for the repeat, its delay and its rate. */}
    <SettingsRow title="Répétition des touches" htmlFor="keyboard-repeat" whole description="Une touche maintenue enfoncée se répète.">
      <InputLock state={state} option="keyboardRepeat" what="la répétition des touches" busy={busy} run={run}/>
      <Switch id="keyboard-repeat" checked={current.repeat} disabled={disabled} onCheckedChange={repeat => set({repeat})}/>
    </SettingsRow>
    <SliderRow id="keyboard-delay" label="Délai avant répétition" min={minDelay} max={maxDelay} step={50} value={delay} disabled={repeatDisabled}
      valueText={value => `${value} millisecondes`} ends={['Court', 'Long']} onChange={setDelay} onCommit={value => set({delay: value})}/>
    <SliderRow id="keyboard-rate" label="Vitesse de répétition" min={minRate} max={maxRate} step={1} value={rate} disabled={repeatDisabled}
      valueText={value => `${value} répétitions par seconde`} ends={['Lente', 'Rapide']} onChange={setRate} onCommit={value => set({rate: value})}/>
  </>;
}
