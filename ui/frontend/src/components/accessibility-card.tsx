import { useEffect, useId, useState, type ReactElement, type ReactNode } from 'react';
import { AudioLines, Contrast, PersonStanding, Rabbit, Turtle, Volume2 } from 'lucide-react';
import { api, voiceSpeedLimits, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { FixLock, settingChange } from '@/components/admin-rules';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { Separator } from '@/components/ui/separator';
import { Slider } from '@/components/ui/slider';
import { Switch } from '@/components/ui/switch';
import { headerRound } from '@/components/header-buttons';

type Run = (action: () => Promise<void>) => Promise<void>;
type Setting = 'highContrast' | 'screenReader' | 'voiceSpeed' | 'startupSound';

// What the menu shows and changes; startupSound left out, its row is not
// shown (the screen of the start, where it is not the person's).
export interface AccessibilityValues { highContrast: boolean; screenReader: boolean; voiceSpeed: number; startupSound?: boolean }
export interface AccessibilityChanges { highContrast(on: boolean): void; screenReader(on: boolean): void; voiceSpeed(value: number): void; startupSound?(on: boolean): void }

// Who imposed it, under it (setBy).
const imposedBy = (by = 'par l’administrateur') => <span className="block text-xs text-muted-foreground">Réglé {by}.</span>;

// One choice: its icon on the line of its name, as a bullet, its name and
// sentence, a label that clicks its switch, who imposed it; then its lock in
// the administrator mode and its switch, the pointer changing nothing but
// the switch itself.
function Choice({id, icon, title, text, imposed, by, lock, checked, disabled, onChange}: {id: string; icon: ReactNode; title: string; text: string; imposed: boolean; by?: string; lock?: ReactNode; checked: boolean; disabled: boolean; onChange(on: boolean): void}) {
  return <div className="flex items-start gap-3 px-3 py-2.5">
    <span aria-hidden className="flex h-5 items-center text-muted-foreground [&_svg]:size-4">{icon}</span>
    <label htmlFor={id} className="grid min-w-0 flex-1 gap-0.5 select-none">
      <span className="text-sm font-medium">{title}</span>
      <span className="text-xs text-muted-foreground">{text}</span>
      {imposed && imposedBy(by)}
    </label>
    <div className="flex items-center gap-1 self-center">{lock}<Switch id={id} checked={checked} disabled={disabled || imposed} onCheckedChange={onChange}/></div>
  </div>;
}

// « Accessibilité », beside « Éteindre » on the screen of the start and
// beside « Fermer » in the full window, drawn as the quick menus of
// Windows 11 and GNOME: one surface, on the background of the window,
// without frame inside it, each choice a line with its switch. The high
// contrast, for whoever sees less well, on every window of Osixia Atoll,
// never in the islets, which have their own; the screen reader and, under
// it, its speed, between a turtle and a hare (ARCHITECTURE.md 10.8); the
// sound at the start, about the computer, apart under a line. The speed is
// never disabled while a change is saved: set with the keyboard by whoever
// does not see the screen, it would lose the focus. locks: those of the
// administrator mode. by: who imposed each, « par l’administrateur » when
// not said (setBy).
export function AccessibilityPopover({values, imposed, by = {}, change, disabled = false, locks = {}, hint, children}: {
  values: AccessibilityValues; imposed: Partial<Record<Setting, boolean>>; by?: Partial<Record<Setting, string>>; change: AccessibilityChanges; disabled?: boolean; locks?: Partial<Record<Setting, ReactNode>>; hint?: string; children: ReactElement;
}) {
  const id = useId();
  // The slider moves freely; its value is applied when it is released.
  const [speed, setSpeed] = useState(values.voiceSpeed);
  useEffect(() => setSpeed(values.voiceSpeed), [values.voiceSpeed]);
  return <Popover>
    <Hint label={hint}><PopoverTrigger asChild>{children}</PopoverTrigger></Hint>
    <PopoverContent align="end" className="grid w-80 gap-1 rounded-3xl border-foreground/10 bg-background p-2 shadow-2xl shadow-black/40">
      <h2 className="px-3 pt-2 pb-1 text-sm font-semibold">Accessibilité</h2>
      <Choice id={`${id}-contrast`} icon={<Contrast/>} title="Contraste élevé" text="Textes et contours plus marqués." imposed={!!imposed.highContrast} by={by.highContrast}
        lock={locks.highContrast} checked={values.highContrast} disabled={disabled} onChange={change.highContrast}/>
      <Choice id={`${id}-reader`} icon={<AudioLines/>} title="Lecteur d’écran" text="Lit l’écran à voix haute. Alt et S aussi." imposed={!!imposed.screenReader} by={by.screenReader}
        lock={locks.screenReader} checked={values.screenReader} disabled={disabled} onChange={change.screenReader}/>
      {values.screenReader && <div className="grid gap-1.5 pt-0.5 pr-3 pb-2 pl-10">
        <div className="flex min-h-5 items-center justify-between gap-2"><span id={`${id}-speed`} className="text-xs text-muted-foreground">Vitesse de la voix</span>{locks.voiceSpeed}</div>
        <div className="flex items-center gap-2.5 text-muted-foreground">
          <Turtle aria-hidden className="size-4 shrink-0"/>
          <Slider aria-labelledby={`${id}-speed`} valueText={value => `${value} pour cent`} min={voiceSpeedLimits.min} max={voiceSpeedLimits.max} step={voiceSpeedLimits.step}
            value={[speed]} disabled={!!imposed.voiceSpeed} onValueChange={([next]) => setSpeed(next)} onValueCommit={([next]) => change.voiceSpeed(next)}/>
          <Rabbit aria-hidden className="size-4 shrink-0"/>
        </div>
        {imposed.voiceSpeed && imposedBy(by.voiceSpeed)}
      </div>}
      {/* On by default: whoever does not see the screen knows the computer
          is ready, even an islet on it. */}
      {values.startupSound !== undefined && change.startupSound && <>
        <Separator className="mx-3 my-1 w-auto!"/>
        <Choice id={`${id}-sound`} icon={<Volume2/>} title="Son au démarrage" text="Un son quand l’ordinateur est prêt." imposed={!!imposed.startupSound} by={by.startupSound}
          lock={locks.startupSound} checked={values.startupSound} disabled={disabled} onChange={change.startupSound}/>
      </>}
    </PopoverContent>
  </Popover>;
}

// The menu of the full window, on the person's settings
// (desktop accessibility.go), the policy able to turn the reader on for
// whoever needs it from the first start.
export function AccessibilityMenu({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const imposed: Partial<Record<Setting, boolean>> = state.accessibilityImposed ?? {};
  const lock = (setting: Parameters<typeof FixLock>[0]['setting'], what: string, fixed?: boolean) =>
    <FixLock state={state} setting={setting} what={what} imposed={!!fixed} busy={busy} run={run}/>;
  return <AccessibilityPopover hint="Accessibilité" disabled={busy} imposed={imposed}
    by={{highContrast: setBy(state, 'highContrast'), screenReader: setBy(state, 'screenReader'), voiceSpeed: setBy(state, 'screenReaderSpeed'), startupSound: setBy(state, 'startupSound')}}
    values={{highContrast: state.highContrast, screenReader: state.screenReader, voiceSpeed: state.voiceSpeed, startupSound: state.startupSound}}
    change={{
      highContrast: on => void run(() => settingChange(state, 'highContrast', value => api().SetHighContrast(value))(on)),
      screenReader: on => void run(() => settingChange(state, 'screenReader', value => api().SetScreenReader(value))(on)),
      voiceSpeed: value => void run(() => api().SetVoiceSpeed(value)),
      startupSound: on => void run(() => settingChange(state, 'startupSound', value => api().SetStartupSound(value))(on)),
    }}
    locks={{
      highContrast: lock('highContrast', 'le contraste élevé', imposed.highContrast),
      screenReader: lock('screenReader', 'le lecteur d’écran', imposed.screenReader),
      voiceSpeed: lock('screenReaderSpeed', 'cette vitesse', imposed.voiceSpeed),
      startupSound: lock('startupSound', 'le son au démarrage', imposed.startupSound),
    }}>
    <Button variant="ghost" size="icon" className={headerRound} aria-label="Accessibilité"><PersonStanding/></Button>
  </AccessibilityPopover>;
}
