import { useEffect, useState } from 'react';
import { Mic, MicOff, Play, Square } from 'lucide-react';
import { api, onInputLevel, type AudioKind, type State } from '@/bridge';
import { useVolume } from '@/hooks/use-volume';
import { volumeIcon } from '@/lib/volume';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Progress } from '@/components/ui/progress';
import { RadioGroup } from '@/components/ui/radio-group';
import { Slider } from '@/components/ui/slider';
import { Switch } from '@/components/ui/switch';
import { FixLock, settingChange } from '@/components/admin-rules';
import { Hint } from '@/components/hint';
import { SettingsChoice, SettingsRow } from '@/components/settings-group';

type Run = (action: () => Promise<void>) => Promise<void>;
type AudioProps = {kind: AudioKind; state: State; busy: boolean; run: Run; onEditing(editing: boolean): void};

export function audioTitle(kind: AudioKind) {
  return kind === 'input' ? 'Micro' : 'Haut-parleurs ou casque';
}

// The host default output or input, read once for the pieces below: the
// sound page lays them out in rows, the compact window in its own column.
export function useAudio({kind, state, busy, run, onEditing}: AudioProps) {
  const input = kind === 'input';
  const level = input ? state.microphone : state.audio;
  const error = (input ? state.microphoneError : state.audioError) || state.audioDevicesError;
  const volume = useVolume(level.volume, level.revision, onEditing);
  const meter = useInputMeter(input);
  return {kind, input, state, busy, run, level, error, volume, meter,
    devices: input ? state.microphones : state.speakers, disabled: busy || !!error};
}
type Audio = ReturnType<typeof useAudio>;

// « Tester »: the test sound, or the level of the microphone while one speaks.
export function AudioTest({audio: {input, level, meter, disabled, run}}: {audio: Audio}) {
  return input
    ? <Button variant="outline" size="sm" disabled={!meter.active && disabled} onClick={() => void run(meter.toggle)}>{meter.active ? <><Square/>Arrêter</> : <><Play/>Tester</>}</Button>
    : <Button variant="outline" size="sm" disabled={disabled} onClick={() => void run(async () => {
      // A test is heard: muted, the sound comes back first, and stays.
      if (level.muted) await api().SetMuted(false);
      await api().PlayTestSound();
    })}><Play/>Tester</Button>;
}

// Mute and volume, side by side.
export function AudioVolume({audio: {input, level, volume, disabled, run}, compact = false, className}: {audio: Audio; compact?: boolean; className?: string}) {
  const Icon = input ? (level.muted ? MicOff : Mic) : volumeIcon(volume.value, level.muted);
  const mute = input ? (level.muted ? 'Réactiver le microphone' : 'Couper le microphone') : (level.muted ? 'Rétablir le son' : 'Couper le son');
  return <div className={cn('flex items-center gap-2', className)}>
    <Hint label={mute}>
      <Button variant="ghost" size={compact ? 'icon-sm' : 'icon'} disabled={disabled} aria-pressed={level.muted} aria-label={mute}
        onClick={() => void run(() => input ? api().SetMicrophoneMuted(!level.muted) : api().SetMuted(!level.muted))}><Icon/></Button>
    </Hint>
    <Slider valueText={value => `${value} pour cent`} aria-label={input ? 'Volume du microphone' : 'Volume principal'} min={0} max={100} step={1} disabled={disabled || level.muted} {...volume.sliderProps}
      onValueCommit={([next]) => { volume.endEdit(); void run(() => input ? api().SetMicrophoneVolume(next) : api().SetVolume(next)); }}/>
  </div>;
}

// The level of the microphone during a test, nothing otherwise.
export function AudioMeter({audio: {meter}, className}: {audio: Audio; className?: string}) {
  if (!meter.active) return null;
  return <div className={cn('grid gap-1', className)}>
    <Progress value={meter.level} aria-label="Niveau du microphone" className="h-1.5 [&>[data-slot=progress-indicator]]:duration-75 [&>[data-slot=progress-indicator]]:ease-linear"/>
    <p className="text-xs text-muted-foreground">Parlez pour voir le niveau. Rien n’est enregistré.</p>
  </div>;
}

// « Améliorer la voix », for the microphone when the computer offers it.
export const voiceEnhancementText = {title: 'Améliorer la voix', description: 'Ajuste la voix et réduit l’écho'};
// In the administrator mode, its lock before it, and the switch sets the
// policy (FixLock); locked, the switch is greyed for the administrator too,
// as the lock shows.
export function VoiceEnhancementSwitch({audio: {state, busy, run}}: {audio: Audio}) {
  const imposed = !!state.policyImposed?.voiceEnhancement;
  const change = settingChange(state, 'voiceEnhancement', on => api().SetVoiceEnhancement(on));
  return <>
    <FixLock state={state} setting="voiceEnhancement" what="l’amélioration de la voix" imposed={imposed} busy={busy} run={run}/>
    <Switch id="voice-enhancement" checked={state.voiceEnhancement} disabled={busy || imposed}
      onCheckedChange={on => void run(() => change(on))}/>
  </>;
}
export const hasVoiceEnhancement = (audio: Audio) => audio.input && audio.state.voiceEnhancementAvailable;

// The devices to choose from; as rows of a settings group, or as a list.
export function AudioDevices({audio: {kind, input, devices, state, busy, run}}: {audio: Audio}) {
  if (devices.length === 0) return <SettingsRow description="Aucun périphérique détecté."/>;
  // The rows of the group of its section (SettingsChoice), not a group of
  // their own.
  return <RadioGroup aria-label={input ? 'Microphones' : 'Sorties'} value={devices.find(d => d.default)?.id ?? ''} disabled={busy || !!state.audioDevicesError}
    className="gap-0" onValueChange={id => void run(() => input ? api().SelectMicrophone(id) : api().SelectSpeaker(id))}>
    {devices.map(device => <SettingsChoice key={device.id} id={`${kind}-${device.id}`} value={device.id} title={device.name}/>)}
  </RadioGroup>;
}

// Live input level during a bounded microphone test, stopped on unmount.
export function useInputMeter(enabled: boolean) {
  const [active, setActive] = useState(false);
  const [level, setLevel] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    const off = onInputLevel((next, running) => { setLevel(next); setActive(running); });
    return () => { off(); void api().StopInputTest().catch(() => {}); };
  }, [enabled]);
  return {
    active, level,
    toggle: async () => {
      if (active) { await api().StopInputTest(); return; }
      setLevel(0); setActive(true);
      try { await api().StartInputTest(); } catch (e) { setActive(false); throw e; }
    },
  };
}
