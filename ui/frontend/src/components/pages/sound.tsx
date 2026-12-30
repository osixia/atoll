import { Mic, Volume2 } from 'lucide-react';
import { api, type AudioKind, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { AdvancedSection } from '@/components/advanced-settings';
import { FixLock, ForbidLock, settingChange } from '@/components/admin-rules';
import { DeviceAccessSwitch } from '@/components/device-access-switch';
import { AudioDevices, AudioMeter, AudioTest, AudioVolume, audioTitle, hasVoiceEnhancement, useAudio, VoiceEnhancementSwitch, voiceEnhancementText } from '@/components/audio-control';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;
type Props = {state: State; busy: boolean; run: Run; onEditing(editing: boolean): void};

// The output and the input side by side, each a group of rows: volume,
// then the devices to choose from; the advanced settings below, folded.
export function SoundPage(props: Props) {
  const {state, busy, run} = props;
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2">
    <AudioSection kind="output" {...props}/>
    <AudioSection kind="input" {...props}/>
    <AdvancedSection className="lg:col-span-2">
      <SettingsRow title="Réduire la priorité des périphériques USB" htmlFor="usb-audio-priority" whole
        description={<>
          <span className="block">Privilégie les prises jack et les périphériques intégrés pour le son et le microphone. Les périphériques USB restent disponibles.</span>
          <span className="block">Le son peut se couper brièvement à chaque changement. Un périphérique choisi manuellement reste prioritaire.</span>
          {state.policyImposed?.reducedUsbAudio && <span className="block">Réglé {setBy(state, 'reducedUsbAudio')}.</span>}
          {state.usbPriority.error && <span className="block text-destructive">{state.usbPriority.error}</span>}
        </>}>
        <FixLock state={state} setting="reducedUsbAudio" what="la priorité réduite des périphériques USB" imposed={!!state.policyImposed?.reducedUsbAudio} busy={busy} run={run}/>
        <Switch id="usb-audio-priority" checked={state.usbPriority.enabled} disabled={busy || !state.usbPriority.available || !!state.policyImposed?.reducedUsbAudio}
          onCheckedChange={on => void run(() => settingChange(state, 'reducedUsbAudio', value => api().SetUSBPriorityReduced(value))(on))}/>
      </SettingsRow>
    </AdvancedSection>
  </div>;
}

// Its switch beside the title is that of every islet, kept by osixia-atoll-agent:
// off, none uses it, whatever its own settings; they are kept for after.
// In the administrator mode, the lock before it forbids it on this computer.
function AudioSection({kind, ...props}: Props & {kind: AudioKind}) {
  const audio = useAudio({kind, ...props});
  const {error, state} = audio;
  const access = state.deviceAccess;
  const on = kind === 'input' ? access.microphoneEnabled : access.speakersEnabled;
  return <SettingsSection icon={kind === 'input' ? <Mic/> : <Volume2/>} title={audioTitle(kind)}
    action={<div className="flex items-center gap-2">
      <ForbidLock state={state} rule={kind === 'input' ? 'microphone' : 'speakers'} what={kind === 'input' ? 'le micro' : 'le son'}
        forbidden={!!(kind === 'input' ? access.microphoneImposed : access.speakersImposed)} busy={props.busy} run={props.run}/>
      <DeviceAccessSwitch kind={kind === 'input' ? 'microphone' : 'speakers'} state={state} busy={props.busy} run={props.run}/>
    </div>}>
    {/* Off, nothing of it applies: its options are hidden, as on an islet;
        the message takes their place in the group, as on the Bluetooth page. */}
    {!on && <SettingsRow description={`${kind === 'input' ? 'Aucun îlot ne peut utiliser le micro.' : 'Aucun îlot ne peut faire de son.'}${(kind === 'input' ? access.microphoneImposed : access.speakersImposed) ? ` Réglé ${setBy(state, kind === 'input' ? 'microphone' : 'speakers')}.` : ''}`}/>}
    {on && !access.available && <SettingsRow description="Indisponible pour le moment. Si cela dure, redémarrez cet ordinateur."/>}
    {on && <>
      {/* At the top: the meter unfolding below the volume does not move the test. */}
      <SettingsRow aria-label={kind === 'input' ? 'Volume du microphone' : 'Volume principal'} className="items-start">
        <div className="grid min-w-0 flex-1 gap-1.5">
          <AudioVolume audio={audio} compact className="-ml-1.5"/>
          {/* Under the slider exactly: -1.5 of the row, 8 of the icon, 2 of the gap. */}
          <AudioMeter audio={audio} className="ml-8.5"/>
        </div>
        <AudioTest audio={audio}/>
      </SettingsRow>
      {error && <SettingsRow description={<span className="text-destructive">{error}</span>}/>}
      {hasVoiceEnhancement(audio) && <SettingsRow title={voiceEnhancementText.title} htmlFor="voice-enhancement" whole
        description={<>{voiceEnhancementText.description}{state.voiceEnhancementError && <span className="block text-destructive">{state.voiceEnhancementError}</span>}</>}>
        <VoiceEnhancementSwitch audio={audio}/>
      </SettingsRow>}
      <AudioDevices audio={audio}/>
    </>}
  </SettingsSection>;
}
