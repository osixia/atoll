import type { ReactNode } from 'react';
import { Camera } from 'lucide-react';
import { setBy } from '@/lib/organization';
import { api, type DeviceRules, type State } from '@/bridge';
import { FullDeviceItem } from '@/components/device-control';
import { DeviceSections } from '@/components/device-sections';
import { ForbidLock } from '@/components/admin-rules';
import { DeviceAccessSwitch } from '@/components/device-access-switch';
import { rulesOf } from '@/components/device-rules';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';
import { MiniView } from '@/components/mini-view';
import { DeviceNotices } from '@/components/pages/usb';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;
const cameraKey = 'usb/camera';
export const cameraAllowed = (rules?: DeviceRules) => !rulesOf(rules).off.includes(cameraKey);
export function cameraRules(rules: DeviceRules | undefined, enabled: boolean): DeviceRules {
  const current = rulesOf(rules);
  return {...current, off: [...current.off.filter(key => key !== cameraKey), ...(enabled ? [] : [cameraKey])]};
}

// This controls permission, independently of generic USB, not current use.
// forbidden: by the policy to this islet, beside its lock.
export function CameraPermission({id, state, busy, run, forbidden = false, lock}: {id: string; state: State; busy: boolean; run: Run; forbidden?: boolean; lock?: ReactNode}) {
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const available = state.deviceAccess.usbEnabled && state.deviceAccess.cameraEnabled;
  return <SettingsRow icon={<Camera/>} title="Caméra" description={!available ? 'Caméra désactivée sur cet ordinateur.' : forbidden ? `Interdite ${setBy(state, 'islets')}.` : `${name} peut utiliser une caméra.`} htmlFor={`${id}-camera`} whole>
          {lock}
          <Switch id={`${id}-camera`} aria-label={`Caméra pour ${name}`} disabled={busy || !available || forbidden}
      checked={available && !forbidden && cameraAllowed(state.environmentRules[id])}
      onCheckedChange={enabled => void run(() => api().SetEnvironmentRules(id, cameraRules(state.environmentRules[id], enabled)))}/>
        </SettingsRow>;
}

// Camera assignment uses the same choices, actions and sections as USB,
// from the point of view of the islet of the compact view.
function CameraDevices({state, busy, run, environment}: {state: State; busy: boolean; run: Run; environment: string}) {
  const cameras = state.devices.filter(d => d.kind === 'camera');
  const notices = [
    !state.passthrough && <SettingsRow key="simulated" description="Attribution simulée : dans le prototype, les périphériques ne passent pas encore réellement dans les îlots."/>,
    state.devicesError && <SettingsRow key="error" description={<span className="text-destructive">{state.devicesError}</span>}/>,
    !cameras.length && <SettingsRow key="none" description="Aucune caméra USB détectée."/>,
  ].filter(Boolean);
  return <>
    {notices.length > 0 && <SettingsGroup>{notices}</SettingsGroup>}
    <DeviceSections devices={cameras} environment={environment} colors={state.environmentColors} islets={state.environments}
      busy={busy} run={run} camera hideSubject/>
  </>;
}

// The cameras of the computer, in the same rows as the USB devices.
export function CameraSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const cameras = state.devices.filter(d => d.kind === 'camera');
  return <SettingsSection icon={<Camera/>} title="Caméra"
    action={<div className="flex items-center gap-2">
      <ForbidLock state={state} rule="camera" what="la caméra" forbidden={!!state.deviceAccess.cameraImposed} busy={busy} run={run}/>
      <DeviceAccessSwitch kind="camera" state={state} busy={busy} run={run}/>
    </div>}
    description={!state.deviceAccess.usbEnabled || !state.deviceAccess.cameraEnabled ? 'La caméra est désactivée pour tous les îlots.'
      : !state.deviceAccess.available ? 'Indisponible pour le moment. Si cela dure, redémarrez cet ordinateur.' : undefined}>
    <DeviceNotices state={state}/>
    {!cameras.length && <SettingsRow description="Aucune caméra USB détectée."/>}
    {cameras.map(d => <FullDeviceItem key={d.id} device={d} environments={state.environments} rules={state.stationRules} state={state} busy={busy} run={run}/>)}
  </SettingsSection>;
}

export function MiniCamera({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const islet = state.environments.find(e => e.id === state.environment);
  return <MiniView title="Caméra" islet={islet}>
    <CameraDevices state={state} busy={busy} run={run} environment={state.environment}/>
  </MiniView>;
}
