import { Usb } from 'lucide-react';
import type { State } from '@/bridge';
import { FullDeviceItem } from '@/components/device-control';
import { ForbidLock } from '@/components/admin-rules';
import { DeviceAccessSwitch } from '@/components/device-access-switch';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';

type Run = (action: () => Promise<void>) => Promise<void>;

// What every list of devices of the page says first: that the attribution
// is only recorded without the VMs driven (make dev), and
// the error of the devices.
export function DeviceNotices({state}: {state: State}) {
  return <>
    {!state.passthrough && <SettingsRow description="Attribution simulée : dans le prototype, les périphériques ne passent pas encore réellement dans les îlots."/>}
    {state.devicesError && <SettingsRow description={<span className="text-destructive">{state.devicesError}</span>}/>}
  </>;
}

// USB devices of the host and their attribution (ARCHITECTURE.md 10.4).
export function USBSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const usb = state.devices.filter(d => d.bus === 'usb' && d.kind !== 'camera');
  return <SettingsSection icon={<Usb/>} title="USB"
    action={<div className="flex items-center gap-2">
      {/* Forbidding it with a key in use in an islet asks first, as the switch does. */}
      <ForbidLock state={state} rule="usb" what="l’accès USB des îlots" forbidden={!!state.deviceAccess.usbImposed} busy={busy} run={run}
        ask={state.devices.some(d => d.bus === 'usb' && d.kind === 'storage' && d.attached) ? {title: 'Interdire l’accès USB ?',
          description: 'Une clé ou un disque est utilisé dans un îlot. Enregistrez les fichiers et éjectez-le depuis cet îlot avant de continuer.', confirm: 'Interdire'} : undefined}/>
      <DeviceAccessSwitch kind="usb" state={state} busy={busy} run={run}/>
    </div>}>
    <DeviceNotices state={state}/>
    {/* Off, no islet receives a device: the list is hidden, and the message
        takes its place in the group, as on the Bluetooth and Sound pages. */}
    {!state.deviceAccess.usbEnabled ? <SettingsRow description="L’accès USB des îlots est désactivé, y compris leurs caméras USB. Le clavier, la souris, le son et le réseau de cet ordinateur restent disponibles."/>
      : <>
        {!state.deviceAccess.available && <SettingsRow description="Indisponible pour le moment. Si cela dure, redémarrez cet ordinateur."/>}
        {usb.length === 0 && <SettingsRow description="Aucun périphérique USB branché."/>}
        {usb.map(d => <FullDeviceItem key={d.id} device={d} environments={state.environments} rules={state.stationRules} state={state} busy={busy} run={run}/>)}
      </>}
  </SettingsSection>;
}
