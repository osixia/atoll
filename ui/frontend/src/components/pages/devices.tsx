import { useEffect, useRef, useState } from 'react';
import { api, type DeviceRules, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { DeviceLock, FixLock, settingChange } from '@/components/admin-rules';
import { DeviceLists, KindChecks, rulesOf } from '@/components/device-rules';
import { AdvancedSection } from '@/components/advanced-settings';
import { BluetoothSection } from '@/components/pages/bluetooth';
import { USBSection } from '@/components/pages/usb';
import { CameraSection } from '@/components/camera-control';
import { SettingsRow } from '@/components/settings-group';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// The rules of the station, folded in the advanced settings over the whole
// width, as on the other pages: what every environment may receive, within
// the policy of the organisation; each environment hardens them further.
function StationRules({state, busy, run, show}: {state: State; busy: boolean; run: Run; show: boolean}) {
  const [open, setOpen] = useState(show);
  const place = useRef<HTMLDivElement>(null);
  // Asked from the page of an environment: open, and brought into view.
  useEffect(() => {
    if (!show) return;
    setOpen(true);
    const frame = requestAnimationFrame(() => place.current?.scrollIntoView({block: 'start', behavior: 'smooth'}));
    return () => cancelAnimationFrame(frame);
  }, [show]);
  const change = (rules: DeviceRules) => void run(() => api().SetStationRules(rules));
  // A part the policy imposes shows as it gives it, greyed; osixia-atoll-agent
  // keeps the rest of the person's rules within it.
  const p = state.devicePolicy ?? {};
  const mine = rulesOf(state.stationRules);
  const offOf = (bus: string, imposed?: string[]) => imposed ?? mine.off.filter(k => k.startsWith(`${bus}/`));
  const shown: DeviceRules = {off: [...offOf('usb', p.usbKindsOff), ...offOf('bluetooth', p.bluetoothKindsOff)], allow: p.allowed ?? mine.allow, deny: p.denied ?? mine.deny};
  const lock = (part: 'usbKinds' | 'bluetoothKinds' | 'allowed' | 'denied', what: string) => <DeviceLock state={state} part={part} what={what} busy={busy} run={run}/>;
  return <div ref={place} className="min-w-0 lg:col-span-2">
    <AdvancedSection open={open} onOpenChange={setOpen} description="Les périphériques que tous les îlots peuvent recevoir. Chacun peut en accepter moins dans sa page.">
      <AskDevices state={state} busy={busy} run={run}/>
      <SettingsRow className="items-start">
        <div className="grid w-full gap-6 sm:grid-cols-2">
          <div className="grid content-start gap-3">
            <div className="flex min-h-8 items-center gap-1"><Label>USB</Label>{lock('usbKinds', 'les types de périphériques USB')}</div>
            <KindChecks bus="usb" kinds={state.hardenedKinds} rules={shown} locked={!!p.usbKindsOff} busy={busy} change={change}/>
          </div>
          <div className="grid content-start gap-3">
            <div className="flex min-h-8 items-center gap-1"><Label>Bluetooth</Label>{lock('bluetoothKinds', 'les types de périphériques Bluetooth')}</div>
            <KindChecks bus="bluetooth" kinds={state.hardenedKinds} rules={shown} locked={!!p.bluetoothKindsOff} busy={busy} change={change}/>
          </div>
        </div>
      </SettingsRow>
      <SettingsRow className="items-start">
        <div className="w-full"><DeviceLists rules={shown} devices={state.devices} busy={busy} change={change}
          locks={{allow: lock('allowed', 'cette liste'), deny: lock('denied', 'cette liste')}} locked={{allow: !!p.allowed, deny: !!p.denied}}/></div>
      </SettingsRow>
    </AdvancedSection>
  </div>;
}

// On, a device plugged in or connected waits for the person's choice rather
// than going by itself to the islet open, or to the one it last served.
function AskDevices({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const imposed = !!state.policyImposed?.askDevices;
  return <SettingsRow title="Toujours demander où va un périphérique" htmlFor="ask-devices" whole
    description={<>
      <span className="block">Sinon, un périphérique branché va dans l’îlot ouvert, ou dans celui où il a servi en dernier.</span>
      {imposed && <span className="block">Réglé {setBy(state, 'askDevices')}.</span>}
    </>}>
    <FixLock state={state} setting="askDevices" what="la question pour chaque périphérique" imposed={imposed} busy={busy} run={run}/>
    <Switch id="ask-devices" checked={!!state.askDevices} disabled={busy || imposed}
      onCheckedChange={on => void run(() => settingChange(state, 'askDevices', value => api().SetAskDevices(value))(on))}/>
  </SettingsRow>;
}

// One grid of two columns: the camera then USB on the left, Bluetooth on the
// right, so that the camera does not push it down; the rules of the station
// folded over the whole width.
export function DevicesPage({state, busy, run, showRules = false}: {state: State; busy: boolean; run: Run; showRules?: boolean}) {
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2">
    <div className="grid min-w-0 content-start gap-8">
      <CameraSection state={state} busy={busy} run={run}/>
      <USBSection state={state} busy={busy} run={run}/>
    </div>
    <BluetoothSection state={state} busy={busy} run={run}/>
    <StationRules state={state} busy={busy} run={run} show={showRules}/>
  </div>;
}
