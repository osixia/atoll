import { useEffect, useRef, useState } from 'react';
import { api, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { FixLock, settingChange } from '@/components/admin-rules';
import { DeviceRules } from '@/components/device-rules';
import { AdvancedSection } from '@/components/advanced-settings';
import { BluetoothSection } from '@/components/pages/bluetooth';
import { USBSection } from '@/components/pages/usb';
import { CameraSection } from '@/components/camera-control';
import { SettingsRow } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// The rules of the station, folded in the advanced settings over the whole
// width, as on the other pages: what every environment may receive, within
// the policy of the organisation; the rules of an environment come first.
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
  return <div ref={place} className="min-w-0 lg:col-span-2">
    <AdvancedSection open={open} onOpenChange={setOpen} description="Les périphériques que tous les îlots peuvent recevoir. Les choix faits dans la page d’un îlot passent avant.">
      <AskDevices state={state} busy={busy} run={run}/>
      <SettingsRow className="items-start"><DeviceRules state={state} busy={busy} run={run}/></SettingsRow>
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
