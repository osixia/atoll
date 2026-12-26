import { useState } from 'react';
import { Bluetooth } from 'lucide-react';
import { setBy } from '@/lib/organization';
import { ForbidLock } from '@/components/admin-rules';
import { api, type State } from '@/bridge';
import { bluetoothSearching, FullDeviceItem, useBluetoothSearch } from '@/components/device-control';
import { DeviceNotices } from '@/components/pages/usb';
import { ReturningAdvice } from '@/components/inputs-returning';
import { RefreshButton } from '@/components/refresh-button';
import { SettingsGroup, SettingsLabel, SettingsMore, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// The other devices shown at first, the nearest ones.
const nearbyShown = 5;

// Bluetooth devices: the host keeps the radio and the pairings; a connected
// device follows the same attribution rules as a USB one (ARCHITECTURE.md
// 10.4). The backend orders connected devices, paired devices, stabilized
// signal levels and names, as for Wi-Fi. Keep that order while searching:
// the paired devices first, then the others around, the nearest few until
// the rest is asked for.
export function BluetoothSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {present, enabled} = state.bluetooth;
  const [more, setMore] = useState(false);
  useBluetoothSearch(state.bluetooth);
  // Forbidden, it stays shown, its lock with it: the administrator allows it
  // again here.
  if (!present && !state.policyImposed?.bluetoothOff) return <SettingsSection icon={<Bluetooth/>} title="Bluetooth">
    <SettingsRow description={state.devicesError || 'Pas de Bluetooth sur cet ordinateur.'}/>
  </SettingsSection>;
  const listed = state.devices.filter(d => d.bus === 'bluetooth');
  const paired = listed.filter(d => d.paired);
  const others = listed.filter(d => !d.paired);
  const hidden = others.length - nearbyShown;
  const item = (d: typeof listed[number]) => <FullDeviceItem key={d.id} device={d} state={state} environments={state.environments} rules={state.stationRules} busy={busy} run={run}/>;
  return <SettingsSection bare icon={<Bluetooth/>} title="Bluetooth"
    action={<div className="flex items-center gap-2">
      <ForbidLock state={state} rule="bluetooth" what="le Bluetooth" forbidden={!!state.policyImposed?.bluetoothOff} busy={busy} run={run}/>
      <RefreshButton searching={bluetoothSearching(state.bluetooth)} label="Chercher de nouveau les périphériques" busyLabel="Recherche des périphériques…"
        ariaLabel="Actualiser la liste des périphériques Bluetooth" disabled={busy || !enabled} onClick={() => void run(() => api().ScanBluetooth())}/>
      <Switch aria-label="Bluetooth" checked={enabled} disabled={busy || !!state.policyImposed?.bluetoothOff} onCheckedChange={value => void run(() => api().SetBluetoothEnabled(value))}/>
    </div>}>
    <ReturningAdvice returning={state.returning}/>
    {(!enabled || !listed.length || !state.passthrough || !!state.devicesError) && <SettingsGroup>
      <DeviceNotices state={state}/>
      {!enabled ? <SettingsRow description={state.policyImposed?.bluetoothOff ? `Le Bluetooth est coupé ${setBy(state, 'bluetooth')}.` : state.airplane ? 'Mode avion activé : le Bluetooth est coupé.' : 'Le Bluetooth est désactivé.'}/>
        : !listed.length && <SettingsRow description={state.bluetooth.discovering ? 'Recherche des périphériques…' : 'Aucun périphérique détecté.'}/>}
    </SettingsGroup>}
    {enabled && paired.length > 0 && <SettingsGroup>{paired.map(item)}</SettingsGroup>}
    {enabled && others.length > 0 && <section className="grid gap-2" aria-label="Autres périphériques">
      <SettingsLabel>Autres périphériques</SettingsLabel>
      <SettingsGroup>
        {(more ? others : others.slice(0, nearbyShown)).map(item)}
        {hidden > 0 && <SettingsMore open={more} onOpenChange={setMore}>{more ? 'Afficher moins' : hidden > 1 ? `Afficher les ${hidden} autres périphériques` : 'Afficher l’autre périphérique'}</SettingsMore>}
      </SettingsGroup>
    </section>}
  </SettingsSection>;
}
