import { useState } from 'react';
import { api, asksKeyboard, hostOnly, type Peripheral, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { bluetoothSearching, ConnectButton, DeviceItem, ForgetMenu, KeyboardAnswer, PairButton, useBluetoothSearch, LendItem } from '@/components/device-control';
import { Button } from '@/components/ui/button';
import { MiniSection, MiniView } from '@/components/mini-view';
import { ReturningAdvice } from '@/components/inputs-returning';
import { RefreshButton } from '@/components/refresh-button';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { DeviceSections } from '@/components/device-sections';
import { ItemActions } from '@/components/ui/item';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// The Bluetooth devices around, not paired yet, to pair in place: the other
// devices, as the other networks of the Wi-Fi view; searched while the
// window is shown, like the Wi-Fi networks. Titled « Autres périphériques »
// only below other devices.
function Nearby({state, busy, run, titled}: {state: State; busy: boolean; run: Run; titled: boolean}) {
  useBluetoothSearch(state.bluetooth);
  const nearby = state.devices.filter(d => d.bus === 'bluetooth' && !d.paired);
  return <MiniSection title={titled ? 'Autres périphériques' : undefined}>
    <SettingsGroup>
      {nearby.length ? nearby.map(d => <DeviceItem key={d.id} rows device={d} colors={state.environmentColors} islets={state.environments}>
        {!d.refusal && <ItemActions><PairButton device={d} busy={busy} run={run} reveal={!busy}/></ItemActions>}
      </DeviceItem>) : <SettingsRow description={state.bluetooth.discovering ? 'Recherche des périphériques…' : 'Aucun périphérique détecté.'}/>}
    </SettingsGroup>
  </MiniSection>;
}

// Compact window Bluetooth of « Cet ordinateur »: the radio, the search, the
// pairing, and every paired device, connected or disconnected here, whatever
// the islet shown (ARCHITECTURE.md 10.4). Giving a device to an islet is in
// « Périphériques »; a keyboard to accept still asks here, the computer's.
export function MiniBluetooth({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {present, enabled} = state.bluetooth;
  const searchable = present && enabled;
  // The paired device asked to be forgotten, by its menu.
  const [forgetting, setForgetting] = useState('');
  const paired = state.devices.filter(d => d.bus === 'bluetooth' && d.paired);
  const notices = [
    state.devicesError && <SettingsRow key="error" description={<span className="text-destructive">{state.devicesError}</span>}/>,
  ].filter(Boolean);
  // Where a connected device serves, in words of the computer: a device the
  // islets share works everywhere (deviceStatus), one given to an islet is
  // in it, another is connected.
  const status = (d: Peripheral) => d.connected && !hostOnly(d) && !d.attached && !asksKeyboard(d) && !d.refusal ? 'Connecté' : undefined;
  return <MiniView title="Bluetooth" page="devices"
    toggle={present && <Switch aria-label="Activer le Bluetooth" checked={enabled} disabled={busy || !!state.policyImposed?.bluetoothOff}
      onCheckedChange={value => void run(() => api().SetBluetoothEnabled(value))}/>}
    actions={searchable && <RefreshButton searching={bluetoothSearching(state.bluetooth)} label="Chercher de nouveau les périphériques" busyLabel="Recherche des périphériques…"
      ariaLabel="Actualiser la liste des périphériques Bluetooth" disabled={busy} onClick={() => void run(() => api().ScanBluetooth())}/>}>
    {notices.length > 0 && <SettingsGroup>{notices}</SettingsGroup>}
    <ReturningAdvice returning={state.returning}/>
    {!present
      ? <SettingsGroup><SettingsRow description="Pas de Bluetooth sur cet ordinateur."/></SettingsGroup>
      : !enabled
      ? <SettingsGroup><SettingsRow description={state.policyImposed?.bluetoothOff ? `Le Bluetooth est coupé ${setBy(state, 'bluetooth')}.` : state.airplane ? 'Mode avion activé : le Bluetooth est coupé.' : 'Le Bluetooth est désactivé.'}/></SettingsGroup>
      : <>
        {paired.length > 0 && <SettingsGroup>
          {paired.map(d => <DeviceItem key={d.id} rows device={d} colors={state.environmentColors} islets={state.environments} status={status(d)}
            below={forgetting === d.id && <div className="grid w-full gap-2 text-sm">
              <p>Oublier « {d.label} » ? Il faudra le jumeler de nouveau.{d.connected && ' Il sera déconnecté.'}</p>
              <div className="flex gap-2">
                <Button size="sm" variant="destructive" disabled={busy} onClick={() => { setForgetting(''); void run(() => api().ForgetBluetooth(d.id)); }}>Oublier</Button>
                <Button size="sm" variant="ghost" onClick={() => setForgetting('')}>Annuler</Button>
              </div>
            </div>}>
            {!d.refusal && <ItemActions>{asksKeyboard(d) || d.declined ? <KeyboardAnswer device={d} busy={busy} run={run}/> : <ConnectButton device={d} busy={busy} run={run}/>}</ItemActions>}
            {forgetting !== d.id && <ItemActions><ForgetMenu name={d.label} busy={busy} forget={() => setForgetting(d.id)}/></ItemActions>}
          </DeviceItem>)}
        </SettingsGroup>}
        <Nearby state={state} busy={busy} run={run} titled={paired.length > 0}/>
      </>}
  </MiniView>;
}


// Compact window « Périphériques » of the Control centre: what may go to the islet
// shown, USB and Bluetooth together, but its camera, which has its own view
// (ARCHITECTURE.md 10.4). What the computer keeps (speakers, headsets,
// keyboards, mice) is in the sound and in the Bluetooth view; a keyboard to
// accept still asks here. Pairing is in the Bluetooth view, no search runs
// here.
export function MiniIsletDevices({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const environment = state.environment;
  const islet = state.environments.find(e => e.id === environment);
  const devices = state.devices.filter(d => d.kind !== 'camera' && (!hostOnly(d) || !!d.waiting) && !d.lend);
  const docks = state.devices.filter(d => d.connected && (d.lend === 'waiting' || d.lend === 'preparing' || d.lend === 'failed'));
  const peripherals = islet ? state.environmentPeripherals[islet.id] ?? {usb: true, bluetooth: true} : undefined;
  // What the islet may not have, said without offering to change it: that
  // is in the page of the islet.
  const closed = [
    !!islet && (!state.deviceAccess.usbEnabled || !peripherals?.usb) && 'USB',
    !!islet && !peripherals?.bluetooth && 'Bluetooth',
  ].filter(Boolean);
  const notices = [
    !state.passthrough && <SettingsRow key="simulated" description="Attribution simulée : dans le prototype, les périphériques ne passent pas encore réellement dans les îlots."/>,
    state.devicesError && <SettingsRow key="error" description={<span className="text-destructive">{state.devicesError}</span>}/>,
    islet && closed.length > 0 && <SettingsRow key="closed" description={`${islet.name} ne peut pas utiliser de périphérique ${closed.join(' ni ')}.`}/>,
    // Its Bluetooth devices wait for the Bluetooth of the computer.
    peripherals?.bluetooth && state.bluetooth.present && !state.bluetooth.enabled && <SettingsRow key="off" description={state.policyImposed?.bluetoothOff ? `Le Bluetooth est coupé ${setBy(state, 'bluetooth')} : ses périphériques ne sont pas disponibles.` : state.airplane ? 'Mode avion activé : les périphériques Bluetooth sont coupés.' : 'Le Bluetooth est désactivé : ses périphériques ne sont pas disponibles.'}/>,
  ].filter(Boolean);
  return <MiniView title="Périphériques" islet={islet}>
    {notices.length > 0 && <SettingsGroup>{notices}</SettingsGroup>}
    {/* A dock to lend serves the computer, but its question comes here,
        where its label in the bar leads (ARCHITECTURE.md 11.6.1). */}
    {docks.length > 0 && <SettingsGroup>{docks.map(d => <LendItem key={d.id} device={d} state={state} busy={busy} run={run}/>)}</SettingsGroup>}
    <DeviceSections devices={devices} environment={environment} colors={state.environmentColors} islets={state.environments} busy={busy} run={run} hideSubject noSearch/>
  </MiniView>;
}
