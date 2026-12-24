import { api, type State } from '@/bridge';
import { EthernetDevices, OtherWiFiButton, PortalNotice, WiFiNetworks, wifiSearching } from '@/components/network-control';
import { MiniView } from '@/components/mini-view';
import { RefreshButton } from '@/components/refresh-button';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// The compact windows of the access of the computer to the network
// (ARCHITECTURE.md 9.5), one per tile of the Control centre: the Wi-Fi, and
// the cable. Each has a captive portal first, then its rows of the page
// Réseau, the whole list kept: the view scrolls; a switch after the title
// turns the Wi-Fi, or all the network ports, off and on. The connection of
// the islet, its profile and its tunnels, has its own view (mini-connection).
export function MiniWiFi({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const radio = state.wifiRadio;
  return <MiniView title="Wi-Fi" page="network"
    toggle={radio.present && <Switch aria-label="Activer le Wi-Fi" checked={radio.enabled} disabled={busy || !!state.policyImposed?.wifiOff} onCheckedChange={value => void run(() => api().SetWiFiEnabled(value))}/>}
    actions={radio.present && <>
      <RefreshButton searching={wifiSearching(radio)} label="Chercher de nouveau les réseaux" busyLabel="Recherche des réseaux…"
        ariaLabel="Actualiser la liste des Wi-Fi" disabled={busy || !radio.enabled} onClick={() => void run(() => api().RefreshWiFi())}/>
      <OtherWiFiButton state={state} busy={busy} disabled={!radio.enabled || !!state.policyImposed?.wifiOff} run={run}/>
    </>}>
    <PortalNotice state={state} busy={busy} run={run} compact listed/>
    <WiFiNetworks state={state} busy={busy} run={run} rows fold={false}/>
  </MiniView>;
}

export function MiniCable({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const wired = state.ethernet.some(e => e.managed && e.enabled);
  return <MiniView title="Câble" page="network"
    toggle={state.ethernet.length > 0 && <Switch aria-label="Activer les prises réseau" checked={wired}
      disabled={busy || !!state.policyImposed?.cableOff || !state.ethernet.some(e => e.canToggle)} onCheckedChange={value => void run(() => api().SetAllEthernetEnabled(value))}/>}>
    <PortalNotice state={state} busy={busy} run={run} compact listed/>
    <EthernetDevices state={state} busy={busy} run={run} rows/>
  </MiniView>;
}
