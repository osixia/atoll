import { EthernetPort, RotateCw, UserCog, Waypoints, Wifi } from 'lucide-react';
import { api, type State } from '@/bridge';
import { lockedForAll, setBy } from '@/lib/organization';
import { settingsUnreadText, settingsUnreadTitle } from '@/components/about';
import { PolicyLimitRow, PolicyRules, ForbidLock, settingRules } from '@/components/admin-rules';
import { EthernetDevices, OtherWiFiButton, PortalNotice, secureSummary, toneText, WiFiNetworks, wifiSearching } from '@/components/network-control';
import { NetworkCertificateSection } from '@/components/network-certificate';
import { RefreshButton } from '@/components/refresh-button';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import { AddNetwork, HostInternetSection, VPNManagement } from '@/components/vpn-management';

type Run = (action: () => Promise<void>) => Promise<void>;

// Two columns of one grid: the Wi-Fi on the left, the cable and the direct
// Internet of this computer on the right, then the private networks, each
// islet choosing its use in a row. A sign-in page asked for by the cable
// above everything.
export function NetworkPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  return <div className="grid items-start gap-x-6 gap-y-8 lg:grid-cols-2">
    <div className="empty:hidden lg:col-span-2"><PortalNotice state={state} busy={busy} run={run} listed/></div>
    {state.vpn?.settingsUnread && <SettingsGroup className="lg:col-span-2">
      <SettingsRow role="status" title={<span className="text-destructive">{settingsUnreadTitle}</span>} description={settingsUnreadText(state)}/>
    </SettingsGroup>}
    <WiFiSection state={state} busy={busy} run={run}/>
    <div className="grid min-w-0 content-start gap-8">
      <EthernetSection state={state} busy={busy} run={run}/>
      <NetworkCertificateSection state={state} busy={busy} run={run}/>
      <SettingsSection title="Pages de connexion">
        <SettingsRow htmlFor="portal-pages" title="Autoriser les pages de connexion des réseaux"
          description={state.policyImposed?.portalPagesOff ? `Interdit ${setBy(state, 'portalPages')}.` : 'Certains réseaux, dans les hôtels ou les gares par exemple, demandent de remplir une page avant d’accéder à Internet.'}>
          <Switch id="portal-pages" checked={!state.portal.pagesOff && !state.policyImposed?.portalPagesOff}
            disabled={busy || !!state.policyImposed?.portalPagesOff} onCheckedChange={enabled => void run(() => api().SetPortalPages(enabled))}/>
        </SettingsRow>
      </SettingsSection>
      <HostInternetSection state={state} busy={busy} run={run}/>
      <PrivateNetworksSection state={state} busy={busy} run={run}/>
    </div>
    <AdminSection state={state} busy={busy} run={run}/>
  </div>;
}

// What only the administrator sees, in one place under the rest, over the
// whole width, in the administrator mode: the rules of this computer and
// the networks it is given, by kind of network; the locks of the switches
// stay beside them, since they lock that switch.
function AdminSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  if (!settingRules(state)) return null;
  const imposed = state.policyImposed;
  const wifi = state.wifiRadio.present;
  const relayed = state.ethernet.some(e => e.relayed || e.usb) || !!imposed?.relayedCardsOff;
  const vpn = !!state.vpn?.available;
  return <SettingsSection icon={<UserCog/>} title="Administration" className="lg:col-span-2"
    description="Ce que cet ordinateur permet aux personnes qui l’utilisent. Un réseau entre dans les réglages de l’organisation depuis son propre menu.">
    <div className="grid items-start gap-x-6 gap-y-6 lg:grid-cols-2">
      {wifi && <div className="grid min-w-0 content-start gap-6">
        <PolicyRules state={state} busy={busy} run={run} title="Wi-Fi" rules={[
          {rule: 'openWifi', title: 'Autoriser les Wi-Fi sans mot de passe', description: 'Ceux des gares ou des cafés, où d’autres peuvent lire ce qui passe.', forbidden: !!imposed?.openWifiOff},
          {rule: 'weakWifi', title: 'Autoriser les Wi-Fi peu protégés', description: 'Ceux des anciennes box, dont le mot de passe se devine plus facilement.', forbidden: !!imposed?.weakWifiOff},
          // Only once there are networks to keep: else the Wi-Fi would be off.
          ...(state.orgNetworks?.wifis.length || imposed?.onlyOrgWifi ? [{rule: 'otherWifi' as const, title: 'Autoriser les autres Wi-Fi', description: 'Sinon, cet ordinateur ne rejoint que les Wi-Fi de l’organisation.', forbidden: !!imposed?.onlyOrgWifi}] : []),
        ]}/>
      </div>}
      <div className="grid min-w-0 content-start gap-6">
        {relayed && <PolicyRules state={state} busy={busy} run={run} title="Câble réseau" rules={[
          {rule: 'relayedCards', title: 'Autoriser les prises moins protégées', description: 'Celles qui passent par cet ordinateur avant d’aller sur le réseau, et les adaptateurs USB.', forbidden: !!imposed?.relayedCardsOff},
        ]}/>}
        <FixedAddressRules state={state} busy={busy} run={run}/>
        {/* By Wi-Fi as by cable: a group of its own. */}
        <PolicyRules state={state} busy={busy} run={run} title="Pages de connexion" rules={[
          {rule: 'portalPages', title: 'Autoriser les pages de connexion des réseaux', description: 'Celles des hôtels ou des gares, à remplir avant d’avoir Internet.', forbidden: !!imposed?.portalPagesOff},
        ]}>
          {!imposed?.portalPagesOff && <PolicyLimitRow state={state} busy={busy} run={run} name="portalMinutes" title="Page de connexion au Wi-Fi"
            description="Temps laissé à cette personne pour se connecter quand un réseau demande de remplir une page." label={value => `${value} min`}/>}
        </PolicyRules>
        {vpn && <PolicyRules state={state} busy={busy} run={run} title="Réseaux privés" rules={[
          {rule: 'vpnAssign', title: 'Autoriser à choisir le réseau de chaque îlot', description: 'Ses réseaux privés, le Wi-Fi ou le câble, le réseau local.', forbidden: !!imposed?.vpnAssignOff},
          {rule: 'vpnConnect', title: 'Autoriser à connecter et couper les réseaux privés', description: 'Sinon, ils restent comme ils sont.', forbidden: !!imposed?.vpnConnectOff},
        ]}/>}
      </div>
    </div>
  </SettingsSection>;
}

// The fixed addresses, by Wi-Fi as by cable: whether the person enters one,
// and those the organisation gives, which the administrator may drop unless
// it locks them for everyone.
export function FixedAddressRules({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const locked = lockedForAll(state, 'localAddresses');
  return <SettingsSection title="Adresses fixes">
    <SettingsRow htmlFor="own-addresses" title="Autoriser à saisir une adresse fixe"
      description={locked ? `Réglé ${setBy(state, 'localAddresses')}.` : 'Pour un réseau qui n’en donne pas automatiquement.'}>
      <Switch id="own-addresses" checked={state.ownAddresses !== false} disabled={busy || locked} onCheckedChange={allowed => void run(() => api().SetOwnAddresses(allowed))}/>
    </SettingsRow>
    {state.locked?.fixedAddresses === 'person' && <SettingsRow title="Adresses données par votre organisation" description="Sans elles, cet ordinateur reprend l’adresse que donne chaque réseau, ou celle saisie ici. Seule votre organisation pourra les redonner.">
      <Button variant="outline" disabled={busy} onClick={() => void run(() => api().DropGivenAddresses())}>Ne plus utiliser</Button>
    </SettingsRow>}
  </SettingsSection>;
}

// The Wi-Fi networks around, and those saved out of range; a new search
// beside the switch, besides the one made every 30 s while the page shows.
function WiFiSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const radio = state.wifiRadio;
  const forbidden = !!state.policyImposed?.wifiOff;
  return <SettingsSection bare icon={<Wifi/>} title="Wi-Fi"
    action={radio.present && <div className="flex items-center gap-2">
      <ForbidLock state={state} rule="wifi" what="le Wi-Fi" forbidden={forbidden} busy={busy} run={run}/>
      <RefreshButton searching={wifiSearching(radio)} label="Chercher de nouveau les réseaux" busyLabel="Recherche des réseaux…"
        ariaLabel="Actualiser la liste des Wi-Fi" disabled={busy || !radio.enabled} onClick={() => void run(() => api().RefreshWiFi())}/>
      <OtherWiFiButton state={state} busy={busy} disabled={!radio.enabled || forbidden} run={run}/>
      <Switch aria-label="Wi-Fi" checked={radio.enabled} disabled={busy || forbidden} onCheckedChange={value => void run(() => api().SetWiFiEnabled(value))}/>
    </div>}>
    {/* Off, the list says why in a single row (WiFiNetworks); still on
        while the cut of the organisation applies, it says it above. */}
    {forbidden && radio.enabled && <SettingsGroup><SettingsRow description={`Le Wi-Fi est coupé ${setBy(state, 'wifi')}.`}/></SettingsGroup>}
    {state.networkError && <SettingsGroup><SettingsRow description={<span className="text-destructive">{state.networkError}</span>}/></SettingsGroup>}
    <WiFiNetworks state={state} busy={busy} run={run} rows/>
  </SettingsSection>;
}

// The network ports of this computer, all turned on or off by the switch.
function EthernetSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const forbidden = !!state.policyImposed?.cableOff;
  const enabled = state.ethernet.some(e => e.managed && e.enabled);
  return <SettingsSection bare icon={<EthernetPort/>} title="Câble réseau"
    action={<div className="flex items-center gap-2">
      <ForbidLock state={state} rule="cable" what="les prises réseau" forbidden={forbidden} busy={busy} run={run}/>
      <Switch aria-label="Câble réseau" checked={enabled} disabled={busy || forbidden || !state.ethernet.some(e => e.canToggle)} onCheckedChange={value => void run(() => api().SetAllEthernetEnabled(value))}/>
    </div>}>
    {/* Cut by the organisation, a single message, as for the Bluetooth:
        the ports, all « Non autorisée », would only repeat it. */}
    {forbidden ? <SettingsGroup><SettingsRow description={`Les prises réseau sont coupées ${setBy(state, 'cable')}.`}/></SettingsGroup>
      : <EthernetDevices state={state} busy={busy} run={run} rows/>}
  </SettingsSection>;
}

// The private networks, with their remote access: in one sentence what goes
// wrong first, with what to do, a retry beside the title when it may help;
// each path is in the diagnostic. In the target they come from the MDM
// policy.
function PrivateNetworksSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const summary = secureSummary(state);
  const vpn = state.vpn;
  // Each network says its own state in its row; the section speaks only
  // when it fails, to say what to do, or while it has none, to say what it
  // is for.
  const failed = !!summary?.failed;
  const empty = !vpn?.places?.length && !vpn?.configs?.length;
  const fixed = !!vpn?.available && !vpn.canManage;
  return <SettingsSection bare icon={<Waypoints/>} title="Réseaux privés"
    action={<div className="flex items-center gap-2 empty:hidden">
      {/* Adding and changing them, locked for everyone left of the buttons, as everywhere,
          as a switch: the administrator sees it greyed, to allow it again. */}
      {vpn?.available && <ForbidLock state={state} rule="vpnManage" what="d’ajouter et de modifier les réseaux privés" forbidden={!!state.policyImposed?.vpnManageOff} busy={busy} run={run}/>}
      {summary?.failed && <Button size="sm" disabled={busy || vpn?.canConnect === false} onClick={() => void run(() => api().RetryTunnels())}><RotateCw/>Réessayer</Button>}
      {vpn?.available && (vpn.canManage || settingRules(state)) && <AddNetwork state={state} busy={busy} run={run} disabled={!vpn.canManage}/>}
    </div>}
    description={(failed || empty || fixed) ? <>
      {failed ? <span className={toneText(summary?.tone)}>{summary?.text}</span> : empty && 'Les réseaux du bureau ou de la maison, à distance ou sur place, et les îlots qui y ont accès.'}
      {fixed && <span className="block">Les réseaux privés sont fixés {setBy(state, 'vpn')}.</span>}
    </> : undefined}>
    <VPNManagement state={state} busy={busy} run={run}/>
  </SettingsSection>;
}
