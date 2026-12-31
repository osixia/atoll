
// devices holds USB and Bluetooth, input the keyboard and the mouse.
// The page of an islet added from a file carries its identifier.
export type IsletPanel = `islet-${string}`;
export type Panel = 'sharing' | 'home' | 'sound' | 'network' | 'energy' | 'screen' | 'devices' | 'input' | 'settings' | 'windows' | 'about' | 'details' | 'questions' | 'shortcuts' | 'exchanges' | 'protection' | 'space' | 'updates' | 'organization' | 'computer' | 'persons' | 'transfer' | 'administration' | IsletPanel | IsletSettingsPanel | IsletBackupsPanel | IsletResourcesPanel;
export const isIsletPanel = (panel: unknown): panel is IsletPanel => typeof panel === 'string' && /^islet-[a-z0-9]{8}$/.test(panel);
// The settings of an islet, a page after its own: « debian/settings ».
export type IsletSettingsPanel = `${string}/settings`;
// Any islet identifier: the page checks it is one (App), osixia-atoll-ui too.
export const isIsletSettingsPanel = (panel: unknown): panel is IsletSettingsPanel => typeof panel === 'string' && /^[a-z0-9][a-z0-9-]{0,63}\/settings$/.test(panel);
// The islet a page of settings belongs to.
export const isletOfSettings = (panel: IsletSettingsPanel) => panel.slice(0, -'/settings'.length) as Panel;
export const isletSettings = (id: string) => `${id}/settings` as IsletSettingsPanel;
export type IsletBackupsPanel = `${string}/backups`;
export const isIsletBackupsPanel = (panel: unknown): panel is IsletBackupsPanel => typeof panel === 'string' && /^[a-z0-9][a-z0-9-]{0,63}\/backups$/.test(panel);
export const isletOfBackups = (panel: IsletBackupsPanel) => panel.slice(0, -'/backups'.length) as Panel;
export const isletBackups = (id: string) => `${id}/backups` as IsletBackupsPanel;
export type IsletResourcesPanel = `${string}/resources`;
export const isIsletResourcesPanel = (panel: unknown): panel is IsletResourcesPanel => typeof panel === 'string' && /^[a-z0-9][a-z0-9-]{0,63}\/resources$/.test(panel);
export const isletOfResources = (panel: IsletResourcesPanel) => panel.slice(0, -'/resources'.length) as Panel;
export const isletResources = (id: string) => `${id}/resources` as IsletResourcesPanel;
// The accessibility of the window of the start, as osixia-atoll-agent applies it
// for the computer, and what its configuration imposes.
// The security key plugged in, as osixia-atoll-agent reads it
// (ACTION_CHECK_SECURITY_KEY): none, one, or several; whether the one has
// its code already, then asked, or gets the one chosen.
// inIslets: the devices of the security keys an islet holds, by their
// identifier (Peripheral.id), which the screen offers to use here.
export interface KeyCheck { plugged: '' | 'none' | 'one' | 'several'; hasCode: boolean; reading: boolean; error: string; inIslets?: string[] }

export interface StartAccessibility {
  screenReader: boolean; voiceSpeed: number; highContrast: boolean; sound: boolean;
  imposed: {screenReader: boolean; voiceSpeed: boolean; highContrast: boolean};
}
export type PowerProfileID = 'performance' | 'balanced' | 'power-saver';
// Host power (ARCHITECTURE.md 10.3): a laptop battery, a UPS, or mains
// without any reserve (no battery). threshold is the emergency shutdown charge.
// An empty source means not read yet or unavailable: batteryError says why.
export type PowerSource = 'battery' | 'ups' | 'mains' | '';
// minutes: on battery, until the emergency shutdown threshold (or until empty
// when no threshold is known); while charging, until full; 0 when unknown.
// A charge that is not measured is never shown as zero.
export interface Battery { percentage: number; measured: boolean; status: string; charging: boolean; onMains: boolean; low: boolean; minutes: number; health?: number | null }
export interface PowerState {
  // ups is a UPS beside the battery of a laptop, which alone decides.
  source: PowerSource; battery: Battery | null; ups?: Battery | null; threshold: number; batteryError: string;
  profiles: {id: PowerProfileID; available: boolean}[]; activeProfile: string; canSet: boolean; profilesError: string; degraded: boolean;
}
// A saved network connects without a password. bars is the signal in four
// groups, 0 to 3, which the backend sorts the list by.
// refused: the network refused its saved password, which may have changed.
// provided is the sign-in to an enterprise network that the organisation
// gives, absent when it gives none, as on the network of another one.
// organization: a Wi-Fi of the organisation, its password or its server
// the policy's; imposed, neither changed nor forgotten. noAddress: it
// accepted the password but gave no address; address, its fixed one.
// certificate: joined by the certificate of this computer, nothing asked.
export interface Network { id: string; name: string; active: boolean; connecting?: boolean; failed?: boolean; weak?: boolean; forbidden?: boolean; signal: number; bars: number; security: string; saved: boolean; refused: boolean; provided?: EnterpriseServer; organization?: boolean; imposed?: boolean; noAddress?: boolean; address?: EthernetAddress; addressGiven?: boolean; addressClosed?: boolean; certificate?: boolean }
// A network this computer joins again without asking, in range or not;
// secured when it keeps a password or a sign-in, which forgetting it loses.
export interface SavedNetwork { id: string; name: string; secured: boolean; imposed?: boolean }
// The Wi-Fi networks and the cable of the organisation the policy gives,
// without any password; set in the administrator mode.
export type OrgWiFiSecurity = 'open' | 'personal' | 'enterprise';
export interface OrgWiFi { imposed?: boolean; id: string; key: string; ssid: string; hidden: boolean; security: OrgWiFiSecurity; method?: EnterpriseMethod; domain?: string; authority?: ServerAuthority }
// The organisation's own certificate that proves the server of an enterprise
// network, until in Unix seconds; absent, the usual authorities.
export interface ServerAuthority { name: string; until: number }
export interface CableAccount { imposed?: boolean; method: EnterpriseMethod; domain: string; authority?: ServerAuthority }
// ownAuthority without a certificate keeps the one of the policy.
// names empty for the servers of Atoll; ownAuthority without a certificate keeps the one there.
export interface TimeServersInput { names: string[]; ownAuthority: boolean; certificate: USBFile | null }
export interface ServerInput { method: EnterpriseMethod; domain: string; ownAuthority: boolean; certificate: USBFile | null }
export interface CableAccountInput extends ServerInput { imposed?: boolean }
// The certificate of this computer for the enterprise networks that ask for
// one: the request of its key, public, empty without one; until when it holds
// or held, in Unix seconds, 0 without one.
export interface NetworkCertificate { state: 'ready' | 'missing' | 'expired' | 'early' | 'otherKey' | 'unsupported' | 'busy' | 'keyLost'; request: string; until: number }
export interface OrgNetworks { wifis: OrgWiFi[]; cable: CableAccount | null }
export interface PolicyCatalog { publisher: string; name: string; url: string }
// password: empty keeps the one osixia-atoll-agent has.
export interface OrgWiFiInput extends ServerInput { imposed?: boolean; ssid: string; hidden: boolean; security: OrgWiFiSecurity; password: string }
export interface EnterpriseServer { method: EnterpriseMethod; domain: string }
// Security of an enterprise (802.1X) network, joined with an identity.
export const enterprise = 'Entreprise';
// Sign-in to an enterprise network. domain names the authentication server,
// whose certificate the host checks before sending the password.
// tls: this computer signs in with its certificate, only by the policy.
export type EnterpriseMethod = 'peap' | 'ttls' | 'tls';
export interface EnterpriseLogin { method: Exclude<EnterpriseMethod, 'tls'>; identity: string; password: string; domain: string }
// A network typed by its name (« Autre réseau »), masked or out of range.
export interface OtherWiFi { name: string; hidden: boolean; password: string; enterprise: EnterpriseLogin | null }
export interface Audio { volume: number; muted: boolean; revision: number }
export interface AudioDevice { id: string; name: string; default: boolean }
export interface AudioUpdate { audio: Audio; error: string; microphone: Audio; microphoneError: string; speakers: AudioDevice[]; microphones: AudioDevice[]; devicesError: string }
export interface WiFiRadio { present: boolean; enabled: boolean; hardwareEnabled: boolean; canEnable: boolean; canDisable: boolean; scanning: boolean }
// usb: on USB, such as the port of a dock. relayed: relayed by the host to the network VM, less protected; forbidden on this computer, it stays off.
// addressGiven: the address is the organisation's (MDM); addressClosed: the
// person neither enters one nor goes back to the automatic.
// A fixed IPv4 address, as written: the mask as a length or dotted.
export interface EthernetAddress { address: string; mask: string; gateway: string; dns: string[] | null }
// canConfigure: a fixed address and an account (802.1X) can be set, with the
// network VM; noAddress: plugged in, no address from the network, asksLogin
// when it asked for an account; identity, the account, without its password.
export interface EthernetInterface { name: string; connection: string; status: string; connected: boolean; enabled: boolean; carrier: boolean; managed: boolean; canToggle: boolean; usb?: boolean; relayed?: boolean; forbidden?: boolean;
  canConfigure?: boolean; noAddress?: boolean; asksLogin?: boolean; address?: EthernetAddress; addressGiven?: boolean; addressClosed?: boolean; identity?: string; refused?: boolean; unreachable?: boolean; certificate?: boolean }
// internal: directly, the computer proved at the office; away: a connection for the office only, the computer elsewhere.
export type Link = 'off' | 'connecting' | 'failed' | 'on' | 'internal' | 'away';
export type Probe = '' | 'reachable' | 'unreachable';
// A required tunnel blocks the environment when it fails, an optional one does not.
// A use is required ("Obligatoire": always on) or turned on or off by the environment (on, "Au choix").
// environment is the identifier of the islet, or hostEnvironment for this computer: shown by its name.
export interface TunnelUse { environment: string; required: boolean; on: boolean }
// A private network, or a remote connection that leads to none, as the environments reach it: office, a private network reached on site only; via, the remote connection of a private network.
// waits: a private network of the organisation down until the person gives her account, or this computer is enrolled.
export interface Tunnel { id: string; name: string; uses: TunnelUse[]; probed: boolean; probe: Probe; link: Link; failure: string; office?: boolean; via?: string; idle?: boolean; waits?: 'account' | 'enrolment' }
// The algorithms of a connection of IPsec/IKEv2, in the words of strongSwan: of the connection, of its traffic, of the signatures of its server.
export interface IKEAlgorithms { ike?: string[]; esp?: string[]; signatures?: string[] }
// A remote connection (ARCHITECTURE.md 9, « Réseaux privés et accès à distance »): place, the private network it leads to, whose destinations, names and uses it then carries.
export interface VPNConfig { id: string; name: string; addresses: string[]; publicKey: string; peerKey: string; endpoint: string; allowedIPs: string[]; dns: string[]; dnsDomains: string[]; keepalive: number; place: string; uses: TunnelUse[];
  // IPsec/IKEv2 instead of WireGuard: its server and the account, without the password.
  // algorithms: those it keeps to, without any other; none, those the VPN and the server choose.
  ikev2?: {serverId: string; identity: string; algorithms?: IKEAlgorithms} }
// A private network: its destinations, the page that recognizes it and its proof, onSite (« Accès sur place »), via (its remote connection), learned (the key of its page learned through it).
export interface PlaceConfig { id: string; name: string; allowedIPs: string[]; dns: string[]; dnsDomains: string[]; probeURL: string; probeText: string; probeSigner: string; probeFingerprint: string; learned: boolean; onSite: boolean; via: string; uses: TunnelUse[];
  // A private network of the organisation (policy): neither changed nor
  // deleted here; the key of this computer to give its administrator, and
  // whether it waits for the address of this computer in its tunnel.
  policy?: string; policyPublicKey?: string; policyPending?: boolean; policyLogin?: boolean; policyIdentity?: string;
  // IKEv2 by this computer: it waits for its certificate; until when the one given holds.
  policyCertificate?: boolean; policyCertificateUntil?: number }
export type PlaceInput = Omit<PlaceConfig, 'uses' | 'via' | 'learned' | 'policy' | 'policyPublicKey' | 'policyPending' | 'policyLogin' | 'policyIdentity' | 'policyCertificate' | 'policyCertificateUntil'>;
// A file of a key, which reaches the host through the USB system VM and the
// agent only, never through the file chooser of the webview.
export interface USBFile { busId: string; path: string; size: number; name: string; device: string }
export type USBFileKind = 'logo' | 'wireguard' | 'wallpaper' | 'certificate' | 'policy' | 'organization' | 'updates';
// What an import of the settings tells: the password it needs, the code of the administrator of the computer it comes from or one of the file, or what to say once done.
export interface TransferActivation {person:string;name:string;code:string}
export interface PolicyImport { activations?:TransferActivation[]; selection?: TransferSelection; needsPassword: boolean; generatedCode: boolean; message: string }
export interface PolicyExport { path: string; code: string; activations?: TransferActivation[]; warning?: string }
// An islet file (ARCHITECTURE.md 12.7), on a key or waiting on this computer.
export interface IsletSources { catalog: string; managed: boolean; filesDisabled: boolean }
export interface IsletFile { local: boolean; busId: string; path: string; size: number; name: string; device: string }
export interface IsletFiles { available: boolean; files: IsletFile[]; unreadable: string[] }
// What an islet file says of itself; publisher only when a key we trust signed it.
export interface IsletPreview { emulated: boolean; name: string; description: string; version: string; system: string; verified: boolean; publisher: string; publisherName?: string; size: number; capacity: number; noReset?: boolean; noRemoval?: boolean }
export interface IsletProgress { phase: 'downloading' | 'copying' | 'checking' | 'finishing'; done: number; total: number }
// An islet a catalog proposes (ARCHITECTURE.md 12.9); size is what it downloads.
export interface CatalogIslet { architecture: string; emulated: boolean; source: string; id: string; version: string; name: string; description: string; system: string; size: number; here: boolean; download?: boolean; noReset?: boolean; noRemoval?: boolean; tags: CatalogTag[] }
// A tag its publisher put on a version of an islet, for the person to choose
// the one it follows (ARCHITECTURE.md 12.9, « Étiquettes »).
export interface CatalogTag { tag: string; version: string; size: number; here: boolean; download?: boolean; noReset?: boolean; noRemoval?: boolean }
// A catalog and what it proposes, or why it could not be read; removable when
// the person trusted it; computer, a possibly partial mirror on this computer.
export interface CatalogGroup { source: string; name: string; url: string; removable: boolean; computer: boolean; failure: string; islets: CatalogIslet[] }
export interface CatalogIslets { available: boolean; canTrust: boolean; catalogs: CatalogGroup[] }
// A catalog read with the key the person gave, before they trust it.
export interface CatalogCandidate { id: string; host: string; private: boolean; examples: string[]; name: string; publisher: string; islets: number }
// What a search on the keys found, and the keys it could not read.
export interface USBFiles { files: USBFile[]; unreadable: string[] }
// A configuration on a key is read by the agent itself: its keys never reach
// the interface.
// With IKEv2, usbFile is the certificate of the server, and ikev2Password
// empty keeps the password osixia-atoll-agent has.
export interface VPNInput extends Omit<VPNConfig, 'uses'> { privateKey: string; presharedKey: string; usbFile: USBFile | null; newPlace?: string; network?: PlaceInput; ikev2Password?: string }
// hostNetwork: the computer itself may use the connections, as the environment hostEnvironment.
// localNetworkClosed: no environment of localNetwork reaches it for now, the network of this computer being none, unknown or too large.
// settingsUnread: the network settings of the person have not read for a while, their islets cut for it.
// mediaChoice: an environment may be kept from the network while the computer is connected by cable (noWired) or by Wi-Fi (noWifi); medium is how it is connected.
export interface VPNState { available: boolean; error: string; canManage: boolean; canAssign: boolean; canConnect: boolean; configs: VPNConfig[]; places?: PlaceConfig[]; localNetwork?: string[]; localNetworkClosed?: boolean; settingsUnread?: boolean; tunnelsOnly?: string[]; hostNetwork?: boolean; mediaChoice?: boolean; noWired?: string[]; noWifi?: string[]; medium?: '' | 'wired' | 'wifi'; presenceChoice?: boolean; computer?: ComputerNetwork }
// The private network of the computer itself, from its configuration: the
// public key of the computer to register on its server, its address in the
// tunnel, empty while it waits, and its state. certificate, of IPsec/IKEv2,
// instead of a key and an address: the identity of its server, the request of
// this computer to give the administrator, empty while its key waits, and
// until when its certificate holds, in Unix seconds, 0 while it waits for it.
// id, that of its tunnel (State.tunnels); allowedIPs, its destinations.
export interface ComputerNetwork { id: string; allowedIPs: string[]; name: string; endpoint: string; peerKey: string; publicKey: string; addresses: string[]; link: string; failure: string;
  certificate?: {serverId: string; request: string; until: number; algorithms?: IKEAlgorithms} }
export const hostEnvironment = '_host';
// Whether an environment cannot turn the tunnel off; without environment, whether any cannot.
export const requires = (tunnel: Tunnel, environment = '') => tunnel.uses.some(u => u.required && (!environment || u.environment === environment));
// Whether the environment uses the tunnel now: required, or turned on.
export const active = (tunnel: Tunnel, environment: string) => tunnel.uses.some(u => (u.required || u.on) && u.environment === environment);
// unavailable: this computer cannot show its page (no portal VM, or no
// firewall VM for it to go out through).
// refused: the administrator does not allow its page; unavailable too.
export interface Portal { detected: boolean; open: boolean; network: string; unavailable?: boolean; refused?: boolean }
// Peripherals (ARCHITECTURE.md 10.4). USB and Bluetooth devices follow the
// same rules: a present device goes to its remembered environment, else to the
// active one, if the policy allows it there; otherwise it waits on the host.
// Keyboards and mice stay on the host.
export type DeviceKind = 'storage' | 'smartcard' | 'printer' | 'keyboard' | 'mouse' | 'network' | 'audio' | 'camera'
  | 'phone' | 'computer' | 'adapter' | 'dock' | 'ups' | 'other' | 'unknown';
export type Bus = 'usb' | 'bluetooth';
export type ShownKind = DeviceKind | 'security-key';
export const isInput = (kind: DeviceKind) => kind === 'keyboard' || kind === 'mouse';
// A device that serves the host and every environment through it: input,
// USB audio, host adapter. A camera with no allowed destination is unavailable.
export const hostOnly = (d: Peripheral) => d.kind !== 'camera' && !d.refusal && d.allowed.length === 0;
// The host Bluetooth adapter: absent on some stations.
export interface Bluetooth { present: boolean; enabled: boolean; discovering: boolean }
// allowed, attached and last name the islets by identifier, never by their
// name, which changes (isletName shows it).
export interface Peripheral {
  // name is the type this computer recognises, announced the name the device
  // gives itself, shown apart (Announced); label is what a sentence calls it:
  // its type, with that name only when another device has the same type.
  id: string; name: string; announced?: string; label: string; kind: DeviceKind; bus: Bus; allowed: string[]; refusal: string; attached: string;
  // Shown as a security key; kind, which the rules follow, stays its own.
  securityKey?: boolean;
  // A device of the USB system VM, rather than of this computer or of Bluetooth.
  usbVM?: boolean;
  // What the device declares about itself, for the lists of rules; hardened
  // tells that the refusal comes from the rules of the station.
  identity: string; hardened: boolean;
  // While a Bluetooth keyboard pairs, the code to type on it, then Enter, and
  // the digits typed so far.
  pairingCode?: string; pairingEntered?: number;
  // The device shows pairingCode too: the person tells whether it is the same.
  pairingConfirm?: boolean;
  // Turned off in the devices page: never offered to the islets.
  notOffered?: boolean;
  // Environment where it was last used, until the user removes it from there.
  last: string;
  // A USB device is always paired and connected while plugged.
  paired: boolean; connected: boolean;
  // Bluetooth: heard by the current search, with its signal from 0 to 3; a
  // paired device not heard during a search is out of range.
  heard?: boolean; bars?: number;
  // A keyboard plugged in during the session: it types nothing until the
  // person accepts it, with a device already accepted.
  // Left on the computer by the person, without question, until plugged in
  // or connected again; it can still go to an islet.
  ignored?: boolean;
  waiting?: boolean;
  // Such a keyboard the person refused: no longer asked about, it can still
  // be accepted after all.
  declined?: boolean;
  // The code that accepts such a keyboard, typed on it then Enter; empty
  // after too many wrong codes.
  code?: string;
  // The digits typed on it so far, and the wrong codes typed.
  typed?: string; failures?: number;
  // A device only the computer can drive, such as a DisplayLink dock: where
  // its lending to the computer stands, and why when refused or failed
  // (ARCHITECTURE.md 11.6.1). osixia-atoll-agent decides.
  lend?: Lending; lendReason?: string;
  // Lent without question (« Ne plus demander »), kept by osixia-atoll-agent as
  // lendIdentity, which forgets it (ForgetDock).
  lendRemembered?: boolean; lendIdentity?: string;
}
export interface RememberedDock { identity: string; name: string; announced?: string }
// A keyboard or a mouse the person retained (ARCHITECTURE.md 2.1): it lets
// the start screen go with it; forgotten by everyone, the computer forgets it.
export interface RetainedInput { id: string; name: string; announced?: string; bluetooth: boolean; keyboard: boolean }
export type DockMode = 'never' | 'ask' | 'always';
export type Lending = 'waiting' | 'preparing' | 'lent' | 'ignored' | 'refused' | 'failed';
// Whether a present device waits on the host for the user's choice.
// The question of a device is that of its keyboard only when it can go to
// no islet (settings.Device.AsksKeyboard); a smartcard reader with a
// keyboard goes whole to the islet chosen.
export const asksKeyboard = (d: Peripheral) => !!d.waiting && d.allowed.length === 0;
export const pending = (d: Peripheral) => d.connected && !d.refusal && (asksKeyboard(d) || d.lend === 'waiting' || !d.attached && d.allowed.length > 0 && !d.ignored);
// Whether a device waits for the person now: a keyboard to accept, or a
// device that an open islet may receive, asked about in its bar. Without
// such an islet, nothing can be done with it yet: it does not wait.
export const waitingNow = (d: Peripheral, environments: EnvironmentStatus[]) => pending(d)
  && (asksKeyboard(d) || d.lend === 'waiting' || environments.some(e => d.allowed.includes(e.id) && (e.state === 'running' || e.state === 'paused')));
// The name of an islet named by its identifier, as the devices and the
// private networks name it; empty for an islet no longer there.
export const isletName = (islets: Pick<EnvironmentStatus, 'id' | 'name'>[], id: string) => islets.find(e => e.id === id)?.name ?? '';
// Mouse settings, applied by the compositor to the host and every
// environment. speed goes from -1 (slow) to 1 (fast).
export interface PointerSettings { leftHanded: boolean; speed: number; acceleration: boolean; naturalScroll: boolean; tapToClick: boolean; disableWhileTyping: boolean; disableWithMouse: boolean }
export interface Pointer extends PointerSettings { hasTouchpad: boolean; error: string }
// Keyboard settings: XKB layout with its variant after a "+" ("fr+bepo"),
// delay before a held key repeats in milliseconds, repeats per second. The
// backlight goes from 0 (off) to max, on stations that have one.
export interface KeyboardSettings { layout: string; repeat: boolean; delay: number; rate: number }
export interface KeyboardLayout { id: string; name: string }
export interface KeyboardBacklight { present: boolean; level: number; max: number }
export interface Keyboard extends KeyboardSettings { error: string; layouts: KeyboardLayout[]; backlight: KeyboardBacklight }
// Screens of the host (ARCHITECTURE.md 10.2). x and y place a screen in the
// layout, in pixels of the screens, which the compositor keeps at scale 1;
// scale is the size of the display, applied by the interface itself.
export interface DisplayMode { width: number; height: number; refresh: number }
export interface DisplayOutput {
  name: string; label: string; builtin: boolean; enabled: boolean; mode: DisplayMode; modes: DisplayMode[];
  scale: number; scales: number[]; autoScale: boolean; recommendedScale: number; rotation: number; x: number; y: number;
}
export interface DisplaySetting { name: string; enabled: boolean; mode: DisplayMode; scale: number; autoScale: boolean; rotation: number; y: number }
// Screens from left to right, or the same picture on all.
export interface DisplayLayout { outputs: DisplaySetting[]; mirror: boolean }
// Night light: always, or from `from` to `to` in minutes after midnight;
// temperature in kelvins, the lower the warmer.
export type NightMode = 'off' | 'schedule' | 'always';
// colors warms the colours of the screens while the night mode is on.
export interface NightLight { mode: NightMode; from: number; to: number; temperature: number; colors: boolean }
export const nightLimits = {minTemperature: 1700, maxTemperature: 4700};
// confirmDeadline: Unix milliseconds when the previous layout comes back,
// 0 when none waits. screenOff: minutes before the screens turn off, 0 never.
export interface Display {
  outputs: DisplayOutput[]; mirror: boolean; outputsError: string; confirmDeadline: number;
  brightness: {present: boolean; level: number}; brightnessError: string;
  screenOff: number; screenOffChoices: number[]; screenOffError: string;
  nightLight: NightLight; nightLightError: string;
}
export const sameMode = (a: DisplayMode, b: DisplayMode) => a.width === b.width && a.height === b.height && Math.abs(a.refresh - b.refresh) < 0.01;
// The views Alt and 1, 2 or 3 go to, in the page of Osixia Atoll only:
// « Afficher », the Control centre, the full window (API.OpenView).
export type KeyView = 'environment' | 'control' | 'full';
// The digits of the row or of the keypad; with Shift too, which gives the
// digits of the row in AZERTY.
const viewKeys: Record<string, KeyView> = {Digit1: 'environment', Digit2: 'control', Digit3: 'full', Numpad1: 'environment', Numpad2: 'control', Numpad3: 'full'};
export const viewOfKeys = (event: Pick<KeyboardEvent, 'altKey' | 'ctrlKey' | 'metaKey' | 'code'>): KeyView | undefined =>
  event.altKey && !event.ctrlKey && !event.metaKey ? viewKeys[event.code] : undefined;
export const keyboardLimits = {minDelay: 150, maxDelay: 2000, minRate: 5, maxRate: 60};
// The speeds of the screen reader (preferences.MinVoiceSpeed…), in percent.
export const voiceSpeedLimits = {min: 80, max: 200, step: 10};
// Lock started from the interface, as when the lid closes: locked during the
// grace period, then off at its end (deadline in Unix milliseconds).
// The lock of the computer, held by osixia-atoll-agent (ARCHITECTURE.md 11.1.3):
// paused while the lid is closed, locked until the code of unlocking, off
// once its end came; deadline: when it locks (paused) or turns off (locked).
// offMinutes: how long the next lock lasts before the computer turns off, as
// it applies now, 0 when unknown (ARCHITECTURE.md 11.1.3); setAside: paused
// or locked, the space of the person set aside for the lock, false while a
// work ends, the vault left open meanwhile. idleMinutes: how long without a
// key nor a click before the computer locks, as it applies now;
// stayAwakeUntil: the end of « Rester allumé », Unix milliseconds, 0 when
// not; stayAwakeMinutes: the longest it lasts now, 0 forbidden. delays: the
// delays of the person, usual and for a public place, within their policy;
// public: those of a public place apply now, publicChosen by the person,
// publicForced by their policy, which she cannot leave; publicPolicy: when
// the policy puts her there, for the administrator mode.
export interface Lock {
  phase: '' | 'paused' | 'locked' | 'off'; deadline: number; graceMinutes: number; offMinutes: number; setAside: boolean;
  idleMinutes?: number; stayAwakeUntil?: number; stayAwakeMinutes?: number;
  delays?: LockDelay[] | null; public?: boolean; publicChosen?: boolean; publicForced?: boolean; publicPolicy?: PublicPolicy;
  publicMode?: PublicPolicy; publicAutomatic?: boolean; publicImposed?: boolean;
  // hasLid: the computer has a lid, found by osixia-atoll-agent.
  hasLid?: boolean;
}
// The delays of the lock (policy.LockDelay), and their keys in the policy,
// usual or for a public place.
export type LockDelayName = 'lidLock' | 'idleLock' | 'lockOff' | 'stayAwake';
export type LockDelayKey = LockDelayName | `${LockDelayName}Public`;
// A delay of the lock in minutes, usual and for a public place, each with
// the longest the policy lets the person choose when limited; choices, the
// minutes offered.
export interface LockDelay {
  policyMinutes: number; publicPolicyMinutes: number;
  name: LockDelayName; minutes: number; most: number; limited: boolean;
  publicMinutes: number; publicMost: number; publicLimited: boolean; choices: number[] | null;
}
// When the policy puts the person in a public place: never, away from the
// network of the organisation, always.
export type PublicPolicy = 'never' | 'offsite' | 'always';
// dialog: the question of turning off or locking the computer asked alone.
export type View = 'mini' | 'full' | 'dialog';
// What the compact view shows: the Wi-Fi, the network ports, the USB devices, the Bluetooth
// devices, the power or the screens; the sound and the microphone are in the
// Control centre (control).
export type Device = 'camera' | 'wifi' | 'cable' | Bus | 'energy' | 'display' | 'environment' | 'connection' | 'files' | 'clipboard' | 'control' | 'attention' | 'shutdown' | 'protection' | 'admin' | 'updates' | 'about';
// The speakers or the microphone, in the sound page and the Control centre.
export type AudioKind = 'output' | 'input';
const devices: readonly Device[] = ['camera', 'wifi', 'cable', 'usb', 'bluetooth', 'energy', 'display', 'environment', 'connection', 'files', 'clipboard', 'control', 'attention', 'shutdown', 'protection', 'admin', 'updates', 'about'];
// An offer of an islet to send files to another one, and its send once the
// person chose the destination (ARCHITECTURE.md 11.7); outcome is empty while
// it waits or runs.
export type FileOutcome = '' | 'sent' | 'noSpace' | 'busy' | 'sourceCanceled' | 'canceled' | 'sourceFailed' | 'destinationFailed' | 'conversionFailed' | 'failed';
export interface FileOffer {
  revision: number;
  source: string; offerId: number; name: string; items: number; files: number; folders: number; size: number;
  skipped: number; tooLarge: boolean; arrivalPending?: boolean;
  // opening: the destination chosen while it opens, before the send starts.
  // waiting: the destination has been waited for a while; one may have to log in there.
  // problem: why the last destination chosen did not receive it.
  opening: string; waiting: boolean; problem: string; destination: string; entries: number; bytes: number; outcome: FileOutcome; renamed: number;
  // retry: ended without arriving, it may leave again to the same destination.
  retry?: boolean;
  // makeSafe: made safe (ARCHITECTURE.md 11.7, « Rendre sûr »), page of
  // pages being converted, leftOut the files that could not be.
  makeSafe?: boolean; page?: number; pages?: number; leftOut?: number;
}
// The rule of the computer for these sends: closed unless enabled; the
// islets listed send, or receive, nothing.
// makeSafe: the islets whose received files are always made safe;
// makeSafeAvailable: this computer can make a send safe.
export interface FileSending { available: boolean; enabled: boolean; noSend: string[]; noReceive: string[]; openURLs?: string[]; makeSafe?: string[]; makeSafeAvailable?: boolean }
// The look of the cards of the home page: atoll, the islet moving under its sky; sober, a still icon of the state.
export type HomeCards = 'atoll' | 'sober';
// How the waves behind the interface show: still, they do not drift; hidden, not drawn.
export interface Waves { still: boolean; hidden: boolean; lightsHidden: boolean }
// An islet the policy requires, not here yet: arriving, its download or
// its check under way; waiting; missing from the catalogs of this computer.
// What an islet may be forbidden, and its settings the policy may impose
// (islet_policy.go). nameable: the policy can name it, so its rules can be
// set; an islet whose publisher is not recognised cannot.
export type IsletRule = 'microphone' | 'speakers' | 'network' | 'localNetwork' | 'internet' | 'wired' | 'wifi' | 'usb' | 'bluetooth' | 'camera' | 'sendFiles' | 'receiveFiles' | 'receiveAsIs' | 'sendText' | 'receiveText' | 'openUrls' | 'multiScreen' | 'copies' | 'resets' | 'removals';
export type IsletSetting = 'usbKinds' | 'bluetoothKinds' | 'allowedDevices' | 'deniedDevices' | 'memory' | 'cpus' | 'backups' | 'backupsKept' | 'color' | 'icon' | 'background' | 'virtualization' | 'secureBoot' | 'graphics3d';
// devices: each part of the rules of its devices the policy imposes, as it
// gives it, absent the others, as devicePolicy for the whole computer.
// renewal: what the policy says of the new versions of the islet worked in
// (backup "yes" or "no" imposed, "" the person's; days 0 without limit).
// close: the time it is given to close, seconds of its entry (0 without)
// and default, by its system.
export interface IsletPolicy { graphics3d?: boolean; emulated?: boolean; windows?: boolean; nameable: boolean; nameImposed?: boolean; forbidden: IsletRule[]; byFile?: ('resets' | 'removals')[]; imposed: IsletSetting[]; devices: {usbKindsOff?: string[]; bluetoothKindsOff?: string[]; allowed?: DeviceRef[]; denied?: DeviceRef[]}; renewal?: {imposed: boolean; backup: '' | 'yes' | 'no'; days: number}; close?: {seconds: number; default: number} }
// erased: the islets, by identifier, erased with their files when it is
// opened again (desktop/withdrawn.go).
export interface GroupPolicy { nameImposed: boolean; cohabitationImposed: boolean; fixed: boolean; erased?: string[] }
// The exchanges with the MDM of the organisation (ARCHITECTURE.md 7.3): last,
// the last one that succeeded, in milliseconds, 0 for none yet; problem, why
// the last one failed, empty otherwise.
export type OrganizationLinkProblem = 'unreachable' | 'server' | 'clock' | 'enrollment' | 'removed' | 'version';
export interface OrganizationLink { last: number; running: boolean; problem: OrganizationLinkProblem | '' }
// The request for assistance of the person: waiting to leave, and received,
// when the organisation had the last one, in milliseconds, 0 for none.
export interface OrganizationAssistance { waiting: boolean; received: number }
// An islet the policy refuses or no longer imposes and has erased, under way or done;
// lifted by the MDM (organization), otherwise by the administrator. Its name
// is empty once unknown.
export interface WithdrawnIslet { id: string; name: string; organization: boolean; removed: boolean }

export interface RequiredIslet {
  key: string;
  name: string;
  state: 'arriving' | 'waiting' | 'blocked' | 'missing';
  // The islet here that takes its place, by identifier.
  by?: string;
  done: number;
  total: number;
}

// A person of the computer: osixia-atoll-agent's identifier, the name given, let in
// already, the one of this start.
export interface Person { importPending?:boolean; id: string; name: string; admitted: boolean; open: boolean; accountName?: string; accountGone?: boolean }

export interface State {
  barIndicators?: BarIndicators;
  batteryPercentage: boolean;
  // A device that appears waits for the person's choice rather than going
  // by itself to an islet.
  askDevices?: boolean;
  // What of the appearance the policy imposes, and the islets whose colour
  // or icon it imposes.
  // What of the settings of the computer the policy imposes.
  // The rules of the updates of the computer and of its islets, in days,
  // changed in the administrator mode only.
  updateRules?: UpdateRules;
  computerLimits?: Record<ComputerLimit, {value: number; choices: number[]}>;
  // The configuration of the computer requires an administrator code
  // (ARCHITECTURE.md 12.10).
  adminCodeRequired?: boolean;
  // The secure journal of the computer is on (ARCHITECTURE.md 13.2,
  // « Journal sécurisé »); absent out of our ISO.
  secureJournal?: boolean;
  // Its verification key waits to be shown to the administrator, once.
  journalKeyWaiting?: boolean;
  // Whether the person may enter a fixed address.
  ownAddresses?: boolean;
  timeServers?: {names: string[]; defaults: string[]; imposed: boolean; authority?: ServerAuthority};
  // The longest the journal of the computer keeps an entry, in days, and
  // the choices offered (ARCHITECTURE.md 13.2); absent out of our ISO.
  journalRetention?: {days: number; choices: number[]} | null;
  // The bounded settings of the policy of the person open, changed in the
  // administrator mode only.
  personLimits?: Record<PersonLimit, {value: number; choices: number[]}>;
  // The battery as osixia-atoll-agent watches it, and the thresholds of the
  // computer (ARCHITECTURE.md 10.3).
  batteryGuard?: BatteryGuard;
  batteryRules?: BatteryRules;
  // The form of a new code of unlocking in the policy of the person, for the
  // administrator (ARCHITECTURE.md 6.0.1).
  codeRules?: CodeRules;
  // The minutes the start screen left alone waits before the computer
  // turns off, and its choices; on our ISO only.
  startOff?: {minutes: number; choices: number[]} | null;
  // How this computer would be erased for good, on our ISO only: the whole
  // disk written over, for hours, when it is not encrypted; under way, the
  // computer turns off to erase itself.
  computerErase?: {wholeDisk: boolean; underWay: boolean} | null;
  // The gibibytes of memory kept for this computer, never given to the
  // islets, and their choices (ARCHITECTURE.md 11.1.1).
  memoryReserve?: {gib: number; choices: number[]};
  // The kernel modules forbidden on this computer; null out of our ISO
  // (ARCHITECTURE.md 10, « Modules Linux »).
  blockedModules?: string[] | null;
  // The kinds of hardware cut, their drivers forbidden; null out of our ISO
  // (ARCHITECTURE.md 10, « Modules Linux »).
  hardwareOff?: HardwareKind[] | null;
  // The new versions of the islets in their state of base.
  isletUpdates?: IsletUpdates;
  systemUpdate?: SystemUpdate;
  // The islets that take the microphone now, and whether an islet is being
  // copied from a USB key: told before a change of protection cuts them.
  microphoneUsedBy?: string[]; keyCopy?: boolean;
  policyImposed?: {input?: Partial<Record<InputOption, boolean>>; powerProfile: boolean; optimizeOnBattery?: boolean; voiceEnhancement: boolean; reducedUsbAudio: boolean; askDevices?: boolean; screenOff: boolean;
    // Forbidden by the policy; airplane, both radios, the airplane mode imposed.
    wifiOff: boolean; cableOff: boolean; bluetoothOff: boolean; airplane: boolean;
    openWifiOff: boolean; weakWifiOff: boolean; onlyOrgWifi: boolean; relayedCardsOff: boolean; portalPagesOff?: boolean; vpnManageOff: boolean; vpnAssignOff: boolean; vpnConnectOff: boolean; fileSendingOff: boolean; clipboardSendingOff: boolean};
  // The settings the MDM locks, by their name in the documents, for the
  // person or for everyone (lib/organization.ts, setBy); absent without.
  locked?: Record<string, 'all' | 'person'>;
  // When the end of the certificate of this computer in a private network is told, in days before it: soon, very soon.
  certificateNotice?: {soon: number; verySoon: number};
  orgNetworks?: OrgNetworks;
  networkCertificate?: NetworkCertificate;
  appearanceImposed?: {batteryPercentage: boolean; wavesHidden: boolean; wavesStill: boolean; lightsHidden: boolean; homeCards: boolean; background: boolean; colors: string[]; icons: string[]};
  // The airplane mode: the Wi-Fi and the Bluetooth off, back as they were after.
  airplane: boolean;
  waves?: Waves;
  // The waves stand still while the energy profile saves energy.
  wavesSaving?: boolean;
  // The version of the picture behind the waves (backgroundURL), 0 for none.
  backgroundPicture?: number;
  // The look of the cards of the home page: the islet, or a still icon of its state.
  homeCards?: HomeCards;
  // visible: the window shows, maybe since before the page was ready.
  view: View; visible: boolean; device: Device;
  // The islet whose send the view of the files shows: each send its view.
  filesSource: string; filesRevision: number;
  // The sources whose islet the destination of their send covers on the
  // screen of the view, since its « Afficher »: « Revenir à » shows it again.
  filesBack?: string[];
  panel: Panel; audio: Audio;
  microphone: Audio; microphoneError: string; speakers: AudioDevice[]; microphones: AudioDevice[]; audioDevicesError: string;
  voiceEnhancement: boolean; voiceEnhancementAvailable: boolean; voiceEnhancementError: string;
  usbPriority: {enabled: boolean; available: boolean; error: string};
  networks: Network[]; savedNetworks: SavedNetwork[]; audioError: string; networkError: string;
  wifiRadio: WiFiRadio;
  ethernet: EthernetInterface[]; ethernetError: string;
  power: PowerState;
  tunnels: Tunnel[]; portal: Portal;
  // What the test of connectivity found: the Internet answering, limited (connected, it does not answer), a page to fill, no network, or empty before any test.
  internet?: '' | 'full' | 'limited' | 'ipv6Only' | 'portal' | 'none';
  vpn?: VPNState;
  devices: Peripheral[]; devicesError: string; bluetooth: Bluetooth;
  pointer: Pointer;
  keyboard: Keyboard;
  display: Display;
  lock: Lock;
  // The shutdown, restart or end of session under way, on the whole screen
  // until the end (ShutdownOverlay); stuck: islets did not close.
  leaving?: {failure?: string; how: 'off' | 'restart' | 'session'; stuck: boolean};
  // Identifier of the environment shown on the screen whose bar opened the
  // view, empty without.
  environment: string;
  // Screen whose bar opened the view, empty without bars.
  output: string;
  // Whether the windows show in high contrast (page Écran).
  highContrast: boolean;
  // Whether the interface says what has the focus (lib/screen-reader.ts).
  screenReader: boolean;
  // Whether the sound signature plays when Osixia Atoll is ready.
  startupSound: boolean;
  // Which of the accessibility settings the policy imposes.
  accessibilityImposed?: {screenReader: boolean; voiceSpeed: boolean; highContrast: boolean; startupSound: boolean};
  // How fast it speaks, in percent of the natural pace of its voice
  // (voiceSpeedLimits).
  voiceSpeed: number;
  homeOrder: HomeOrder;
  homeOrderImposed: {groups: boolean; environments: boolean};
  // Identity from the policy, or chosen locally on a standalone station.
  organization: Organization | null;
  organizationEditable: boolean;
  // What the MDM of the organisation sees of this computer (ARCHITECTURE.md
  // 7.3): absent without an MDM.
  organizationSees?: 'state';
  // How the exchanges with that MDM go; null without one.
  organizationLink?: OrganizationLink | null;
  organizationAssistance?: OrganizationAssistance;
  // The private catalogs the policy gives the person open, without their
  // access, which the interface never reads back.
  policyCatalogs?: PolicyCatalog[];
  // The name of the computer, which the network and Bluetooth see, empty
  // for the neutral one; the person's own, editable unless the policy
  // imposes it.
  publicName: string;
  transfer?: {exportAllowed: boolean; importAllowed: boolean; inventoryNumber: string};
  // The administrator mode of osixia-atoll-agent (ARCHITECTURE.md 12.10): available
  // once it told it; without a code (protected), always open; until and
  // retryAfter in milliseconds, 0 without.
  admin: AdminState;
  // The personal vault (ARCHITECTURE.md 6.0.1).
  // minSecret: the fewest characters of a new code of unlocking, 0 for none.
  // keyOffered: a security key may protect it here; key: it opens by the
  // key of the person; administratorRecovers: the administrator code opens
  // it again, in place of a recovery code.
  vault?: {available: boolean; exists: boolean; minSecret: number; keyOffered?: boolean; key?: boolean; administratorRecovers?: boolean; minKeyCode?: number; keyRequired?: boolean; keyRequiredBy?: string};
  // The people of the computer, osixia-atoll-agent's; personsAddable on our ISO,
  // where an administrator adds one (ARCHITECTURE.md 2.1).
  persons?: Person[] | null; personsAddable?: boolean;
  // The administrator mode of a computer without code, open: only the rules
  // of the computer shown in the pages (ShowAdmin).
  adminShown?: boolean;
  // Who holds each function that reads what comes from outside, the
  // computer or its system VM (ARCHITECTURE.md 11.6.5), as osixia-atoll-agent tells.
  holdings: Holding[];
  // What osixia-atoll-agent read of the protections of the firmware and the
  // processor (ARCHITECTURE.md 11.1.3), for the administrator; null before
  // it said them.
  firmware?: Firmware | null;
  // In a session added to a Linux, this version of Atoll does not declare
  // its distribution (ARCHITECTURE.md 13.3): said in the state of the
  // computer, nothing refused.
  unsupportedLinux?: boolean;
  // The first thing that goes wrong, which the banner of À propos says and,
  // grave (bad), the bars mark as an anomaly (ARCHITECTURE.md 10.7); null
  // when all goes well.
  problem?: AboutProblem | null;
  // The Bluetooth keyboard or mouse on its way back, as in the bars.
  returning?: InputsReturning | null;
  // The automatic backups of each islet that may save itself, whether the
  // policy fixes them, and the date of its last backup, 0 for none.
  environmentBackups: Record<string, AutomaticBackups>; backupsImposed?: Record<string, {enabled: boolean; keep: boolean}>; lastBackups: Record<string, number>;
  canLogout: boolean;
  // Screens that carry a bar, numbered from left to right: the screens of
  // the compositor.
  screens: ScreenMark[];
  // Colours of the environments, as in the bars.
  environmentColors: Record<string, string>;
  // The environments with the state of their VM; those shown are on screens
  // apart.
  environments: EnvironmentStatus[];
  // Host screens of each environment, by identifier, its primary screen
  // first; empty without bars.
  environmentScreens: Record<string, string[]>;
  // Sound of the host each environment gets, by identifier.
  environmentAudio: Record<string, EnvironmentAudio>;
  // Buses each environment may receive devices from, by identifier.
  environmentPeripherals: Record<string, EnvironmentPeripherals>;
  // Whether each environment has its network, by identifier.
  environmentNetwork: Record<string, boolean>;
  // The islets the policy requires that are not here yet, as they arrive,
  // and those here, by identifier, which may not be removed.
  requiredIslets: RequiredIslet[];
  requiredHere: string[];
  withdrawnIslets?: WithdrawnIslet[];
  // The islets the policy keeps from being copied, by identifier.
  copyRefused: string[];
  // Those the policy, or their own file unless the policy lifts it, keeps
  // from being reset, and from being removed: two rights apart.
  resetRefused?: string[];
  removalRefused?: string[];
  // What the policy imposes on each islet, by identifier (islet_policy.go).
  isletPolicies?: Record<string, IsletPolicy>;
  // The policy keeps islets and catalogs from being added or removed.
  isletChangesRefused?: boolean;
  // The policy keeps every islet from being copied (isletCopies).
  isletCopiesRefused?: boolean;
  // The policy keeps every islet from being reset, from being removed
  // (isletResets, isletRemovals).
  isletResetsRefused?: boolean;
  isletRemovalsRefused?: boolean;
  // Whether each environment may show on several screens, by identifier,
  // and the most screens its VM shows, 0 for those of the host.
  environmentMultiScreen: Record<string, boolean>;
  environmentMaxScreens: Record<string, number>;
  // Archipelago of each environment, by identifier ("1", "2"… those of the
  // person, the keys of the policy for its own), and the archipelagos there
  // are, as many as one wants.
  environmentGroups: Record<string, string>;
  groups: string[];
  // What happens to the environments in memory of each group when one of
  // another group starts.
  groupReleases: Record<string, GroupRelease>;
  // Name of each group.
  groupNames: Record<string, string>;
  // What the policy fixes of the groups it names, and the environments
  // whose group it fixes.
  groupPolicies?: Record<string, GroupPolicy>;
  groupImposed?: string[];
  // Rules that harden the device policy, for every environment and for each
  // one by identifier; hardenedKinds are the kinds they can turn off.
  stationRules: DeviceRules; devicePolicy?: DevicePolicy; isolation?: Partial<Record<ProtectionGroup, boolean>> | null; bluetoothBeforeOpening?: boolean; startAccessibility?: StartAccessibility | null; organizationBackground?: {given: boolean; own: boolean; version: number; mine: boolean}; environmentRules: Record<string, DeviceRules>; hardenedKinds: string[];
  // What the computer gives no islet at all, kept by osixia-atoll-agent
  // whoever holds the USB, the USB VM or the computer.
  deviceAccess: {available: boolean; usbEnabled: boolean; cameraEnabled: boolean; microphoneEnabled: boolean; speakersEnabled: boolean; microphoneImposed?: boolean; speakersImposed?: boolean; usbImposed?: boolean; cameraImposed?: boolean};
  fileSending: FileSending; fileOffers: FileOffer[]; clipboardSending: FileSending; clipboardProgress?: {destination: string; phase: 'opening' | 'waiting' | 'sending'};
  guestUpdates?: Record<string,{message: string; busy: boolean; retry: boolean}>;
  // The islets whose Osixia Atoll service is connected: its version, empty
  // when this computer does not know it.
  guestServices?: Record<string, string>;
  // The islets whose system answered this computer once; those of them open
  // without answering, without network nor devices (ARCHITECTURE.md 11.1).
  answeringIslets?: string[] | null;
  silentIslets?: string[] | null;
  // The open islets whose network could not be plugged, and the devices
  // that could not be given to them (ARCHITECTURE.md 11.1).
  networklessIslets?: string[] | null;
  isletDeviceFailures?: { islet: string; name: string }[] | null;
  // The islets paused because the computer has almost no room left, not
  // opened since (ARCHITECTURE.md 11.2.3).
  storagePaused?: string[] | null;
  // What happens to an environment when another is shown.
  // Whether each islet keeps running once no screen shows it, within the
  // policy (desktop.go).
  environmentBackground: Record<string, boolean>;
  // Whether each islet may start its own VMs from its next start
  // (ARCHITECTURE.md 8.5).
  environmentVirtualization: Record<string, boolean>;
  // Whether each Linux islet starts under Secure Boot from its next start
  // (ARCHITECTURE.md 8.5, 11.1).
  environmentSecureBoot?: Record<string, boolean>;
  // The policy starts every Linux islet under Secure Boot (isletSecureBoot).
  isletSecureBootRequired?: boolean;
  isletGraphics3d?: '' | 'on' | 'off';
  // Whether the USB and Bluetooth audio devices really go to the VMs.
  passthrough: boolean;
  // The docks lent without question, plugged in or not (ARCHITECTURE.md 11.6.1).
  rememberedDocks?: RememberedDock[];
  dockSetting?: {mode: DockMode; default: DockMode; imposed: boolean};
  retainedInputs?: RetainedInput[];
  // Something runs less protected than chosen: the badge of the bars, in
  // the header too.
  reducedProtection?: boolean;
}
// stop: they stop cleanly; pause: they pause, in memory; standby: they pause,
// their memory sent to the swap of the host.
export type GroupRelease = 'stop' | 'standby' | 'none';
// saved: in standby, paused with its memory in the swap of the host; it
// resumes at once.
export type EnvironmentState = 'unknown' | 'absent' | 'off' | 'running' | 'paused' | 'saved';
// What is being done to an environment, while it lasts: it opens, closes, or
// is put aside, paused or put in standby; empty without. Only one runs at
// once.
export type EnvironmentOperation = '' | 'opening' | 'closing' | 'releasing' | 'saving' | 'restoring' | 'deleting-backup' | 'removing' | 'resetting' | 'updating' | 'copying';
// stuck is true for one still on after the time its close is given, the
// close perhaps waiting on (operation), which can
// be forced (ForceCloseEnvironment), until it is off.
// unplugged is true for one put aside, still open, because its screens were
// unplugged, until it shows again.
export interface EnvironmentStatus { id: string; name: string; color: string; icon: string; backupable: boolean; imported?: boolean; verified?: boolean; publisher?: string; imageName?: string; state: EnvironmentState; shown: boolean; operation: EnvironmentOperation; unplugged: boolean; stuck: boolean; openFailed?: boolean }
// automatic: made by itself on closing; the oldest of them go by themselves.
export interface BackupPoint { id: string; name: string; created: number; automatic?: boolean }
// Whether an islet saves itself when it closes, at most once a day, and how
// many such points it keeps.
export interface AutomaticBackups { enabled: boolean; keep: number }
// used estimates the space the points take, in bytes; 0 when unknown.
export interface BackupList { available: boolean; reason: string; simulated: boolean; points: BackupPoint[]; used: number }
// Host disk allocation and resident memory in bytes; null means unavailable.
// CPU is the percentage of the computing capacity assigned to this environment.
export interface EnvironmentResources { diskBytes: number | null; sharedBaseBytes: number | null; memoryBytes: number | null; cpuPercent: number | null; simulated: boolean }
// The memory, in MiB, and the processors an islet starts with, what it would
// have without a choice of the person, the bounds of this computer, and
// what the organisation imposes.
export interface IsletAllotment { memoryMiB: number; cpus: number; defaultMemoryMiB: number; defaultCPUs: number; minMemoryMiB: number; maxMemoryMiB: number; maxCPUs: number; memoryImposed: boolean; cpusImposed: boolean }
export type AboutStatus = 'ready' | 'off' | 'starting' | 'stopping' | 'failed' | 'unavailable' | 'disabled' | 'unknown';
export interface AboutComponent {
  id: string; name: string; description: string; kind: 'service' | 'machine';
  state: AboutStatus; version: string; versionKind: 'running' | 'installed' | 'image';
  // Of a system VM: the fingerprint of its installed image and its packages.
  fingerprint?: string; tools?: {name: string; version: string}[];
}
export interface AboutReport { checkedAt: number; components: AboutComponent[] }
// The first problem of the computer (about.Problem): its kind; of broken,
// the element, its name and whether failed or unavailable; of an islet, its
// identifier and its name, and that of the device it did not get; bad,
// whether grave.
export interface AboutProblem {
  kind: 'broken' | 'blocked' | 'modules' | 'apparmor' | 'islets' | 'missing' | 'airplane' | 'offline' | 'tunnels' | 'network-unread' | 'islet' | 'islet-network' | 'islet-device' | 'journal' | 'disk' | 'returned' | 'storage-full' | 'storage-low' | 'storage-unread' | 'unsupported';
  component?: string; name?: string; state?: 'failed' | 'unavailable';
  device?: string;
  // Of storage-low and storage-full: the bytes left, and whether the space
  // of the person has less than the computer.
  free?: number; ownSpace?: boolean;
  bad: boolean;
}
export interface HomeOrder { archipelagos: string[]; environments: string[] }
// Whether an environment gets the output audio of the host, to the speakers,
// and its input audio, from the microphone.
export interface EnvironmentAudio { output: boolean; input: boolean }
// Whether an environment may receive USB and Bluetooth devices, within the
// policy.
export interface EnvironmentPeripherals { usb: boolean; bluetooth: boolean }
// A device in a list of rules: an identity ending with ":" names a model.
// kind is the one the device was shown as when the rule was made, absent when
// not known: shown, never decided with.
export interface DeviceRef { bus: Bus; identity: string; name: string; kind?: ShownKind }
// Rules harden the device policy: kinds turned off, as "usb/storage"; a white
// list, which, when it holds devices of a bus, lets only them through on that
// bus; and a black list.
// The options of the keyboard and the mouse the policy gives one by one.
export type InputOption = 'keyboardLayout' | 'keyboardRepeat' | 'pointerLeftHanded' | 'pointerSpeed' | 'naturalScroll' | 'pointerAcceleration'
  | 'touchpadTapToClick' | 'touchpadDisableWhileTyping' | 'touchpadDisableWithMouse';
export interface DeviceRules { off: string[] | null; allow: DeviceRef[] | null; deny: DeviceRef[] | null }
// The parts of the rules of every islet the policy imposes, each absent when it does not.
export interface DevicePolicy { usbKindsOff?: string[]; bluetoothKindsOff?: string[]; allowed?: DeviceRef[]; denied?: DeviceRef[] }
export type DevicePart = 'usbKinds' | 'bluetoothKinds' | 'allowed' | 'denied';
interface API {
  Snapshot(): Promise<State>;
  About(): Promise<AboutReport>;
  SetVolume(volume: number): Promise<void>;
  SetMuted(muted: boolean): Promise<void>;
  SelectSpeaker(id: string): Promise<void>;
  SelectMicrophone(id: string): Promise<void>;
  SetMicrophoneVolume(volume: number): Promise<void>;
  SetMicrophoneMuted(muted: boolean): Promise<void>;
  SetVoiceEnhancement(on: boolean): Promise<void>;
  SetUSBPriorityReduced(on: boolean): Promise<void>;
  RefreshWiFi(): Promise<void>;
  EnableWiFi(): Promise<void>;
  SetWiFiEnabled(enabled: boolean): Promise<void>;
  // The rules of the computer, in the administrator mode (admin-rules).
  SetPolicyRule(rule: string, allowed: boolean): Promise<void>;
  SetPolicyCodeMin(kind: 'pin' | 'code', characters: number): Promise<void>;
  SetPolicyLimit(name: PersonLimit, value: number): Promise<void>;
  // In the administrator mode, the rules and settings of one islet in the
  // policy: a use forbidden to it, a setting imposed as it
  // is now.
  SetIsletRule(id: string, rule: IsletRule, allowed: boolean): Promise<void>;
  // Those of a section at once, never half done.
  SetIsletRules(id: string, rules: IsletRule[], allowed: boolean): Promise<void>;
  FixIsletSetting(id: string, setting: IsletSetting, imposed: boolean): Promise<void>;
  SetPolicySetting(name: string, value: boolean): Promise<void>;
  FixPolicySetting(name: string, imposed: boolean): Promise<void>;
  // The networks of the policy, proposed or imposed, changed from the network
  // itself in the administrator mode; its key returned.
  SetOrgWiFi(key: string, wifi: OrgWiFiInput): Promise<string>;
  SetCableAccount(account: CableAccountInput | null): Promise<void>;
  // A network of this computer into its policy, as it is: osixia-atoll-agent copies
  // it, the password of a Wi-Fi included, from its own store; out of it,
  // this computer keeps it, password, key and uses with it.
  AdoptWiFi(id: string): Promise<void>;
  ReleaseWiFi(id: string): Promise<void>;
  AdoptCable(name: string): Promise<void>;
  ReleaseCable(name: string): Promise<void>;
  AdoptPrivateNetwork(place: string): Promise<void>;
  ReleasePrivateNetwork(place: string): Promise<void>;
  ShowAdmin(on: boolean): Promise<void>;
  SetEthernetEnabled(name: string, enabled: boolean): Promise<void>;
  SetAllEthernetEnabled(enabled: boolean): Promise<void>;
  // A fixed address for the port name, or the automatic back (null); the
  // account it signs in with, or none (null).
  SetEthernetAddress(name: string, address: EthernetAddress | null): Promise<void>;
  SetEthernetLogin(name: string, login: EnterpriseLogin | null): Promise<void>;
  // A fixed address for the saved Wi-Fi network id, or the automatic back
  // (null); it is joined again.
  SetWiFiAddress(id: string, address: EthernetAddress | null): Promise<void>;
  SetOptimizeOnBattery(on: boolean): Promise<void>;
  SetPowerProfile(id: PowerProfileID): Promise<void>;
  ConnectWiFi(id: string, password: string): Promise<void>;
  ConnectEnterpriseWiFi(id: string, login: EnterpriseLogin): Promise<void>;
  JoinOtherWiFi(other: OtherWiFi): Promise<void>;
  DisconnectWiFi(): Promise<void>;
  ForgetWiFi(id: string): Promise<void>;
  // environment is the identifier of an islet, or hostEnvironment.
  SetTunnelEnabled(id: string, environment: string, enabled: boolean): Promise<void>;
  RetryTunnels(): Promise<void>;
  // Resolves with what was left out of the connection, for the person; empty, nothing.
  SaveVPN(input: VPNInput): Promise<string>;
  DeleteVPN(id: string): Promise<void>;
  SavePlace(input: PlaceInput): Promise<void>;
  // Gives the private network of the organisation key the address of this
  // computer in its tunnel; reserved to the administrator mode.
  EnrolOrgVPN(key: string, address: string, certificate: USBFile | null): Promise<void>;
  // The private network of the computer itself, in the administrator mode:
  // on the server of the private network or connection id, or no longer;
  // then the address of the computer in its tunnel, or, of IPsec/IKEv2, the
  // request of its certificate written on a key and that certificate, read
  // on one.
  UseForComputer(id: string, on: boolean): Promise<void>;
  SetComputerVPNAddress(address: string): Promise<void>;
  SaveComputerVPNRequest(device: string): Promise<string>;
  EnrolComputerVPN(certificate: USBFile): Promise<void>;
  // A new key of the computer for that network, in place of the former: no
  // Internet for the computer until its server knows it.
  ChangeComputerVPNKey(): Promise<void>;
  SaveNetworkRequest(device: string): Promise<string>;
  InstallNetworkCertificate(certificate: USBFile): Promise<void>;
  ChangeNetworkKey(): Promise<void>;
  SaveOrgVPNRequest(key: string, device: string): Promise<string>;
  ReadExportOptions(administratorCode:string,people:string[]): Promise<TransferSelection>;
  DuplicatePerson(source: string, selection: TransferSelection, administratorCode: string, closeIslets: boolean): Promise<PolicyImport>;
  SetTransferRule(rule: 'export' | 'import', allowed: boolean): Promise<void>;
  SetAdminCodeRequired(required: boolean): Promise<void>;
  SetSecureJournal(on: boolean): Promise<void>;
  // Asks for an exchange with the MDM now; State.organizationLink tells how
  // it goes.
  Synchronize(): Promise<void>;
  SetOwnAddresses(allowed: boolean): Promise<void>;
  DropGivenAddresses(): Promise<void>;
  // Asks the organisation for help, with what the person writes, perhaps
  // nothing; State.organizationAssistance tells when it left.
  AskAssistance(text: string): Promise<void>;
  SetSystemReturn(allowed: boolean): Promise<void>;
  // The verification key of the secure journal, given once.
  TakeJournalKey(): Promise<string>;
  SetTimeServers(servers: TimeServersInput, imposed: boolean, administrator: boolean): Promise<void>;
  SetJournalRetention(days: number): Promise<void>;
  SetInventoryNumber(number: string): Promise<void>;
  ExportPolicy(device: string, password: string, unprotected: boolean, selection: TransferSelection, administratorCode: string, closeIslets: boolean): Promise<PolicyExport>;
  CancelPolicyTransfer(): Promise<void>;
  CodeQR(code: string): Promise<{size: number; path: string}>;
  ReadPendingImportRepairs(code: string): Promise<TransferSelection['people'] | null>;
  RepairPendingImport(id: string, code: string, originalActivation: string): Promise<TransferActivation>;
  ImportPolicy(file: USBFile, password: string, selection: TransferSelection | null): Promise<PolicyImport>;
  SetOrgVPNLogin(key: string, identity: string, password: string): Promise<void>;
  DeletePlace(id: string): Promise<void>;
  SetVPNUses(id: string, uses: TunnelUse[]): Promise<void>;
  SetLocalNetwork(id: string, on: boolean): Promise<void>;
  SetTunnelsOnly(id: string, on: boolean): Promise<void>;
  SetEnvironmentMedium(id: string, wifi: boolean, on: boolean): Promise<void>;
  SetPortalOpen(open: boolean): Promise<void>;
  CheckPortal(): Promise<void>;
  SetHighContrast(on: boolean): Promise<void>;
  SetScreenReader(on: boolean): Promise<void>;
  SetStartupSound(on: boolean): Promise<void>;
  SetVoiceSpeed(speed: number): Promise<void>;
  Speak(text: string, interrupt: boolean): Promise<void>;
  SetBatteryPercentage(on: boolean): Promise<void>;
  SetAskDevices(on: boolean): Promise<void>;
  SetAirplaneMode(on: boolean): Promise<void>;
  SetWaves(still: boolean, hidden: boolean, lightsHidden: boolean): Promise<void>;
  SetHomeCards(cards: HomeCards): Promise<void>;
  SetBackground(file: USBFile): Promise<void>;
  RemoveBackground(): Promise<void>;
  SetOrganization(name: string, logo: string): Promise<void>;
  SetOrganizationSupport(name: string, hours: string, phone: string, email: string): Promise<void>;
  // A new organization file on a key, in the administrator mode: what
  // changed, in the words of the person (ARCHITECTURE.md 6.0, « Autorités »).
  ImportOrganizationFile(file: USBFile): Promise<string[] | null>;
  VerifySecret(current: string): Promise<string>;
  CancelSecretChange(ticket: string): Promise<void>;
  ChangeSecret(ticket: string, secret: string, useKey: boolean): Promise<void>;
  // Once it differs from seen, or after a few seconds (ACTION_CHECK_SECURITY_KEY).
  CheckSecurityKey(seen: KeyCheck): Promise<KeyCheck>;
  SetBluetoothBeforeOpening(on: boolean): Promise<void>;
  // The accessibility of the window of the start (ARCHITECTURE.md 10.8):
  // as on the window; imposed or not, in the administrator mode; the
  // signature played or not.
  SetStartAccessibility(screenReader: boolean, voiceSpeed: number, highContrast: boolean): Promise<void>;
  FixStartAccessibility(name: 'screenReader' | 'voiceSpeed' | 'highContrast', imposed: boolean): Promise<void>;
  SetStartSound(on: boolean): Promise<void>;
  SetOrganizationBackground(file: USBFile): Promise<void>;
  UseOrganizationBackground(): Promise<void>;
  RemoveOrganizationBackground(): Promise<void>;
  SetOwnBackgrounds(own: boolean): Promise<void>;
  SetComputerLimit(name: ComputerLimit, value: number): Promise<void>;
  SetComputerUpdateRule(rule: UpdateRule, days: number): Promise<void>;
  SetComputerBatteryRule(rule: BatteryRule, percent: number): Promise<void>;
  SetComputerStartOff(minutes: number): Promise<void>;
  SetComputerMemoryReserve(gib: number): Promise<void>;
  BlockedModulesState(): Promise<{names: string[]; loaded: string[] | null; inside: string[] | null; needed: string[] | null}>;
  AddBlockedModule(name: string): Promise<void>;
  RemoveBlockedModule(name: string): Promise<void>;
  HardwareOffLoaded(): Promise<HardwareKind[] | null>;
  SetHardwareOff(kind: HardwareKind, off: boolean): Promise<void>;
  SetPublicName(name: string): Promise<void>;
  AdminUnlock(code: string): Promise<void>;
  TryGroup(group: ProtectionGroup, holder: Holder): Promise<void>;
  ConfirmHolder(fn: HeldFunction): Promise<void>;
  RevertHolder(fn: HeldFunction): Promise<void>;
  AdminLock(): Promise<void>;
  SetAdminCode(current: string, code: string): Promise<void>;
  AddPerson(name: string): Promise<string>;
  RemovePerson(id: string): Promise<void>;
  // Erases this computer for good, everyone on it included, then turns it off.
  EraseComputer(code: string): Promise<void>;
  StartPerson(id: string): Promise<void>;
  RenamePerson(id: string, name: string): Promise<void>;
  AccountName(): Promise<string>;
  NewActivationCode(id: string, administratorCode: string): Promise<string>;
  USBFiles(kind: USBFileKind): Promise<USBFiles>;
  IsletSources(): Promise<IsletSources>;
  IsletFiles(): Promise<IsletFiles>;
  PreviewIslet(file: IsletFile): Promise<IsletPreview>;
  AddIslet(file: IsletFile, group: string): Promise<string>;
  CatalogIslets(): Promise<CatalogIslets>;
  AddCatalogIslet(source: string, id: string, version: string, tag: string, group: string): Promise<string>;
  PreviewCatalog(address: string, challenge: string, token: string): Promise<CatalogCandidate>;
  TrustCatalog(id: string, token: string): Promise<void>;
  ForgetCatalog(address: string): Promise<void>;
  AddPolicyCatalog(address: string, key: string, token: string): Promise<void>;
  SetPolicyCatalogToken(publisher: string, token: string): Promise<void>;
  RemovePolicyCatalog(publisher: string): Promise<void>;
  StartIsletCreator(group: string): Promise<void>;
  CancelAddIslet(): Promise<void>;
  ResetIslet(id: string): Promise<void>;
  AddInstance(id: string): Promise<string>;
  CopyIslet(id: string): Promise<string>;
  RenameIslet(id: string, name: string): Promise<void>;
  RemoveIslet(id: string): Promise<void>;
  ReadUSBLogo(file: USBFile): Promise<string>;
  SetHomeOrder(order: HomeOrder): Promise<void>;
  AttachDevice(id: string, environment: string): Promise<void>;
  DetachDevice(id: string): Promise<void>;
  // Takes a device from its islet for a file or the code of a security key
  // here; GiveDeviceBack gives it back (ARCHITECTURE.md 11.6.1).
  UseDeviceHere(id: string): Promise<void>;
  GiveDeviceBack(id: string): Promise<void>;
  IgnoreDevice(id: string): Promise<void>;
  AcceptKeyboard(id: string): Promise<void>;
  SetDockMode(mode: DockMode, administrator: boolean): Promise<void>;
  // Lends a device only the computer can drive, such as a DisplayLink dock,
  // to it, or gives it back (ARCHITECTURE.md 11.6.1).
  LendDevice(id: string, remember: boolean): Promise<void>;
  ForgetDock(identity: string): Promise<void>;
  ForgetInput(id: string): Promise<void>;
  UnlendDevice(id: string): Promise<void>;
  RefuseKeyboard(id: string): Promise<void>;
  SetBluetoothEnabled(enabled: boolean): Promise<void>;
  SetPointer(settings: PointerSettings): Promise<void>;
  SetKeyboard(settings: KeyboardSettings): Promise<void>;
  SetPolicyKeyboard(settings: KeyboardSettings): Promise<void>;
  SetPolicyPointer(settings: PointerSettings): Promise<void>;
  SetPolicyPowerProfile(id: PowerProfileID): Promise<void>;
  SetPolicyScreenOff(minutes: number): Promise<void>;
  // In the administrator mode: the default of the computer, and its lock.
  CheckIsletUpdates(): Promise<void>;
  DeferIsletUpdates(): Promise<void>;
  DownloadUpdatesNow(): Promise<void>;
  // In the administrator mode: goes back to the version of the system
  // before, and restarts; gives that up; installs the version left aside.
  ReturnSystem(version: string): Promise<void>;
  CancelSystemReturn(): Promise<void>;
  InstallLeftSystem(): Promise<void>;
  UseKeyCatalog(file: USBFile): Promise<void>;
  UseSystemUpdateKey(file: USBFile): Promise<void>;
  PrepareSystemUpdateKey(device: string): Promise<void>;
  RenewIslet(id: string, keep: boolean): Promise<void>;
  SetIsletRenewal(id: string, imposed: boolean, backup: string, days: number): Promise<void>;
  SetIsletCloseTime(id: string, seconds: number): Promise<void>;
  RevertIslet(id: string): Promise<void>;
  DropPreviousIslet(id: string): Promise<void>;
  PreviewIsletCleanup(): Promise<{bytes: number; token: string}>;
  CleanIsletImages(token: string): Promise<number>;
  SetKeyboardBacklight(level: number): Promise<void>;
  SetDisplayLayout(layout: DisplayLayout): Promise<void>;
  // Shows the number of every screen for a while; returns the mark of the
  // screen of the window.
  IdentifyScreens(): Promise<ScreenMark>;
  SetPrimaryScreen(output: string): Promise<void>;
  // Chooses the host screens of an environment, its primary screen first.
  SetEnvironmentScreens(id: string, outputs: string[]): Promise<void>;
  Backups(id: string): Promise<BackupList>;
  EnvironmentResources(id: string): Promise<EnvironmentResources>;
  EnvironmentAllotment(id: string): Promise<IsletAllotment>;
  SetEnvironmentAllotment(id: string, memoryMiB: number, cpus: number): Promise<void>;
  SaveBackup(id: string, label: string): Promise<void>;
  SetEnvironmentBackups(id: string, enabled: boolean, keep: number): Promise<void>;
  RestoreBackup(id: string, point: string): Promise<void>;
  DeleteBackup(id: string, point: string): Promise<void>;
  // Chooses the sound of the host an environment gets.
  // Chooses the colour of an environment, "#rrggbb", or empty for that of
  // the catalog.
  SetEnvironmentColor(id: string, color: string): Promise<void>;
  SetEnvironmentIcon(id: string, icon: string): Promise<void>;
  SetEnvironmentAudio(id: string, output: boolean, input: boolean): Promise<void>;
  // Chooses whether an environment receives USB and Bluetooth devices.
  SetEnvironmentPeripherals(id: string, usb: boolean, bluetooth: boolean): Promise<void>;
  // Chooses whether an environment has its network.
  SetEnvironmentNetwork(id: string, on: boolean): Promise<void>;
  // Chooses whether an environment may show on several screens, else on its
  // primary screen only.
  SetEnvironmentMultiScreen(id: string, on: boolean): Promise<void>;
  SetEnvironmentBackground(id: string, on: boolean): Promise<void>;
  SetEnvironmentVirtualization(id: string, on: boolean): Promise<void>;
  SetEnvironmentGraphics3D(id: string, on: boolean): Promise<void>;
  SetIsletGraphics3D(choice: string): Promise<void>;
  SetEnvironmentSecureBoot(id: string, on: boolean): Promise<void>;
  // Chooses the archipelago of an environment.
  SetEnvironmentGroup(id: string, group: string): Promise<void>;
  CreateGroup(name: string, ids: string[]): Promise<string>;
  // Chooses what happens to the environments in memory of a group when one
  // of another group starts.
  SetGroupRelease(group: string, release: GroupRelease): Promise<void>;
  // Names a group, empty for its name by default.
  SetGroupName(group: string, name: string): Promise<void>;
  // Change the rules of the station, or of an environment.
  SetStationRules(rules: DeviceRules): Promise<void>;
  FixDeviceRules(part: DevicePart, imposed: boolean): Promise<void>;
  SetIsolation(group: ProtectionGroup, imposed: boolean, isolated: boolean): Promise<void>;
  // erase: the administrator confirmed that the islets opening it erases go
  // with their files (GroupPolicy.erased).
  FixArchipelago(group: string, fixed: boolean, erase: boolean): Promise<void>;
  // The person has seen that the islet, erased by the policy, is gone.
  SeeWithdrawnIslet(id: string): Promise<void>;
  SetDeviceAccess(kind: 'usb' | 'camera' | 'microphone' | 'speakers', enabled: boolean): Promise<void>;
  SetEnvironmentRules(id: string, rules: DeviceRules): Promise<void>;
  // The sends of files between islets: the rule of the computer, that of an
  // islet, and the answers to an offer.
  SetFileSending(enabled: boolean): Promise<void>;
  SetClipboardSending(enabled: boolean): Promise<void>;
  SetIsletClipboard(id: string, send: boolean, receive: boolean): Promise<void>;
  SendClipboard(source: string, destination: string): Promise<void>;
  ShowClipboardDestination(id: string): Promise<void>;
  InspectClipboardURL(source: string): Promise<boolean>;
  OpenClipboardURL(source: string, destination: string): Promise<void>;
  SetIsletOpenURLs(id: string, enabled: boolean): Promise<void>;
  RetryGuestUpdate(id: string): Promise<void>;
  // Reserved: the islet gets its network and devices without waiting.
  ForgetGuestService(id: string): Promise<void>;
  SetIsletFiles(id: string, send: boolean, receive: boolean): Promise<void>;
  SendFiles(source: string, destination: string, revision: number, makeSafe: boolean): Promise<void>;
  DeclineFiles(source: string, revision: number): Promise<void>;
  CancelFiles(source: string): Promise<void>;
  DismissFiles(source: string): Promise<void>;
  // Sends again, to the same destination, a send that may leave again (FileOffer.retry).
  RetryFiles(source: string, revision: number): Promise<void>;
  // « Afficher » while a send waits for a login: its destination on the
  // screen of the view, the source kept to go back to (filesBack).
  ShowFilesDestination(source: string): Promise<void>;
  // « Revenir à »: the source on the screens it had before « Afficher ».
  ReturnToFilesSource(source: string): Promise<void>;
  OpenFileDestination(id: string): Promise<void>;
  // Shows an environment on its screens, started or resumed if needed.
  UseEnvironment(id: string): Promise<void>;
  // Shows an environment on the screen of the compact view, alone there or
  // also there when shown elsewhere.
  UseEnvironmentHere(id: string): Promise<void>;
  // Shows an environment on a screen of the host, by its output, as
  // UseEnvironmentHere does on that of the view.
  // Shows it on the screen of the view alone, moved from its other screens.
  UseEnvironmentHereOnly(id: string): Promise<void>;
  UseEnvironmentOn(id: string, output: string): Promise<void>;
  // Shows an environment on every screen, as many as its VM shows, that of
  // the compact view first.
  UseEnvironmentEverywhere(id: string): Promise<void>;
  // Pauses, puts in standby or stops an environment; shown, it closes first.
  ControlEnvironment(id: string, action: 'stop' | 'pause' | 'standby'): Promise<void>;
  ForceCloseEnvironment(id: string): Promise<void>;
  KeepDisplayLayout(): Promise<void>;
  RevertDisplayLayout(): Promise<void>;
  SetBrightness(level: number): Promise<void>;
  SetScreenOff(minutes: number): Promise<void>;
  SetNightLight(nightLight: NightLight): Promise<void>;
  Shutdown(restart: boolean, force: boolean): Promise<void>;
  Logout(force: boolean): Promise<void>;
  CancelShutdown(): Promise<void>;
  Lock(): Promise<void>;
  Resume(): Promise<void>;
  // Ends the lock by the code of unlocking, checked by osixia-atoll-agent.
  Unlock(code: string): Promise<void>;
  // Ends the lock by the recovery code, or the code of the administrator who
  // keeps it, the code of unlocking replaced by secret; the new recovery
  // code, empty when the administrator recovers.
  RecoverLocked(recovery: string, adminCode: string, secret: string, useKey: boolean): Promise<string>;
  // Turns the computer off from the locked screen, without code: osixia-atoll-agent
  // closes the islets, then turns off.
  TurnOffLocked(): Promise<void>;
  // The question of the power key left unanswered: osixia-atoll-agent closes
  // the islets, cut if they do not, then turns the computer off.
  TurnOffUnanswered(): Promise<void>;
  // A delay of the lock, usual or for a public place: the person's choice,
  // within their policy; in the administrator mode, the policy's.
  SetLockDelay(name: LockDelayName, isPublic: boolean, minutes: number): Promise<void>;
  SetPolicyLockDelay(name: LockDelayName, isPublic: boolean, minutes: number): Promise<void>;
  StayAwake(on: boolean): Promise<void>;
  // The person goes to a public place, or leaves it; in the administrator
  // mode, when the policy puts her there.
  SetPublicPlace(on: boolean): Promise<void>;
  SetPublicMode(place: PublicPolicy): Promise<void>;
  SetPolicyPublicPlace(place: PublicPolicy): Promise<void>;
  ScanBluetooth(): Promise<void>;
  PairBluetooth(id: string): Promise<void>;
  ConfirmBluetooth(id: string, same: boolean): Promise<void>;
  SetBluetoothConnected(id: string, connected: boolean): Promise<void>;
  ForgetBluetooth(id: string): Promise<void>;
  Expand(panel: Panel): Promise<void>;
  OpenView(view: KeyView): Promise<void>;
  // Opens, from a compact view, that of another icon of the bar on the same
  // screen (the tiles of the Control centre), shutdown what the computer does.
  OpenMini(target: Device): Promise<void>;
  // The page is drawn: the views asked before may show.
  Loaded(): Promise<void>;
  // Hides the window; the full interface covers the bars and closes this way.
  Close(): Promise<void>;
  // Closes a compact view that lost the focus to a click elsewhere.
  Dismiss(): Promise<void>;
  // Tells the page the full interface shows, which the veils follow.
  ShowPanel(panel: Panel): Promise<void>;
  ShowQuestion(open: boolean): Promise<void>;
  // Fits a compact view to the height of its content, within its limits.
  FitMini(device: Device, height: number): Promise<number>;
  // Tells that the page shows nothing, before the window hides.
  Blanked(): Promise<void>;
  PlayTestSound(): Promise<void>;
  StartInputTest(): Promise<void>;
  StopInputTest(): Promise<void>;
}
// The Osixia Atoll bar of a screen (ARCHITECTURE.md 10.7), a process of its own: it
// shows the host states and asks the interface to open a view. A
// placeholder stands for an environment under the bar, in development.
export type NetworkLevel = 'unknown' | 'none' | 'connected' | 'connecting' | 'error' | 'action-required';
export type PeripheralLevel = 'unknown' | 'none' | 'ready' | 'pending' | 'off';
export type CameraLevel = 'unknown' | 'none' | 'ready' | 'off' | 'pending';
export interface BarAudio { available: boolean; volume: number; muted: boolean }
// operation is the operation under way on it, on the screens it opens on
// while it opens.
export interface BarEnvironment { id: string; name: string; color: string; icon: string; operation?: EnvironmentOperation }
// The access of the host to the network: the wired network first, else the
// Wi-Fi with its signal, from 0 to 3, as the levels of the Wi-Fi list.
// portal: a captive portal on this network, whose page the network view opens.
export interface BarLink { kind: 'ethernet' | 'wifi' | 'none'; bars: number; name: string; portal: boolean }
// noSpeakers, noMicrophone: turned off for the environment in its page, hidden;
// noNetwork, noBluetooth: what the environment may not use of the computer,
// hidden as well. cameraUsedBy, speakersUsedBy, microphoneUsedBy: the names
// of the islets, shown or not, that receive images, play sound or take the
// microphone now, as the computer sees it pass; a dot marks them on every bar.
export interface BarIndicators { network: NetworkLevel; usb: PeripheralLevel; bluetooth: PeripheralLevel; camera: CameraLevel; noSpeakers?: boolean; noMicrophone?: boolean; cameraUsedBy?: string[]; speakersUsedBy?: string[]; microphoneUsedBy?: string[]; noNetwork?: boolean; noBluetooth?: boolean; private?: 'off' | 'connecting' | 'on' | 'verified' | 'warning' | 'failed';
  // The sends of files the environment takes part in, the one it offered or
  // those it receives, each its icon: waiting for a destination, running, or
  // ended until its outcome is closed.
  files?: BarFileSend[]; clipboard?: boolean; clipboardActivity?: 'copy' | 'paste';
  // The bus and kind of the first device waiting for a choice ("usb/storage"), never its name.
  waiting?: string }
// The Bluetooth keyboard and mouse cut while the space of the person opened
// and not back yet; late, the person has to wake them (ARCHITECTURE.md
// 11.6.4).
export interface InputsReturning { keyboard: boolean; mouse: boolean; late: boolean }
export interface BarFileSend { source: string; state: 'pending' | 'sending' | 'ended' }
export interface BarState {
  openTarget?: Device;
  openOutput?: string;
  // The islet whose send the visible view of the files shows.
  openSource?: string;
  batteryPercentage: boolean;
  // The airplane mode on: its plane in the status capsule.
  airplane?: boolean;
  // The Bluetooth of the computer on: its icon in the status capsule.
  bluetooth?: boolean;
  returning?: InputsReturning;
  // When the administrator mode ends, while open under a code.
  adminUntil?: number;
  // The administrator mode open without code: its badge without minutes.
  adminShown?: boolean;
  // Something runs less protected than chosen: its badge opens the page
  // Protection.
  updateNotice?: 'available' | 'reminder' | 'ready' | 'restart' | 'restart-needed';
  reducedProtection?: boolean;
  // A grave problem, the first one À propos says (State.problem): its
  // badge opens that page (ARCHITECTURE.md 10.7).
  anomaly?: boolean;
  // How the waves of the bar and the veil show (Waves).
  // A question darkens the full window, and the strip above it (Veil).
  asking?: boolean;
  wavesStill?: boolean; wavesHidden?: boolean; lightsHidden?: boolean;
  // The picture behind the waves of the veil, never the bar (backgroundPicture).
  backgroundPicture?: number;
  // Environment shown on each screen, by output; absent without one.
  shown: Record<string, BarEnvironment> | null;
  // Turning off; and, locked or turning off, on a computer of several
  // persons, the one open, whose colours the veils and the backgrounds take.
  leaving?: boolean; person?: string;
  // High contrast, as the full interface.
  highContrast?: boolean;
  // Who manages the station, after Osixia Atoll; empty when standalone.
  organization: string;
  // Its logo, a data URL, empty without logo; absent from an update when
  // it did not change: the bar keeps the one it has (BarRoot).
  organizationLogo?: string;
  link: BarLink;
  // Screens whose bar shows every indicator, with the states of their
  // environment: the primary screen of each environment shown, or of the
  // host when none is.
  indicators: Record<string, BarIndicators> | null;
  audio: BarAudio; microphone: BarAudio; power: PowerState;
  // The night light of the screens, whose icon tells it.
  nightLight: NightLight;
  // Screen that shows the full interface, empty when none does.
  osixiaAtoll: string;
  // Environment whose page the full interface shows, whose colour the waves
  // of the veils take; empty names on the other pages.
  page: BarEnvironment;
  // Every screen while they are identified, else empty.
  identify: ScreenMark[] | null;
  // Where each screen is among the others, by output, in pixels of the
  // screens: the lights of the veils span them all (PageLights).
  places?: Record<string, ScreenPlace> | null;
  // idleWarning: every veil darkens its screen before the lock by inactivity.
  idleWarning?: boolean;
  // locked: the full interface shows the locked screen. start: the window
  // of the start shows on the screen osixiaAtoll names, before the interface.
  locked?: boolean;
  start?: boolean;
}
// Who manages the station: its name, and its logo as a PNG or SVG data URL,
// shown in an image element only; absent without.
// support: the help desk the policy gives, plain text, each field optional.
export interface Organization { name: string; logo?: string; support?: {name?: string; hours?: string; phone?: string; email?: string} }
// A screen while the screens are identified: its place from left to right,
// from 1, and its name.
export interface ScreenPlace { x: number; y: number; width: number; height: number }
export interface ScreenMark { output: string; number: number; label: string; primary?: boolean }
// How long the screens show their number.
export const identifySeconds = 3;
export interface BarSnapshot { connected: boolean; state: BarState }
export interface BarInfo { mode: 'bar' | 'placeholder' | 'veil' | 'backdrop'; output: string }
// What a bar click opens: a compact view, or the full interface on its home
// page.
// power: turning off or locking the computer, as the power key does.
export type BarTarget = Device | 'home' | 'power';
interface BarAPI {
  Info(): Promise<BarInfo>;
  Snapshot(): Promise<BarSnapshot>;
  Open(target: BarTarget): Promise<void>;
  // The view of the send of the islet source, whose icon was clicked.
  OpenFiles(source: string): Promise<void>;
  // The mouse moved over this background of a screen without islet: the
  // others wake too.
  Wake(): Promise<void>;
}

declare global {
  interface Window {
    go?: { desktop?: { API?: API; BarAPI?: BarAPI } };
    runtime?: { EventsOn(name: string, callback: (data: unknown) => void): () => void; ClipboardSetText?(text: string): Promise<boolean> };
  }
}

// Whether this page is a bar process rather than the interface.
export const isBar = !!window.go?.desktop?.BarAPI;
export function barApi(): BarAPI {
  const native = window.go?.desktop?.BarAPI;
  if (!native) throw new Error('La liaison avec la barre est indisponible.');
  return native;
}
export function onBar(callback: (snapshot: BarSnapshot) => void): () => void {
  const name = new URLSearchParams(location.search).get('bar-window');
  return window.runtime?.EventsOn(name ? `${name}:bar:changed` : 'bar:changed', value => {
    if (value && typeof value === 'object' && typeof (value as BarSnapshot).connected === 'boolean') callback(value as BarSnapshot);
  }) ?? (() => {});
}
// The backgrounds wake, the mouse having moved over one of them.
export function onBarWake(callback: () => void): () => void {
  const name = new URLSearchParams(location.search).get('bar-window');
  return window.runtime?.EventsOn(name ? `${name}:bar:wake` : 'bar:wake', () => callback()) ?? (() => {});
}
export function api(): API {
  const native = window.go?.desktop?.API;
  if (!native) throw new Error('La liaison avec l’application est indisponible.');
  return native;
}

// The value of a form osixia-atoll-agent refused, which the error of a call carries
// as its cause (desktop.MarshalError), never read from its words; empty for
// an error that names none.
export function errorField(error: unknown): string {
  const cause = error && typeof error === 'object' ? (error as {cause?: unknown}).cause : undefined;
  const field = cause && typeof cause === 'object' ? (cause as {field?: unknown}).field : undefined;
  return typeof field === 'string' ? field : '';
}

const panels: readonly Panel[] = ['sharing', 'home', 'settings', 'sound', 'network', 'energy', 'screen', 'devices', 'input', 'windows', 'about', 'details', 'questions', 'shortcuts', 'exchanges', 'protection', 'space', 'updates', 'organization', 'computer', 'persons', 'transfer', 'administration'];

export function onIsletProgress(callback: (progress: IsletProgress) => void): () => void {
  return window.runtime?.EventsOn('islets:progress', value => {
    if (value && typeof value === 'object') callback(value as IsletProgress);
  }) ?? (() => {});
}

// switched: from a compact view to another, the window shown all along;
// keys: asked from the keyboard (Windows and Escape, Alt and a digit).
export function onView(callback: (view: View, panel: Panel, device: Device, switched: boolean, keys: boolean) => void): () => void {
  return window.runtime?.EventsOn('view:changed', value => {
    if (!value || typeof value !== 'object') return;
    const {view, panel, device, switch: switched, keys} = value as {view: unknown; panel: unknown; device: unknown; switch?: unknown; keys?: unknown};
    if ((view === 'mini' || view === 'full' || view === 'dialog') && (panels.includes(panel as Panel) || isIsletPanel(panel) || isIsletSettingsPanel(panel) || isIsletResourcesPanel(panel)) && devices.includes(device as Device)) callback(view, panel as Panel, device as Device, switched === 'true', keys === 'true');
  }) ?? (() => {});
}

// The power key: the full view asks what the computer does.
export function onShutdownAsk(callback: () => void): () => void {
  return window.runtime?.EventsOn('shutdown:ask', () => callback()) ?? (() => {});
}

// The window is about to hide: the page shows nothing, then answers Blanked;
// fade: the full window closes, its frame fades out first.
export function onBlank(callback: (fade: boolean) => void): () => void {
  return window.runtime?.EventsOn('view:blank', value => callback(!!value && typeof value === 'object' && (value as {fade?: unknown}).fade === true)) ?? (() => {});
}

// Network changes that no action reported, such as a tunnel that finished
// connecting: the listener refreshes the state.
// The agent also reports lock transitions through this event. They need a
// fresh state immediately, including when the window is still hidden.
export function onNetwork(callback: (lockChanged: boolean) => void): () => void {
  return window.runtime?.EventsOn('network:changed', lockChanged => callback(lockChanged === true)) ?? (() => {});
}

// Screen changes that no action reported, such as a screen plugged in or a
// layout coming back: the listener refreshes the state.
// Changes of the state of the environments, such as a VM that stops.
// Changes of the offers and sends of files between islets, such as their
// progress.
export function onFiles(callback: () => void): () => void {
  const offFiles = window.runtime?.EventsOn('files:changed', () => callback());
  const offClipboard = window.runtime?.EventsOn('clipboard:changed', () => callback());
  return () => { offFiles?.(); offClipboard?.(); };
}

export function onEnvironments(callback: () => void): () => void {
  return window.runtime?.EventsOn('environments:changed', () => callback()) ?? (() => {});
}

export function onPointer(callback: () => void): () => void {
  return window.runtime?.EventsOn('pointer:changed', () => callback()) ?? (() => {});
}

export function onDisplay(callback: () => void): () => void {
  return window.runtime?.EventsOn('display:changed', () => callback()) ?? (() => {});
}

// Host power changes: the listener refreshes the state.
export function onPower(callback: () => void): () => void {
  return window.runtime?.EventsOn('power:changed', () => callback()) ?? (() => {});
}

export function onAudio(callback: (update: AudioUpdate) => void): () => void {
  return window.runtime?.EventsOn('audio:changed', value => {
    if (!value || typeof value !== 'object') return;
    const update = value as AudioUpdate;
    if (!update.audio || !update.microphone || !Array.isArray(update.speakers) || !Array.isArray(update.microphones)
      || typeof update.microphoneError !== 'string' || typeof update.devicesError !== 'string'
      || typeof update.microphone.muted !== 'boolean' || !Number.isInteger(update.microphone.volume) || update.microphone.volume < 0 || update.microphone.volume > 100
      || typeof update.error !== 'string' || typeof update.audio.muted !== 'boolean'
      || !Number.isInteger(update.audio.volume) || update.audio.volume < 0 || update.audio.volume > 100
      || !Number.isSafeInteger(update.audio.revision) || update.audio.revision < 0) return;
    callback(update);
  }) ?? (() => {});
}

export function applyAudioUpdate(state: State, update: AudioUpdate): State {
  return {...state, audio: update.audio, audioError: update.error, microphone: update.microphone, microphoneError: update.microphoneError,
    speakers: update.speakers, microphones: update.microphones, audioDevicesError: update.devicesError};
}

export function audioUpdateFromState(state: State): AudioUpdate {
  return {audio: state.audio, error: state.audioError, microphone: state.microphone, microphoneError: state.microphoneError,
    speakers: state.speakers, microphones: state.microphones, devicesError: state.audioDevicesError};
}

// Input level during a microphone test, from 0 to 100; active is false once
// the test has ended.
export function onInputLevel(callback: (level: number, active: boolean) => void): () => void {
  return window.runtime?.EventsOn('audio:input-level', value => {
    if (!value || typeof value !== 'object') return;
    const {level, active} = value as {level: unknown; active: unknown};
    if (Number.isInteger(level) && (level as number) >= 0 && (level as number) <= 100 && typeof active === 'boolean') callback(level as number, active);
  }) ?? (() => {});
}

// The administrator mode (State.admin).
// codeRequired: the organisation requires a code and none is set; every
// reserved function stays refused until one is.
// closed: the organisation allows no administration on this computer.
// awaiting: it has not received the administrator code of this computer yet.
export interface AdminState {
  available: boolean; protected: boolean; open: boolean; until: number; retryAfter: number; codeRequired?: boolean;
  closed?: boolean; awaiting?: boolean;
}

// A function a system VM may hold instead of the computer (ARCHITECTURE.md
// 11.6.5); changing: the change asked is applied, up to a minute; then
// trialUntil, in milliseconds, until the confirmation, or failure.
export type HeldFunction = 'network' | 'usb' | 'bluetooth';
// The groups of functions, one switch of the page Protection each.
export type ProtectionGroup = 'network' | 'devices';
export type Holder = 'computer' | 'vm';
// One protection of the firmware: active, there but off, absent from this
// computer, or unknown when it could not be read.
export type FirmwareState = 'on' | 'off' | 'absent' | 'unknown';
export interface Firmware { secureBoot: FirmwareState; memoryErased: FirmwareState; memoryEncrypted: FirmwareState; dma: FirmwareState; tpm: FirmwareState;
  // The authenticated disk of our ISO: off, asked by the organisation and
  // given by a new installation alone; absent, neither.
  authenticatedDisk: FirmwareState }

export interface Holding {
  function: HeldFunction; holder: Holder; vmPossible: boolean; computerPossible: boolean; whyNotVM: string;
  locked: boolean; trialUntil: number; trialFrom: Holder | ''; changing: boolean; failure: string;
  // The USB alone: the kinds of the devices plugged where the computer keeps
  // its sockets while the USB VM holds the others, and why.
  unprotectedKinds?: string[]; unprotectedReason?: 'disk' | 'hardware' | 'check' | '';
}


export type ComputerLimit = 'adminMinutes' | 'updateDownloadMiB' | 'updateNoticeMinutes';
// The kinds of hardware the configuration of the computer cuts (policy.HardwareKinds).
export type HardwareKind = 'nfc' | 'firewire' | 'modem' | 'sdCard';
export type PersonLimit = 'portalMinutes' | 'backupHours';

// The rules of the updates: how long their download may be put off, the
// age past which nothing may be, and the hours between two searches.
export type UpdateRule = 'downloadDeferral' | 'maxAge' | 'checkHours' | 'bootMinutes' | 'installDays';
// The battery as osixia-atoll-agent watches it (ARCHITECTURE.md 10.3): the
// thresholds in percent; low, from the warning until plugged in; offAt, the
// end of the countdown of the emergency shutdown (Unix ms, 0 without);
// turningOff, the islets closing, the computer turned off by osixia-atoll-agent at
// forcedAt at the latest.
export interface BatteryGuard { policyProfile?: string; policyOptimization?: boolean; usualProfile?: string; optimizeOnBattery?: boolean; onLaptopBattery?: boolean; profileFailed?: boolean; warning: number; shutdown: number; low: boolean; offAt: number; turningOff: boolean; forcedAt: number }
// The thresholds of the battery of the computer, and their choices.
export type BatteryRule = 'batteryWarning' | 'batteryShutdown';
export interface BatteryRules { warning: number; shutdown: number; warningChoices: number[]; shutdownChoices: number[] }
export interface SystemUpdate {
  prepared?: string;
  // The delay to restart in for the version ready (Unix ms), its last day
  // (restartSoon), and past it, no islet opening until then (restartNeeded),
  // as osixia-atoll-agent decides.
  restartUntil?: number;
  restartSoon?: boolean;
  restartNeeded?: boolean;
  failed?: string;
  readBytes?: number;
  keyBytes?: number;
  checkedAt: number;
  checking?: boolean;
  downloading?: boolean;
  writing?: boolean;
  usb?: boolean;
  version?: string;
  ready?: boolean;
  error?: string;
  prepareAllowed: boolean;
  // The version to go back to, whether the computer allows it, the one the
  // next start goes back to, and the one left, not installed by itself.
  previous?: string;
  returnAllowed?: boolean;
  returning?: string;
  left?: string;
  // failed is a return that did not start.
  returnFailed?: boolean;
  // The server the organisation chose for these updates, none for the usual
  // one.
  source?: string;
}
export interface UpdateRules extends Record<UpdateRule, number> {
  deferralChoices: number[];
  maxAgeChoices: number[];
  checkHoursChoices: number[];
  bootMinutesChoices?: number[];
  installDaysChoices?: number[];
}

// The new versions of the islets in their state of base: what osixia-atoll-agent
// decides (download, ask, deferred until, overdue), the choice of the
// person, and what is to download.
export interface IsletUpdates {
  reminder?: boolean;
  checked: boolean;
  // The search under way, of the islets.
  checking?: 'islets';
  error?: string;
  plan: {decision: '' | 'none' | 'download' | 'ask' | 'deferred'; deferredUntil: number; overdue: boolean; deferrable: boolean};
  updates: {id: string; name: string; version: string; size: number}[];
  // New versions of islets worked in: taken only by a renewal.
  // renewImposed: made again at its closing, by the policy; backupFixed: the
  // backup before, decided by the policy.
  used: {id: string; name: string; version: string; size: number; renewImposed?: boolean; backupFixed?: '' | 'yes' | 'no'}[];
  // Former versions kept by renewals: when (Unix ms), and their room.
  previous: {id: string; name: string; version: string; keptAt: number; size: number}[];
  downloading?: string;
}

export interface TransferPerson {recovery_required?:boolean;key: string; name: string; policy: boolean; settings?: boolean; catalogs?: boolean; islets?: string[]; islet_names?: Record<string,string>; secrets?:string[]; secret_names?:Record<string,string>}
export interface TransferSelection {purpose: 'restore' | 'model'; organization: boolean; computer: boolean; public_name: boolean; inventory_number: boolean; people: TransferPerson[]; base_state: boolean; apply?: boolean; operation_id?:string; activation_codes?: boolean; from_mdm?: boolean}

// The fewest characters of a new PIN and of a new long code, and the
// security key imposed, in the policy of the person.
export interface CodeRules { pinMin: number; codeMin: number; pinChoices: number[]; codeChoices: number[]; securityKey: boolean }
