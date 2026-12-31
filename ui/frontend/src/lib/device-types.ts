import type { Bus, DeviceRule, Peripheral, ShownKind } from '@/bridge';

// The type of a device the rules name, which may be unplugged: the names of
// ui/internal/settings/device_names.go, whose test compares them.
const usb: Record<ShownKind, string> = {
  storage: 'Stockage USB', smartcard: 'Lecteur de carte à puce', printer: 'Imprimante', keyboard: 'Clavier', mouse: 'Souris',
  network: 'Carte réseau', audio: 'Prise audio USB', camera: 'Caméra', adapter: 'Adaptateur Bluetooth', dock: 'Station d’accueil', ups: 'Onduleur',
  'security-key': 'Clé de sécurité', phone: 'Périphérique USB', computer: 'Périphérique USB', other: 'Périphérique USB', unknown: 'Périphérique USB', unreadable: 'Périphérique USB',
};
const bluetooth: Record<ShownKind, string> = {
  ...usb, audio: 'Périphérique audio', phone: 'Téléphone', computer: 'Ordinateur', other: 'Périphérique Bluetooth', unknown: 'Périphérique Bluetooth', unreadable: 'Périphérique Bluetooth',
};
const typeName = (bus: Bus, kind: ShownKind) => (bus === 'usb' ? usb : bluetooth)[kind];

// The kind a device is shown as, which a rule keeps, never to decide.
export const shownKind = (d: Peripheral): ShownKind => d.securityKey ? 'security-key' : d.kind;

// A rule for a device present, with its type of now.
export const ruleOf = (d: Peripheral, allowed: boolean): DeviceRule => ({bus: d.bus, identity: d.identity, name: d.announced || d.name, kind: shownKind(d), allowed});

// The rule of a list that names the same as rule.
export const sameRule = (rules: DeviceRule[] | undefined, rule: DeviceRule) =>
  rules?.find(r => r.bus === rule.bus && (r.identity || rule.identity ? r.identity === rule.identity : r.kind === rule.kind));

// The rules of a list for a device itself or its model, the most precise first.
export const rulesFor = (rules: DeviceRule[] | undefined, d: Peripheral) => (rules ?? [])
  .filter(r => r.bus === d.bus && !!r.identity && (r.identity === d.identity || r.identity.endsWith(':') && d.identity.startsWith(r.identity)))
  .sort((a, b) => b.identity!.length - a.identity!.length);

// How the lists name a device of a rule: its type, then the name it announced;
// without the type, made by hand or before it was kept, its name alone.
export function ruleNames(r: DeviceRule): {name: string; announced?: string} {
  const type = r.kind && typeName(r.bus, r.kind);
  if (!type) return {name: r.name || r.identity || ''};
  return {name: type, announced: r.name && r.name !== type ? r.name : undefined};
}
