import { Announced } from '@/components/announced';
import { useState } from 'react';
import { Bluetooth, Usb, X } from 'lucide-react';
import { api, type Bus, type DeviceRule, type State } from '@/bridge';
import { DeviceKindLock, isletRules, mdmLock, settingRules } from '@/components/admin-rules';
import { setBy, type SettingKey } from '@/lib/organization';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Hint } from '@/components/hint';
import { ruleNames, ruleOf, sameRule } from '@/lib/device-types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Segment, Segments } from '@/components/segments';

type Run = (action: () => Promise<void>) => Promise<void>;

// The kinds a rule can name, by KindKey.
const kindLabels: Record<string, string> = {
  'usb/storage': 'Stockage (clés, disques)', 'usb/smartcard': 'Lecteurs de carte à puce', 'usb/printer': 'Imprimantes',
  'usb/other': 'Autres (clés de sécurité…)', 'bluetooth/phone': 'Téléphones', 'bluetooth/computer': 'Ordinateurs', 'bluetooth/other': 'Autres',
};

// The rules of a side, the policy or the person, for every islet and for the
// islet id, whose own come first; none when id is empty.
export interface Sides { given: DeviceRule[][]; mine: DeviceRule[][] }
export const sidesOf = (state: State, id: string): Sides => ({
  given: [...id ? [state.isletPolicies?.[id]?.devices ?? []] : [], state.devicePolicy ?? []],
  mine: [...id ? [state.environmentRules?.[id] ?? []] : [], state.stationRules ?? []],
});

// Whether a side lets in a type: its nearest rule, or yes without any.
const kindAllowed = (places: DeviceRule[][], kind: DeviceRule) => places.map(rules => sameRule(rules, kind)).find(Boolean)?.allowed ?? true;

// The types of a bus, each on unless a rule blocks it. The policy blocks for
// everyone, greyed; the lock of the administrator is beside each.
function KindChecks({state, id, bus, busy, run}: {state: State; id: string; bus: Bus; busy: boolean; run: Run}) {
  const {given, mine} = sidesOf(state, id);
  // Phones and computers in Bluetooth are the computer's, never an islet's.
  const kinds = state.hardenedKinds.filter(k => k.startsWith(`${bus}/`) && k !== 'usb/camera' && !(id && (k === 'bluetooth/phone' || k === 'bluetooth/computer')));
  return <div className="grid gap-1">
    {kinds.map(k => {
      const kind = {bus, kind: k.slice(bus.length + 1) as DeviceRule['kind']};
      const blocked = !kindAllowed(given, {...kind, allowed: true});
      const field = `kind-${id}-${bus}-${kind.kind}`;
      // A rule is kept only where it says other than the general ones.
      const set = (places: DeviceRule[][], change: typeof SetRule) => (allowed: boolean) =>
        void run(() => change(id, {...kind, allowed}, allowed !== kindAllowed(places.slice(1), {...kind, allowed})));
      return <div key={k} className="flex min-h-8 items-center gap-2">
        <Checkbox id={field} checked={!blocked && kindAllowed(mine, {...kind, allowed: true})} disabled={busy || blocked}
          onCheckedChange={on => set(mine, SetRule)(on === true)}/>
        <Label htmlFor={field} className={blocked ? 'text-muted-foreground' : undefined}>{kindLabels[k] ?? k}{blocked && ` · bloqué ${setBy(state, ruleKeys(state, id, given, {...kind, allowed: false}))}`}</Label>
        <DeviceKindLock state={state} id={id} what={`« ${kindLabels[k] ?? k} »`} blocked={blocked} busy={busy} set={set(given, SetPolicyRule)}/>
      </div>;
    })}
  </div>;
}

const SetRule = (id: string, rule: DeviceRule, on: boolean) => api().SetDeviceRule(id, rule, on);
const SetPolicyRule = (id: string, rule: DeviceRule, on: boolean) => api().SetPolicyDeviceRule(id, rule, on);

// The document that gives a rule of the policy: the entry of the islet, or
// the rules of every islet.
const ruleKeys = (state: State, id: string, given: DeviceRule[][], rule: DeviceRule): SettingKey => id && sameRule(given[0], rule) ? 'islets' : 'deviceRules';

// The rules for a device or a model, those of the policy then the person's,
// in one list: each lets in or blocks. In the administrator mode, what is
// added goes to the policy, for everyone; the policy alone lets in a device
// this computer does not recognise, offered there only.
function RuleList({state, id, busy, run}: {state: State; id: string; busy: boolean; run: Run}) {
  const [typing, setTyping] = useState(false);
  const {given, mine} = sidesOf(state, id);
  const key: SettingKey = id ? 'islets' : 'deviceRules';
  const admin = (id ? isletRules(state, id) : settingRules(state)) && mdmLock(state, key) !== 'all';
  const own = admin ? given[0] : mine[0];
  const change = admin ? SetPolicyRule : SetRule;
  const lines = [...given[0].map(rule => ({rule, policy: true})), ...mine[0].map(rule => ({rule, policy: false}))].filter(l => l.rule.identity);
  // Only devices that can go to an islet are worth a rule.
  const candidates = state.devices.filter(d => d.identity && d.kind !== 'camera' && !sameRule(own, ruleOf(d, true))
    && (d.allowed.length > 0 || d.hardened || !!d.attached || admin && d.kind === 'unknown'));
  return <div className="grid gap-2">
    <div className="grid gap-1">
      <Label>Périphériques précis</Label>
      <p className="text-sm text-muted-foreground">Ces choix passent avant ceux par type.{admin && ' Ce que vous ajoutez maintenant vaut pour tout le monde.'}</p>
    </div>
    {lines.length > 0 && <ItemGroup className="gap-2">
      {lines.map(({rule: r, policy}) => {
        const Icon = r.bus === 'usb' ? Usb : Bluetooth;
        const {name, announced} = ruleNames(r);
        const said = announced ? `${name} (nom annoncé : ${announced})` : name;
        const fixed = policy && !admin;
        const put = policy ? SetPolicyRule : SetRule;
        return <Item key={`${policy}-${r.bus}-${r.identity}`} variant="outline" size="sm">
          <ItemMedia className="[&_svg]:size-4"><Icon/></ItemMedia>
          <ItemContent>
            <ItemTitle>{name}</ItemTitle>
            <Announced name={announced} prominent={r.bus === 'bluetooth'}/>
            <ItemDescription>{r.identity!.endsWith(':') ? 'Tous les périphériques de ce modèle' : r.identity}{policy && ` · réglé ${setBy(state, key)}`}</ItemDescription>
          </ItemContent>
          <ItemActions>
            {fixed ? <span className="text-sm text-muted-foreground">{r.allowed ? 'Autorisé' : 'Bloqué'}</span> : <>
              <Segments size="sm" value={r.allowed ? 'yes' : 'no'} disabled={busy} aria-label={`Règle pour ${said}`}
                onValueChange={v => { if (v) void run(() => put(id, {...r, allowed: v === 'yes'}, true)); }}>
                <Segment value="yes">Autorisé</Segment>
                <Segment value="no">Bloqué</Segment>
              </Segments>
              <Hint label="Retirer de la liste">
                <Button variant="ghost" size="icon-sm" aria-label={`Retirer ${said}`} disabled={busy} onClick={() => void run(() => put(id, r, false))}><X/></Button>
              </Hint>
            </>}
          </ItemActions>
        </Item>;
      })}
    </ItemGroup>}
    {/* The key changes after each addition, so that the choice empties. */}
    <div className="flex flex-wrap gap-2">
      <Select key={lines.length} disabled={busy || candidates.length === 0} onValueChange={identity => {
        const d = candidates.find(c => c.identity === identity);
        // The other of what it is now, changed on its line.
        if (d) void run(() => change(id, ruleOf(d, id ? !d.allowed.includes(id) : d.allowed.length === 0), true));
      }}>
        <SelectTrigger className="w-full sm:w-72"><SelectValue placeholder={candidates.length ? 'Ajouter un périphérique' : 'Aucun autre périphérique connu'}/></SelectTrigger>
        <SelectContent>{candidates.map(d => <SelectItem key={d.identity} value={d.identity}><span>{d.name}<Announced name={d.announced} prominent={d.bus === 'bluetooth'}/></span></SelectItem>)}</SelectContent>
      </Select>
      <Button variant="ghost" size="sm" disabled={busy} onClick={() => setTyping(true)}>Saisir…</Button>
    </div>
    {typing && <DeviceRuleDialog onAdd={rule => { setTyping(false); void run(() => change(id, rule, true)); }} onClose={() => setTyping(false)}/>}
  </div>;
}

// A device typed by hand, plugged in or not: in USB its maker and its
// product, as the box or the maker's site give them, and its serial number
// for this one only; in Bluetooth its address.
const hex4 = /^[0-9a-f]{4}$/;
const address = /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/;
function DeviceRuleDialog({onAdd, onClose}: {onAdd(rule: DeviceRule): void; onClose(): void}) {
  const [allowed, setAllowed] = useState(true);
  const [bus, setBus] = useState<Bus>('usb');
  const [vendor, setVendor] = useState('');
  const [product, setProduct] = useState('');
  const [serial, setSerial] = useState('');
  const [mac, setMac] = useState('');
  const [name, setName] = useState('');
  const v = vendor.trim().toLowerCase(), p = product.trim().toLowerCase(), m = mac.trim().toUpperCase().replace(/-/g, ':');
  // The serial number as the agent names devices: printable, short.
  const s = serial.trim();
  const serialOK = s.length <= 64 && !/[\u0000-\u001f\u007f]/.test(s);
  const identity = bus === 'usb' ? (hex4.test(v) && hex4.test(p) && serialOK ? `usb:${v}:${p}:${s}` : '') : address.test(m) ? `bluetooth:${m}` : '';
  const label = name.trim() || (bus === 'usb' ? `${v}:${p}` : m);
  return <Dialog open onOpenChange={open => { if (!open) onClose(); }}>
    <DialogContent>
      <form className="grid gap-4" onSubmit={event => { event.preventDefault(); if (identity) onAdd({bus, identity, name: label.slice(0, 128), allowed}); }}>
        <DialogHeader>
          <DialogTitle>Saisir un périphérique</DialogTitle>
          <DialogDescription>Branché ou non.</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <Segments value={allowed ? 'yes' : 'no'} onValueChange={v => { if (v) setAllowed(v === 'yes'); }} className="w-full" aria-label="Règle">
            <Segment value="yes" className="flex-1">Autorisé</Segment>
            <Segment value="no" className="flex-1">Bloqué</Segment>
          </Segments>
          <Segments value={bus} onValueChange={b => { if (b) setBus(b as Bus); }} className="w-full" aria-label="Type de connexion">
            <Segment value="usb" className="flex-1">USB</Segment>
            <Segment value="bluetooth" className="flex-1">Bluetooth</Segment>
          </Segments>
          {bus === 'usb' ? <>
            <div className="grid grid-cols-2 gap-3">
              <div className="grid gap-1.5">
                <Label htmlFor="device-vendor">Fabricant</Label>
                <Input id="device-vendor" autoFocus placeholder="1050" maxLength={4} spellCheck={false} value={vendor} onChange={e => setVendor(e.target.value)}/>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="device-product">Produit</Label>
                <Input id="device-product" placeholder="0407" maxLength={4} spellCheck={false} value={product} onChange={e => setProduct(e.target.value)}/>
              </div>
            </div>
            <p className="-mt-1 text-xs text-muted-foreground">Deux codes de 4 caractères, sur le site du fabricant ou donnés par qui gère cet ordinateur.</p>
            <div className="grid gap-1.5">
              <Label htmlFor="device-serial">Numéro de série</Label>
              <Input id="device-serial" maxLength={64} spellCheck={false} value={serial} onChange={e => setSerial(e.target.value)}/>
              <p className="text-xs text-muted-foreground">Vide, la règle vaut pour tous les périphériques de ce modèle.</p>
            </div>
          </> : <div className="grid gap-1.5">
            <Label htmlFor="device-address">Adresse</Label>
            <Input id="device-address" autoFocus placeholder="AA:BB:CC:DD:EE:FF" maxLength={17} spellCheck={false} value={mac} onChange={e => setMac(e.target.value)}/>
          </div>}
          <div className="grid gap-1.5">
            <Label htmlFor="device-name">Nom</Label>
            <Input id="device-name" maxLength={128} placeholder="Pour s’y retrouver" value={name} onChange={e => setName(e.target.value)}/>
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={onClose}>Annuler</Button>
          <Button type="submit" disabled={!identity}>Ajouter</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}

// The rules of the devices of every islet (id empty) or of one: by type, on
// the buses it receives, then by device.
export function DeviceRules({state, id = '', usb = true, bluetooth = true, busy, run}: {state: State; id?: string; usb?: boolean; bluetooth?: boolean; busy: boolean; run: Run}) {
  return <div className="grid w-full gap-6">
    {(usb || bluetooth) && <div className="grid gap-6 sm:grid-cols-2">
      {usb && <div className="grid content-start gap-2"><Label>USB</Label><KindChecks state={state} id={id} bus="usb" busy={busy} run={run}/></div>}
      {bluetooth && <div className="grid content-start gap-2"><Label>Bluetooth</Label><KindChecks state={state} id={id} bus="bluetooth" busy={busy} run={run}/></div>}
    </div>}
    <RuleList state={state} id={id} busy={busy} run={run}/>
  </div>;
}
