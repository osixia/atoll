import { Announced } from '@/components/announced';
import { useState, type ReactNode } from 'react';
import { Bluetooth, Usb, X } from 'lucide-react';
import type { Bus, DeviceRef, DeviceRules, Peripheral } from '@/bridge';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Hint } from '@/components/hint';
import { refNames, refOf } from '@/lib/device-types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';

// The kinds the rules can turn off, by KindKey.
const kindLabels: Record<string, string> = {
  'usb/storage': 'Stockage (clés, disques)', 'usb/smartcard': 'Lecteurs de carte à puce', 'usb/printer': 'Imprimantes',
  'usb/other': 'Autres (clés de sécurité…)', 'bluetooth/phone': 'Téléphones', 'bluetooth/computer': 'Ordinateurs', 'bluetooth/other': 'Autres',
};

const busIcon = (bus: Bus) => bus === 'usb' ? Usb : Bluetooth;

// Rules without null lists, as Go sends empty ones.
export const rulesOf = (r?: DeviceRules) => ({off: r?.off ?? [], allow: r?.allow ?? [], deny: r?.deny ?? []});

// The kinds of a bus, each on unless the rules turn it off. A kind the
// station turns off stays off here.
export function KindChecks({bus, kinds, rules, closed = [], locked = false, busy, change}: {
  bus: Bus; kinds: string[]; rules: DeviceRules; closed?: string[]; locked?: boolean; busy: boolean; change(rules: DeviceRules): void;
}) {
  const r = rulesOf(rules);
  return <div className="grid gap-2">
    {kinds.filter(k => k.startsWith(`${bus}/`) && k !== 'usb/camera').map(k => {
      const shut = closed.includes(k);
      const id = `kind-${k.replace('/', '-')}-${closed.length}`;
      return <div key={k} className="flex items-center gap-2">
        <Checkbox id={id} checked={!shut && !r.off.includes(k)} disabled={busy || shut || locked}
          onCheckedChange={on => change({...r, off: on === true ? r.off.filter(o => o !== k) : [...r.off, k]})}/>
        <Label htmlFor={id} className={shut ? 'text-muted-foreground' : undefined}>{kindLabels[k] ?? k}{shut && ' · désactivé sur cet ordinateur'}</Label>
      </div>;
    })}
  </div>;
}

// A white or black list of devices: devices already seen are added from the
// devices of the host, by their identity.
// Locked by the policy, it is shown greyed; a device not plugged in is
// typed by hand (DeviceRefDialog).
function DeviceList({title, description, refs, devices, lock, locked = false, busy, change}: {
  title: string; description: string; refs: DeviceRef[]; devices: Peripheral[]; lock?: ReactNode; locked?: boolean; busy: boolean; change(refs: DeviceRef[]): void;
}) {
  const [typing, setTyping] = useState(false);
  const candidates = devices.filter(d => d.identity && !refs.some(r => r.identity === d.identity));
  const add = (ref: DeviceRef) => { if (!refs.some(r => r.bus === ref.bus && r.identity === ref.identity)) change([...refs, ref]); };
  return <div className="grid gap-2">
    <div className="grid gap-1">
      <div className="flex min-h-8 items-center gap-1"><Label>{title}</Label>{lock}</div>
      <p className="text-sm text-muted-foreground">{description}</p>
    </div>
    {refs.length > 0 && <ItemGroup className="gap-2">
      {refs.map(r => {
        const Icon = busIcon(r.bus);
        const {name, announced} = refNames(r);
        return <Item key={`${r.bus}-${r.identity}`} variant="outline" size="sm">
          <ItemMedia className="[&_svg]:size-4"><Icon/></ItemMedia>
          <ItemContent>
            <ItemTitle>{name}</ItemTitle>
            <Announced name={announced} prominent={r.bus === 'bluetooth'}/>
            <ItemDescription>{r.identity.endsWith(':') ? 'Tous les périphériques de ce modèle' : r.identity}</ItemDescription>
          </ItemContent>
          <ItemActions>
            <Hint label="Retirer de la liste">
              <Button variant="ghost" size="icon-sm" aria-label={`Retirer ${announced ? `${name} (se présente comme : ${announced})` : name}`} disabled={busy}
                onClick={() => change(refs.filter(o => o !== r))} className={locked ? 'invisible' : undefined}><X/></Button>
            </Hint>
          </ItemActions>
        </Item>;
      })}
    </ItemGroup>}
    {/* The key changes after each addition, so that the choice empties. */}
    {!locked && <div className="flex flex-wrap gap-2">
      <Select key={refs.length} disabled={busy || candidates.length === 0} onValueChange={identity => {
        const d = candidates.find(c => c.identity === identity);
        if (d) add(refOf(d));
      }}>
        <SelectTrigger className="w-full sm:w-72"><SelectValue placeholder={candidates.length ? 'Ajouter un périphérique' : 'Aucun autre périphérique connu'}/></SelectTrigger>
        <SelectContent>{candidates.map(d => <SelectItem key={d.identity} value={d.identity}><span>{d.name}<Announced name={d.announced} prominent={d.bus === 'bluetooth'}/></span></SelectItem>)}</SelectContent>
      </Select>
      <Button variant="ghost" size="sm" disabled={busy} onClick={() => setTyping(true)}>Saisir…</Button>
    </div>}
    {typing && <DeviceRefDialog title={title} onAdd={ref => { add(ref); setTyping(false); }} onClose={() => setTyping(false)}/>}
  </div>;
}

// A device typed by hand, plugged in or not: in USB its maker and its
// product, as the box or the maker's site give them, and its serial number
// for this one only; in Bluetooth its address.
const hex4 = /^[0-9a-f]{4}$/;
const address = /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/;
function DeviceRefDialog({title, onAdd, onClose}: {title: string; onAdd(ref: DeviceRef): void; onClose(): void}) {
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
      <form className="grid gap-4" onSubmit={event => { event.preventDefault(); if (identity) onAdd({bus, identity, name: label.slice(0, 128)}); }}>
        <DialogHeader>
          <DialogTitle>Saisir un périphérique</DialogTitle>
          <DialogDescription>{`Pour « ${title} », branché ou non.`}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <ToggleGroup type="single" variant="outline" value={bus} onValueChange={b => { if (b) setBus(b as Bus); }} className="w-full" aria-label="Type de connexion">
            <ToggleGroupItem value="usb" className="flex-1">USB</ToggleGroupItem>
            <ToggleGroupItem value="bluetooth" className="flex-1">Bluetooth</ToggleGroupItem>
          </ToggleGroup>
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

// The white and black lists of a set of rules. For every islet at once (the
// devices page), the black list is also the switch of each device, there
// while it is plugged in; the list keeps those unplugged in view. locks,
// the locks of the administrator beside their titles; locked, a list the
// policy imposes, greyed.
export function DeviceLists({rules, devices, busy, change, locks, locked = {}}: {
  rules: DeviceRules; devices: Peripheral[]; busy: boolean; change(rules: DeviceRules): void;
  locks?: {allow?: ReactNode; deny?: ReactNode}; locked?: {allow?: boolean; deny?: boolean};
}) {
  const r = rulesOf(rules);
  // Only devices that can go to an environment are worth a list.
  const known = devices.filter(d => d.kind !== 'camera' && (d.allowed.length > 0 || d.hardened || !!d.attached));
  return <div className="grid gap-6">
    <DeviceList title="Seulement ces périphériques" busy={busy} refs={r.allow} devices={known} lock={locks?.allow} locked={locked.allow}
      description="S’il y en a en USB ou en Bluetooth, seuls ceux-là y sont acceptés."
      change={allow => change({...r, allow})}/>
    <DeviceList title="Jamais ces périphériques" busy={busy} refs={r.deny} devices={known} lock={locks?.deny} locked={locked.deny}
      description="Ces périphériques ne sont jamais acceptés, branchés ou non."
      change={deny => change({...r, deny})}/>
  </div>;
}
