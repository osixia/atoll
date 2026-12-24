import { useEffect, useId, useState, type FormEvent, type ReactNode } from 'react';
import { toast } from 'sonner';
import { ChevronRight, CircleAlert, DoorOpen, Globe, Info, Keyboard, Monitor, Network, Plus, Settings, Trash2, TriangleAlert, Usb, UserRound, type LucideIcon } from 'lucide-react';
import { api, errorField, hostEnvironment, type ComputerNetwork, type IKEAlgorithms, type PlaceConfig, type PlaceInput, type State, type Tunnel, type TunnelUse, type USBFile, type VPNConfig, type VPNInput } from '@/bridge';
import { setBy } from '@/lib/organization';
import { useReserved } from '@/components/admin';
import { toneText, TunnelItem, TunnelShield, tunnelStatus, type Tone } from '@/components/network-control';
import { EnvironmentLabel } from '@/components/environment-label';
import { Dialog, DialogChoiceMedia, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/dialog';
import { Hint } from '@/components/hint';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { Input } from '@/components/ui/input';
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item';
import { settingRules } from '@/components/admin-rules';
import { PasswordInput } from '@/components/password-input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { cn } from '@/lib/utils';
import { USBFileChooser } from '@/components/usb-file-chooser';
import { UsbKeyButtons } from '@/components/usb-keys';
import { Spinner } from '@/components/ui/spinner';
import { SettingsGroup, SettingsLabel, SettingsRow, SettingsSection } from '@/components/settings-group';

type Run = (action: () => Promise<void>) => Promise<void>;
const words = (text: string) => text.split(/[,\s]+/).filter(Boolean);
// The whole Internet, as a destination.
const everything = '0.0.0.0/0';

// The islets, and the computer behind the firewall VM, that may reach a
// private network or a connection, by identifier. With its own private
// network, the computer uses no other one (ARCHITECTURE.md 9, « Réseau
// privé de l’ordinateur »).
function users(state: State): {id: string; name: string; color: string; icon?: string; host?: boolean}[] {
  const islets = state.environments.map(e => ({id: e.id, name: e.name, color: e.color, icon: e.icon}));
  return state.vpn?.hostNetwork && !state.vpn.computer ? [...islets, {id: hostEnvironment, name: 'Cet ordinateur', color: '', host: true}] : islets;
}


// The private networks (ARCHITECTURE.md 9, « Réseaux privés et accès à
// distance »), one row each, with the remote connection that leads there:
// the person sees one thing per addition. The islets are given a private
// network, osixia-atoll-agent choosing its path, remote or on site. A connection
// that leads to none, which only a policy would make, is a row of its own.
export function VPNManagement({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const vpn = state.vpn;
  if (!vpn) return null;
  if (!vpn.available) return <SettingsGroup><SettingsRow description={vpn.error || 'La gestion des réseaux privés n’est pas disponible sur cet ordinateur.'}/></SettingsGroup>;
  const places = vpn.places ?? [];
  const alone = (vpn.configs ?? []).filter(c => !c.place);
  if (!places.length && !alone.length) return null;
  // Adding one is beside the title of the section (AddNetwork), and the
  // policy that fixes them in its description.
  return <SettingsGroup>
    {places.map(place => <NetworkRow key={place.id} place={place} config={(vpn.configs ?? []).find(c => c.place === place.id)} state={state} busy={busy} run={run}/>)}
    {alone.map(config => <NetworkRow key={config.id} config={config} state={state} busy={busy} run={run}/>)}
  </SettingsGroup>;
}

// A private network or a connection, folded under its name: its shield and
// its state; open, who reaches it. Its settings and its removal sit before
// the arrow.
function Row({name, tunnel, status, actions, children}: {name: string; tunnel?: Tunnel; status: {label: string; tone?: Tone}; actions: ReactNode; children: ReactNode}) {
  const [open, setOpen] = useState(false);
  const shield = tunnel && tunnelStatus(tunnel);
  // A row of the group of the section, its shield in violet while it works,
  // as the network joined on the Wi-Fi; a hairline above it, but the first.
  const works = shield?.shield === 'on' || shield?.shield === 'verified';
  return <Collapsible open={open} onOpenChange={setOpen} className="relative not-first:before:absolute not-first:before:top-0 not-first:before:right-0 not-first:before:left-4 not-first:before:h-px not-first:before:bg-border">
    <div className="flex min-h-13 items-center gap-1 pr-3">
      <CollapsibleTrigger asChild>
        <Button variant="ghost" className="h-auto min-w-0 flex-1 justify-start gap-3.5 rounded-none px-4 py-2.5 text-left font-normal" aria-label={`${name}, ${status.label}`}>
          <TunnelShield state={shield?.shield ?? 'off'} tint={works} className="size-5 shrink-0"/>
          <span className="grid min-w-0">
            <span className="truncate font-medium">{name}</span>
            {/* A problem of this network, in its own row and colour: orange
                when its page does not answer, red when it fails. */}
            <span className={cn('text-sm whitespace-normal', status.tone === 'alert' ? toneText('alert') : status.tone === 'warning' ? 'text-warning' : 'text-muted-foreground')}>{status.label}</span>
          </span>
        </Button>
      </CollapsibleTrigger>
      {actions}
      <CollapsibleTrigger asChild>
        <Button variant="ghost" size="icon-sm" aria-label={open ? `Replier ${name}` : `Déplier ${name}`}>
          <ChevronRight className={cn('transition-transform', open && 'rotate-90')}/>
        </Button>
      </CollapsibleTrigger>
    </div>
    <CollapsibleContent className="grid gap-4 pr-4 pb-4 pl-[3.125rem]">{children}</CollapsibleContent>
  </Collapsible>;
}


// In the administrator mode, a private network reached from afar goes into
// the policy, always imposed, or comes back to this computer, its key, its
// addresses and its uses kept: nothing to enrol again (ACTION_ADOPT_NETWORK,
// ACTION_RELEASE_NETWORK). No question: nothing is lost either way.
function InPolicy({place, busy, run}: {place: PlaceConfig; busy: boolean; run: Run}) {
  const id = useId();
  return <SettingsGroup>
    <SettingsRow title="Inclure dans les réglages de l’organisation" htmlFor={id} whole
      description="Les ordinateurs de l’organisation s’y connecteront, chacun avec sa propre clé.">
      <Switch id={id} checked={!!place.policy} disabled={busy}
        onCheckedChange={on => void run(() => on ? api().AdoptPrivateNetwork(place.id) : api().ReleasePrivateNetwork(place.id))}/>
    </SettingsRow>
  </SettingsGroup>;
}

// Whether the private network of the computer own is the one of config: the
// same server, of the same type.
const ownNetwork = (own: ComputerNetwork, config: VPNConfig) => own.endpoint === config.endpoint
  && (config.ikev2 ? own.certificate?.serverId === config.ikev2.serverId : !own.certificate && own.peerKey === config.peerKey);

// What the private network of the computer waits for before it connects.
export const computerWaits = ({certificate, addresses}: ComputerNetwork): '' | 'address' | 'certificate' | 'renewal' =>
  !certificate ? (addresses.length ? '' : 'address') : !certificate.until ? 'certificate' : certificate.until * 1000 <= Date.now() ? 'renewal' : '';

// « Utiliser aussi pour cet ordinateur » (ARCHITECTURE.md 9, « Réseau privé
// de l’ordinateur »): the computer gets its own connection to the server
// of this network, with its own key, never that nor the account of the
// person, made by osixia-atoll-agent (ComputerEnrol). Changed in the
// administrator mode alone; given by the organisation, shown locked. Only
// behind the firewall VM, where the computer goes out by its tunnels.
function ForComputer({id, config, state, busy, run}: {id: string; config: VPNConfig; state: State; busy: boolean; run: Run}) {
  const switchId = useId();
  const reserved = useReserved(state);
  const vpn = state.vpn;
  const own = vpn?.computer;
  const here = !!own && ownNetwork(own, config);
  if (!vpn?.hostNetwork || !here && !settingRules(state)) return null;
  const locked = !!state.locked?.computerVpn;
  return <div className="grid gap-3">
    {reserved.dialog}
    <SettingsGroup>
      <SettingsRow title="Utiliser aussi pour cet ordinateur" htmlFor={switchId} whole
        description={locked ? `Fixé ${setBy(state, 'computerVpn')}.`
          : `Cet ordinateur ne sortira que par ce réseau, ses mises à jour comprises, avec ${config.ikev2 ? 'son propre certificat' : 'sa propre clé'}.`}>
        <Switch id={switchId} checked={here} disabled={busy || !settingRules(state) || locked}
          onCheckedChange={on => reserved.guard(() => void run(() => api().UseForComputer(id, on)))}/>
      </SettingsRow>
    </SettingsGroup>
    {here && <ComputerEnrol own={own} state={state} busy={busy} run={run}/>}
  </div>;
}

// The enrolment of the computer on the server of its own private network,
// in the administrator mode: its public key given and its address in the
// tunnel back; or, of IPsec/IKEv2, its request on a key and its certificate
// back, whose end is told as for a network of the organisation.
function ComputerEnrol({own, state, busy, run}: {own: ComputerNetwork; state: State; busy: boolean; run: Run}) {
  const addressId = useId();
  const reserved = useReserved(state);
  const [address, setAddress] = useState('');
  const [file, setFile] = useState<USBFile | null>(null);
  const [renew, setRenew] = useState(false);
  const {certificate} = own;
  const waits = computerWaits(own);
  const shown = settingRules(state), locked = !!state.locked?.computerVpn;
  const disabled = busy || !shown || locked;
  const save = () => reserved.guard(() => void run(async () => { await api().SetComputerVPNAddress(address); setAddress(''); }));
  const enrol = () => reserved.guard(() => void run(async () => { await api().EnrolComputerVPN(file!); setFile(null); setRenew(false); }));
  // Changed too where the organisation imposes the network: its settings stay.
  const change = shown && <ChangeKey own={own} state={state} busy={busy} run={run}/>;
  if (!certificate) return waits || shown ? <div className="grid gap-3">
    {reserved.dialog}
    <p className="text-sm">{!waits ? 'La clé de cet ordinateur, à enregistrer sur le serveur de ce réseau :'
      : locked ? 'Pour que cet ordinateur s’y connecte, donnez sa clé à votre organisation, qui lui donnera son adresse. D’ici là, cet ordinateur n’a plus Internet.'
      : 'Pour que cet ordinateur s’y connecte, donnez sa clé à l’administrateur du serveur, puis saisissez l’adresse qu’il vous indique. D’ici là, cet ordinateur n’a plus Internet.'}</p>
    {own.publicKey && <code className="w-fit rounded-md bg-muted px-2 py-1 font-mono text-xs break-all select-all">{own.publicKey}</code>}
    {waits && !disabled && <form className="flex flex-wrap items-end gap-2" onSubmit={e => { e.preventDefault(); save(); }}>
      <div className="grid gap-1"><Label htmlFor={addressId}>Adresse de cet ordinateur</Label>
        <Input id={addressId} className="w-48" placeholder="10.8.0.12/32" value={address} disabled={busy} onChange={e => setAddress(e.target.value)}/></div>
      <Button type="submit" disabled={busy || !address.trim()}>Enregistrer</Button>
    </form>}
    {change}
  </div> : null;
  const asking = !!waits || renew;
  return <div className="grid gap-3">
    {reserved.dialog}
    <CertificateEnd until={certificate.until} state={state} lost="cet ordinateur n’a plus Internet" losing="cet ordinateur n’aura plus Internet après"/>
    <FixedAlgorithms algorithms={certificate.algorithms} by={setBy(state, 'computerVpn')}/>
    {!asking && <CertificateHeld until={certificate.until} busy={busy || !shown} onRenew={() => setRenew(true)}/>}
    {waits === 'certificate' && <p className="text-sm">{locked
      ? 'Pour que cet ordinateur s’y connecte, donnez sa demande à votre organisation, puis choisissez le certificat qu’elle vous rend. D’ici là, cet ordinateur n’a plus Internet.'
      : 'Pour que cet ordinateur s’y connecte, donnez sa demande à l’administrateur du serveur, puis choisissez le certificat qu’il vous rend. D’ici là, cet ordinateur n’a plus Internet.'}</p>}
    {asking && !certificate.request && <p className="text-sm">La demande de cet ordinateur n’est pas encore prête. Si elle n’apparaît pas dans une minute, redémarrez-le.</p>}
    {asking && certificate.request && <>
      <code className="max-h-32 w-fit max-w-full overflow-auto rounded-md bg-muted px-2 py-1 font-mono text-xs whitespace-pre select-all" aria-label="Demande de cet ordinateur">{certificate.request}</code>
      {shown && <RequestToKey write={device => api().SaveComputerVPNRequest(device)} state={state} busy={busy} run={run} guard={reserved.guard}/>}
      {shown && <>
        <CertificateFile file={file} state={state} busy={busy} run={run} onChange={setFile}/>
        <div className="flex gap-2">
          <Button disabled={busy || !file} onClick={enrol}>Enregistrer</Button>
          {renew && <Button variant="ghost" disabled={busy} onClick={() => { setRenew(false); setFile(null); }}>Annuler</Button>}
        </div>
      </>}
    </>}
    {change}
  </div>;
}

// The algorithms a private network given to the person or to the computer
// keeps to, and who fixed them: seen, not changed here.
function FixedAlgorithms({algorithms, by}: {algorithms?: IKEAlgorithms; by: string}) {
  const parts = [['connexion', algorithms?.ike], ['données', algorithms?.esp], ['signatures du serveur', algorithms?.signatures]] as const;
  const given = parts.filter(([, list]) => list?.length);
  if (!given.length) return null;
  return <p className="text-sm break-words text-muted-foreground">Algorithmes de chiffrement fixés {by} : {given.map(([name, list]) => `${name} ${list!.join(', ')}`).join(' ; ')}.</p>;
}

// « Changer la clé » of the computer for its own private network, in the
// administrator mode, as when it may have been copied: asked first, the
// computer having no Internet until its server knows the new one.
function ChangeKey({own, state, busy, run}: {own: ComputerNetwork; state: State; busy: boolean; run: Run}) {
  const [asking, setAsking] = useState(false);
  const reserved = useReserved(state);
  const change = () => { setAsking(false); reserved.guard(() => void run(() => api().ChangeComputerVPNKey())); };
  return <>
    {reserved.dialog}
    <Button variant="outline" size="sm" className="w-fit" disabled={busy} onClick={() => reserved.guard(() => setAsking(true))}>Changer la clé</Button>
    <Dialog open={asking} onOpenChange={setAsking}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Changer la clé de cet ordinateur ?</DialogTitle>
          <DialogDescription>{own.certificate
            ? 'Cet ordinateur n’aura plus Internet, mises à jour comprises, tant qu’il n’aura pas reçu un nouveau certificat. Vous donnerez sa nouvelle demande à l’administrateur du serveur, puis choisirez ici le certificat qu’il vous rend.'
            : `Cet ordinateur n’aura plus Internet, mises à jour comprises, tant que sa nouvelle clé ne sera pas enregistrée sur le serveur de ${own.name}.`}</DialogDescription>
        </DialogHeader>
        <p className="text-sm">{own.certificate
          ? 'Faites aussi annuler l’ancien certificat : d’ici là, quelqu’un qui aurait copié l’ancienne clé peut encore s’en servir.'
          : 'Retirez aussi l’ancienne clé de ce serveur : d’ici là, quelqu’un qui l’aurait copiée peut encore s’en servir.'}</p>
        <DialogFooter>
          <Button variant="ghost" onClick={() => setAsking(false)}>Annuler</Button>
          <Button variant="destructive" disabled={busy} onClick={change}>Changer la clé</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}

// A private network with its remote connection, or a connection alone: its
// path, then who reaches it. Without path, it is given to nobody: nothing
// would carry it.
function NetworkRow({place, config, state, busy, run}: {place?: PlaceConfig; config?: VPNConfig; state: State; busy: boolean; run: Run}) {
  const name = place?.name ?? config!.name;
  const tunnel = state.tunnels.find(t => t.id === (place?.id ?? config!.id));
  const uses = (place ?? config)!.uses ?? [];
  const base = tunnel ? tunnelStatus(tunnel) : {label: 'Pas encore de chemin', tone: 'muted' as Tone};
  // Who uses it, after its state, while folded.
  const who = tunnel ? usesSummary(uses, state) : '';
  const status = {...base, label: who ? `${base.label} · ${who}` : base.label};
  return <Row name={name} tunnel={tunnel} status={status}
    actions={<>
      {/* One of the policy changes in the administrator mode alone, there
          (osixia-atoll-agent, ACTION_SAVE), and goes out of it before it goes. */}
      {(state.vpn?.canManage && !place?.policy || settingRules(state) && !!place?.policy) && <NetworkEditor place={place} config={config} state={state} busy={busy} run={run}/>}
      {state.vpn?.canManage && !place?.policy && <DeleteNetwork place={place} config={config} state={state} busy={busy} run={run}/>}
    </>}>
    {place?.policy && <OrgNetwork place={place} state={state} busy={busy} run={run}/>}
    {place?.policy && <FixedAlgorithms algorithms={config?.ikev2?.algorithms} by={setBy(state, 'vpns')}/>}
    {place && (config || place.policy) && settingRules(state) && <InPolicy place={place} busy={busy} run={run}/>}
    {config && <ForComputer id={place?.id ?? config.id} config={config} state={state} busy={busy} run={run}/>}
    <p className="text-sm text-muted-foreground">{place?.policy ? '' : !place ? 'À distance, sans réseau privé.'
      : config && place.onSite ? 'À distance, et en direct sur place.'
      : config ? 'À distance.'
      : place.onSite ? 'Sur place seulement (sans VPN).'
      : 'Sans chemin : activez l’accès sur place pour le donner à des îlots.'}</p>
    {tunnel && <ConnectionUsers id={place?.id ?? config!.id} name={name} uses={uses} all={(place ?? config)!.allowedIPs.includes(everything)} state={state} busy={busy} run={run}/>}
  </Row>;
}

type Usage = 'none' | 'choice' | 'required';

// The three uses, as for the islet of a USB device: never there, turned on
// or off in the page of the islet, or always on there.
const usages: [Usage, string][] = [['none', 'Non'], ['choice', 'Au choix'], ['required', 'Toujours']];
const usageHelp = '« Au choix » : l’îlot l’active ou le coupe depuis sa page ou le Centre de contrôle. « Toujours » : il passe toujours par ce réseau et ne peut pas le couper.';

// The use of a private network by an islet, or by the computer: one row,
// its name and three choices, in the page Réseau as when adding a network.
function UsageRow({user, network, usage, disabled, description, onChoose}: {
  user: User; network: string; usage: Usage; disabled: boolean; description?: ReactNode; onChoose(usage: Usage): void;
}) {
  return <SettingsRow title={<UserName user={user}/>} description={description}>
    <ToggleGroup type="single" variant="outline" size="sm" value={usage} disabled={disabled} aria-label={`${network} pour ${user.name}`}
      onValueChange={next => { if (next) onChoose(next as Usage); }}>
      {usages.map(([key, label]) => <ToggleGroupItem key={key} value={key}>{label}</ToggleGroupItem>)}
    </ToggleGroup>
  </SettingsRow>;
}

// The computer apart, above the islets, with what
// sets it apart: its own traffic, not that of the islets.
const hostNote = 'Pour l’ordinateur lui-même, pas pour vos îlots.';
function UsageGroups({state, row}: {state: State; row(user: User, note?: string): ReactNode}) {
  const all = users(state);
  const host = all.find(u => u.host);
  return <>
    {host && <SettingsGroup>{row(host, hostNote)}</SettingsGroup>}
    <SettingsGroup>{all.filter(u => !u.host).map(u => row(u))}</SettingsGroup>
  </>;
}

// Who reaches a private network or a connection, and how: a row for each
// islet, and for the computer behind the firewall VM, with « Non », « Au
// choix » or « Toujours ». « Toujours » on a network that carries the whole
// Internet asks first: when it fails, the islet has no Internet at all.
function ConnectionUsers({id, name, uses, all: whole, state, busy, run}: {id: string; name: string; uses: TunnelUse[]; all: boolean; state: State; busy: boolean; run: Run}) {
  const vpn = state.vpn!;
  const locked = busy || !vpn.canAssign;
  const [asked, setAsked] = useState<User | null>(null);
  const usageOf = (environment: string): Usage => { const use = uses.find(u => u.environment === environment); return !use ? 'none' : use.required ? 'required' : 'choice'; };
  const set = (environment: string, usage: Usage) => {
    if (usageOf(environment) === usage) return;
    const before = uses.find(u => u.environment === environment);
    const others = uses.filter(u => u.environment !== environment);
    // Newly at its choice, the islet has it on: it was given to be used.
    const next = usage === 'none' ? others : [...others, {environment, required: usage === 'required', on: usage === 'choice' && (before ? before.on || before.required : true)}];
    void run(() => api().SetVPNUses(id, next));
  };
  const choose = (user: User, usage: Usage) => {
    if (usage === 'required' && whole) setAsked(user);
    else set(user.id, usage);
  };
  return <div className="grid gap-2">
    <SettingsLabel>Qui l’utilise</SettingsLabel>
    <UsageGroups state={state} row={(user, note) => {
      const on = uses.some(u => u.environment === user.id && !u.required && u.on);
      return <UsageRow key={user.id} user={user} network={name} usage={usageOf(user.id)} disabled={locked}
        description={on ? (note ? `${note} Activé en ce moment.` : 'Activé en ce moment') : note} onChoose={usage => choose(user, usage)}/>;
    }}/>
    <p className="px-1 text-sm text-muted-foreground">{usageHelp}</p>
    <Dialog open={!!asked} onOpenChange={open => { if (!open) setAsked(null); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Toujours passer par {name} ?</DialogTitle>
          <DialogDescription>{name} fait passer tout Internet. Quand {name} ne marche pas, {asked?.name} n’a plus Internet du tout.</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={() => setAsked(null)}>Annuler</Button>
          <Button disabled={busy} onClick={() => { if (asked) set(asked.id, 'required'); setAsked(null); }}>Confirmer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>;
}

// Who uses a network, in a few words, under its name while folded:
// « toujours pour Debian, au choix pour Ubuntu ».
function usesSummary(uses: TunnelUse[], state: State): string {
  const name = (id: string) => users(state).find(u => u.id === id)?.name ?? id;
  const list = (required: boolean) => uses.filter(u => u.required === required).map(u => name(u.environment)).join(', ');
  const always = list(true), choice = list(false);
  return [always && `toujours pour ${always}`, choice && `au choix pour ${choice}`].filter(Boolean).join(', ');
}

type User = ReturnType<typeof users>[number];

function UserName({user}: {user: User}) {
  return user.host ? <span className="inline-flex min-w-0 items-center gap-1.5"><Monitor className="size-3.5 shrink-0"/><span className="truncate">{user.name}</span></span>
    : <span className="truncate"><EnvironmentLabel environment={user}/></span>;
}

// Whether the whole Internet of id already goes through a private network
// or a connection given to it: then there is no rest of it.
export function allInternet(state: State, id: string): boolean {
  return internetNetworks(state, id).length > 0;
}

// Assigned networks that carry the whole Internet, named in its card; that
// of the computer itself among them, on it.
export function internetNetworks(state: State, id: string) {
  const vpn = state.vpn;
  const uses = (u: TunnelUse[] | undefined) => !!u?.some(use => use.environment === id);
  if (!vpn) return [];
  const computer = id === hostEnvironment ? vpn.computer : undefined;
  return [...(computer?.allowedIPs.includes(everything) ? [computer] : []),
    ...(vpn.places ?? []).filter(p => p.allowedIPs.includes(everything) && uses(p.uses)),
    ...(vpn.configs ?? []).filter(c => !c.place && c.allowedIPs.includes(everything) && uses(c.uses))];
}

// What the private network of the computer waits for, in a sentence.
const waiting = {address: 'Il attend son adresse dans ce réseau', certificate: 'Il attend son certificat', renewal: 'Son certificat a expiré, il en attend un nouveau'};

// Whether the computer itself goes directly to the Internet, beside its
// private networks or without any: off without any, only its exceptions
// pass, the time and the names of the servers of the private networks
// (ARCHITECTURE.md 11.6.3); osixia-atoll-agent decides and keeps it. Turning it off
// without a private network asks first: the updates no longer pass. Only
// behind the firewall VM (hostNetwork).
export function HostInternetSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const [asking, setAsking] = useState(false);
  // Taking direct Internet from the computer is reserved (ARCHITECTURE.md
  // 12.10): the code first, when the mode is closed.
  const reserved = useReserved(state);
  const vpn = state.vpn;
  if (!vpn?.available || !vpn.hostNetwork) return null;
  const uses = (u?: TunnelUse[]) => !!u?.some(use => use.environment === hostEnvironment);
  const some = (vpn.places ?? []).some(p => uses(p.uses)) || (vpn.configs ?? []).some(c => !c.place && uses(c.uses));
  const routes = internetNetworks(state, hostEnvironment);
  const on = !vpn.tunnelsOnly?.includes(hostEnvironment);
  const set = (next: boolean) => void run(() => api().SetTunnelsOnly(hostEnvironment, !next));
  // Its own private network, from its configuration: it goes out by it
  // alone, whoever asks (ARCHITECTURE.md 9, « Réseau privé de l’ordinateur »).
  const own = vpn.computer;
  const waits = own ? computerWaits(own) : '';
  // Given by a configuration, on the server of no network of the person:
  // enrolled here, its key changed here.
  const apart = !!own && settingRules(state) && !(vpn.configs ?? []).some(c => ownNetwork(own, c));
  const text = own ? `Cet ordinateur ne sort que par ${own.name}, fixé ${setBy(state, 'computerVpn')}.${
    waits ? ` ${waiting[waits]} : d’ici là, seule l’heure passe.`
    : own.link === 'failed' ? ` La connexion ne s’établit pas.${own.failure ? ` ${own.failure}` : ''}` : ''}`
    : routes.length ? `Tout passe par ${[...new Set(routes.map(r => r.name))].join(' et ')}.`
    : on ? (some ? 'Cet ordinateur va directement sur Internet, en plus de ses réseaux privés.' : 'Cet ordinateur va directement sur Internet.')
    : some ? 'Cet ordinateur ne va sur Internet que par ses réseaux privés : sans eux, il n’a pas de réseau.'
    : 'Cet ordinateur n’a plus Internet : seule l’heure passe.';
  // A section of its own, its switch beside its title; what it means in a
  // row, and the question, when asked, in the row below.
  return <SettingsSection icon={<Globe/>} title="Internet en direct"
    action={<Switch aria-label="Internet en direct pour cet ordinateur" checked={!own && on && !routes.length} disabled={busy || asking || !vpn.canAssign || routes.length > 0 || !!own}
      onCheckedChange={next => next ? set(true) : reserved.guard(() => some ? set(false) : setAsking(true))}/>}>
    <SettingsRow description={<>{text}{!own && !vpn.canAssign && ` Fixé ${setBy(state, 'vpn')}.`}</>}/>
    {apart && <SettingsRow className="flex-col items-start" description={<div className="text-foreground"><ComputerEnrol own={own} state={state} busy={busy} run={run}/></div>}/>}
    {asking && <SettingsRow className="flex-col items-start" description={<span className="text-foreground">Cet ordinateur n’aura plus Internet : ses mises à jour et l’assistance à distance ne passeront plus. Couper quand même ?</span>}>
      <div className="flex gap-2">
        <Button size="sm" disabled={busy} onClick={() => { setAsking(false); set(false); }}>Confirmer</Button>
        <Button size="sm" variant="ghost" onClick={() => setAsking(false)}>Annuler</Button>
      </div>
    </SettingsRow>}
    {reserved.dialog}
  </SettingsSection>;
}

// The fields of a form, its error and its saving; osixia-atoll-agent checks every
// value again. An error of the agent shows under the field it names
// (errorField), the part folding it opened; one that names none stays at
// the bottom.
function useForm<T extends Record<string, string>>(initial: () => T, busy: boolean) {
  const prefix = useId();
  const [draft, setDraft] = useState(initial);
  const [error, setError] = useState('');
  const [failed, setFailed] = useState('');
  const field = (key: keyof T & string, label: string, placeholder = '', secret = false, help?: ReactNode) => {
    const Control = secret ? PasswordInput : Input;
    return <div className="grid gap-2">
      <Label htmlFor={`${prefix}-${key}`}>{label}</Label>
      <Control id={`${prefix}-${key}`} value={draft[key]} placeholder={placeholder} disabled={busy} autoComplete="off" spellCheck={false} aria-invalid={failed === key || undefined}
        maxLength={key === 'name' ? 64 : undefined} onChange={e => setDraft(d => ({...d, [key]: e.target.value}))}/>
      {failed === key && <p role="alert" className="text-sm text-destructive">{error}</p>}
      {help && <p className="text-sm text-muted-foreground">{help}</p>}
    </div>;
  };
  const save = (run: Run, action: () => Promise<void>) => (e: FormEvent) => { e.preventDefault(); setError(''); setFailed(''); void run(async () => {
    try { await action(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : String(cause)); setFailed(errorField(cause)); throw cause; }
  }); };
  const footer = (ready: boolean, back?: () => void, label = 'Enregistrer', cancel?: () => void) => <>
    {error && !failed && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
    <DialogFooter>
      {back && <Button type="button" variant="ghost" disabled={busy} onClick={back}>Retour</Button>}
      {cancel && <Button type="button" variant="ghost" disabled={busy} onClick={cancel}>Annuler</Button>}
      <Button type="submit" disabled={busy || !draft.name?.trim() || !ready}>{busy && <Spinner/>}{label}</Button>
    </DialogFooter>
  </>;
  return {prefix, draft, setDraft, field, save, footer, failed, error};
}

// The destinations of a private network or of a connection that leads to
// none: the whole Internet, or the networks typed in.
function Destinations({prefix, value, onChange, busy, label, error}: {prefix: string; value: string; onChange(next: string): void; busy: boolean; label: string; error?: string}) {
  const all = words(value).includes(everything);
  // The networks typed in come back after a look at the whole Internet.
  const [typed, setTyped] = useState(all ? '' : value);
  return <div className="grid gap-2">
    <Label id={`${prefix}-scope`}>{label}</Label>
    <ToggleGroup type="single" variant="outline" size="sm" value={all ? 'all' : 'some'} disabled={busy} aria-labelledby={`${prefix}-scope`}
      onValueChange={next => { if (next) onChange(next === 'all' ? everything : typed); }}>
      <ToggleGroupItem value="some"><Network className={cn('size-4', !all && 'text-primary')} aria-hidden="true"/>Certains réseaux</ToggleGroupItem>
      <ToggleGroupItem value="all"><Globe className={cn('size-4', all && 'text-primary')} aria-hidden="true"/>Tout Internet</ToggleGroupItem>
    </ToggleGroup>
    {!all && <Input id={`${prefix}-allowed`} aria-labelledby={`${prefix}-scope`} value={value} placeholder="10.10.0.0/16, 192.168.10.0/24" disabled={busy} autoComplete="off" spellCheck={false}
        aria-invalid={!!error || undefined} onChange={e => { setTyped(e.target.value); onChange(e.target.value); }}/>}
    {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
  </div>;
}

// A part of a form few people need, folded in a group under its title, what
// it holds said on the right; opened by its title, or by an error in it.
function FormPart({title, summary, open, onOpenChange, children}: {title: string; summary?: string; open: boolean; onOpenChange(open: boolean): void; children: ReactNode}) {
  return <Collapsible open={open} onOpenChange={onOpenChange} className="relative not-first:before:absolute not-first:before:top-0 not-first:before:right-0 not-first:before:left-4 not-first:before:h-px not-first:before:bg-border">
    <CollapsibleTrigger asChild>
      <button type="button" className="flex min-h-12 w-full items-center gap-3 px-4 text-left text-sm font-medium outline-none hover:bg-accent focus-visible:bg-accent">
        <ChevronRight aria-hidden="true" className={cn('size-4 shrink-0 text-muted-foreground transition-transform', open && 'rotate-90')}/>
        <span className="shrink-0">{title}</span>
        {summary && <span className="ml-auto truncate text-[13px] font-normal text-muted-foreground">{summary}</span>}
      </button>
    </CollapsibleTrigger>
    <CollapsibleContent className="grid gap-4 pt-1 pr-4 pb-4 pl-11">{children}</CollapsibleContent>
  </Collapsible>;
}

// Saved for the person, with what it left out of a file, in yellow until
// closed.
async function saveVPN(input: VPNInput) {
  const warning = await api().SaveVPN(input);
  if (warning) toast.warning(warning, {duration: Infinity});
}

// What is added: a remote access by a file or typed in, which makes its
// private network under its name, or, where the computer recognizes a
// network, a network on site without VPN; then who may use it.
type Step = 'import' | 'manual' | 'ikev2' | 'onsite' | 'users';

// The adding of a private network, in three steps: what was given, what it
// needs, then who may use it, which osixia-atoll-agent keeps (SetVPNUses). Saved at
// the second step: closed at the third, it is given to nobody, as before.
// The new network is the one that was not there before; the keys of a file
// never reach the interface.
// disabled: adding is forbidden on this computer, shown greyed beside its
// lock in the administrator mode.
export function AddNetwork({state, busy, run, disabled = false}: {state: State; busy: boolean; run: Run; disabled?: boolean}) {
  const [open, setOpen] = useState(false);
  const [step, setStep] = useState<Step | null>(null);
  const [known, setKnown] = useState<string[]>([]);
  const change = (next: boolean) => { setOpen(next); if (!next) setStep(null); };
  const vpn = state.vpn;
  // Who may use it is asked only where the person chooses it.
  const asks = !!vpn?.canAssign;
  const steps = asks ? 3 : 2;
  const created = step === 'users' ? vpn?.places?.find(p => !known.includes(p.id)) : undefined;
  const choose = (next: Step) => { setKnown((vpn?.places ?? []).map(p => p.id)); setStep(next); };
  const saved = () => asks ? setStep('users') : change(false);
  const choices: [Step, LucideIcon, string, string][] = [
    ['import', Usb, 'Un fichier, sur une clé USB', 'Le fichier WireGuard (.conf) qu’on vous a fourni pour un accès à distance.'],
    ['manual', Keyboard, 'Des paramètres à recopier', 'L’adresse d’un serveur et ses clés, pour un accès à distance.'],
    ['ikev2', UserRound, 'Un identifiant et un mot de passe', 'Pour un VPN IPsec : l’adresse du serveur, votre compte, et le certificat du serveur sur une clé USB.'],
    ...(vpn?.presenceChoice ? [['onsite', DoorOpen, 'Un réseau sur place, sans VPN', 'Celui du bureau, ouvert seulement quand vous y êtes.'] as [Step, LucideIcon, string, string]] : []),
  ];
  const [title, description] = step === 'import' ? ['Depuis un fichier', 'Choisissez sur une clé USB le fichier qu’on vous a fourni.']
    : step === 'manual' || step === 'ikev2' ? [step === 'ikev2' ? 'Un identifiant et un mot de passe' : 'Des paramètres à recopier', 'Recopiez ce que vous a donné la personne qui gère le serveur.']
    : step === 'onsite' ? ['Un réseau sur place', 'Ouvert seulement quand cet ordinateur est branché dessus et le reconnaît. Recopiez ce que vous a donné la personne qui gère ce réseau.']
    : step === 'users' ? [created ? `Qui peut utiliser ${created.name} ?` : 'Qui peut l’utiliser ?', usageHelp]
    : ['Ajouter un réseau privé', 'Que vous a-t-on donné ?'];
  const next = asks ? 'Continuer' : 'Ajouter';
  return <Dialog open={open} onOpenChange={change}>
    <Hint label="Ajouter un réseau privé">
      <DialogTrigger asChild><Button variant="ghost" size="icon-sm" aria-label="Ajouter un réseau privé" disabled={busy || disabled}><Plus/></Button></DialogTrigger>
    </Hint>
    <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-xl">
      <DialogHeader>
        {step && <p className="text-xs font-semibold text-muted-foreground">Étape {step === 'users' ? 3 : 2} sur {steps}</p>}
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription>{description}</DialogDescription>
      </DialogHeader>
      {open && (step === 'users'
        ? created ? <UsersStep key={created.id} place={created} state={state} busy={busy} run={run} done={() => change(false)}/>
          : <p className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>Enregistrement…</p>
        : step === 'import' ? <VPNImport state={state} busy={busy} run={run} label={next} done={saved} back={() => setStep(null)}/>
        : step === 'manual' ? <NetworkSettings adding remote state={state} busy={busy} run={run} label={next} done={saved} back={() => setStep(null)}/>
        : step === 'ikev2' ? <NetworkSettings adding remote ike state={state} busy={busy} run={run} label={next} done={saved} back={() => setStep(null)}/>
        : step === 'onsite' ? <NetworkSettings adding state={state} busy={busy} run={run} label={next} done={saved} back={() => setStep(null)}/>
        : <ItemGroup className="gap-2">
          {choices.map(([key, Icon, name, text]) => <Item key={key} variant="outline" asChild>
            <button type="button" className="text-left" onClick={() => choose(key)}>
              <DialogChoiceMedia><Icon/></DialogChoiceMedia>
              <ItemContent><ItemTitle>{name}</ItemTitle><ItemDescription>{text}</ItemDescription></ItemContent>
              <ChevronRight className="size-4 text-muted-foreground"/>
            </button>
          </Item>)}
        </ItemGroup>)}
    </DialogContent>
  </Dialog>;
}

// Who may use a network just added, each islet and the computer behind the
// firewall VM, all forbidden at first, as on its row: the same three uses.
export function UsersStep({place, state, busy, run, done}: {place: PlaceConfig; state: State; busy: boolean; run: Run; done(): void}) {
  const [chosen, setChosen] = useState<Record<string, Usage>>({});
  const finish = () => {
    const uses = Object.entries(chosen).filter(([, usage]) => usage !== 'none')
      .map(([environment, usage]) => ({environment, required: usage === 'required', on: usage === 'choice'}));
    if (!uses.length) { done(); return; }
    void run(async () => { await api().SetVPNUses(place.id, uses); done(); });
  };
  return <div className="grid gap-4">
    <UsageGroups state={state} row={(user, note) => <UsageRow key={user.id} user={user} network={place.name} usage={chosen[user.id] ?? 'none'} disabled={busy}
      description={note} onChoose={usage => setChosen(c => ({...c, [user.id]: usage}))}/>}/>
    <DialogFooter><Button type="button" disabled={busy} onClick={finish}>{busy && <Spinner/>}Terminer</Button></DialogFooter>
  </div>;
}

// Importing a file, its name taken from the file; the private network of
// the same name is made with it (new_place). Its settings stay to correct
// from its row: right after the import there is seldom anything to change.
function VPNImport({state, busy, run, label, done, back}: {state: State; busy: boolean; run: Run; label: string; done(): void; back(): void}) {
  const [file, setFile] = useState<USBFile | null>(null);
  const form = useForm(() => ({name: ''}), busy);
  return <form className="grid gap-4" onSubmit={form.save(run, async () => {
    const name = form.draft.name.trim();
    await saveVPN({id: '', name, addresses: [], publicKey: '', peerKey: '', endpoint: '', allowedIPs: [], dns: [], dnsDomains: [], keepalive: 25, place: '', privateKey: '', presharedKey: '', usbFile: file, newPlace: name});
    done();
  })}>
    <div className="grid gap-3">
      <USBFileChooser kind="wireguard" value={file} state={state} busy={busy} run={run} onChange={next => {
        setFile(next);
        // Its name, without extension, until one is typed in.
        const auto = (f: USBFile | null) => f ? f.name.replace(/\.conf$/i, '').slice(0, 64) : '';
        form.setDraft(d => !d.name.trim() || d.name === auto(file) ? {...d, name: auto(next)} : d);
      }}/>
      <p className="text-sm text-muted-foreground">Ses clés restent sur cet ordinateur, gardées par Osixia Atoll.</p>
    </div>
    {file && form.field('name', 'Nom', 'Réseau du bureau')}
    {form.footer(!!file, back, label)}
  </form>;
}

// An IPv4 address as a number, null otherwise.
function ipv4(text: string): number | null {
  const parts = text.split('.');
  if (parts.length !== 4 || parts.some(p => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
  return parts.reduce((n, p) => n * 256 + Number(p), 0);
}

// Whether the address lies within one of the destinations, as 10.0.0.0/8.
function covered(address: number, destinations: string[]): boolean {
  return destinations.some(d => {
    const [base, bits = '32'] = d.split('/');
    const start = ipv4(base), size = Number(bits);
    if (start === null || !Number.isInteger(size) || size < 0 || size > 32) return false;
    const block = 2 ** (32 - size);
    return Math.floor(address / block) === Math.floor(start / block);
  });
}

// What keeps the page from answering through the VPN, as the interface
// can tell: a name without DNS server to ask it, or an address outside the
// destinations (ARCHITECTURE.md 9.1). osixia-atoll-agent and the VPN VM decide.
function pageProblem(page: string, destinations: string[], dns: string[]): string {
  let host: string;
  try { host = new URL(page).hostname; } catch { return ''; }
  const address = ipv4(host);
  if (address === null) return dns.length ? '' : 'Cette page est donnée par son nom : renseignez un serveur DNS du réseau, dans les réglages avancés.';
  return covered(address, destinations) ? '' : 'L’adresse de cette page n’est pas dans ce que le réseau permet de joindre : elle ne pourra pas répondre.';
}

// The settings of a row, from its button.
function NetworkEditor({place, config, state, busy, run}: {place?: PlaceConfig; config?: VPNConfig; state: State; busy: boolean; run: Run}) {
  const [open, setOpen] = useState(false);
  const name = place?.name ?? config!.name;
  return <Dialog open={open} onOpenChange={setOpen}>
    <Hint label="Réglages"><DialogTrigger asChild><Button variant="ghost" size="icon-sm" disabled={busy} aria-label={`Réglages de ${name}`}><Settings/></Button></DialogTrigger></Hint>
    <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-xl">
      <DialogHeader><DialogTitle>Réglages de {name}</DialogTitle>
        <DialogDescription>{config ? 'Le réseau, son accès à distance et la page qui le reconnaît.' : 'Le réseau et la page qui le reconnaît.'}</DialogDescription></DialogHeader>
      {open && <NetworkSettings place={place} config={config} remote={!!config} state={state} busy={busy} run={run} done={() => setOpen(false)} cancel={() => setOpen(false)}/>}
    </DialogContent>
  </Dialog>;
}

type Part = 'keys' | 'check' | 'advanced';

// The settings of a private network and of its remote connection, saved
// together by osixia-atoll-agent, under one name, in one form: the name, its server
// with a remote access, what it reaches; for a network on site, the page
// that recognizes it. Its keys, the page that recognizes a network reached
// from afar, and what few people need, folded below. Without remote access,
// it is reached on site only. adding: what a new one needs, the private key
// in view, its page to set once added. The keys stay here: a field left
// empty keeps them. ike: by IPsec/IKEv2, the account of the person and the
// certificate of the server, from a key, instead of the keys.
function NetworkSettings({place, config, remote = !!config, ike = !!config?.ikev2, adding = false, state, busy, run, label, done, back, cancel}: {
  place?: PlaceConfig; config?: VPNConfig; remote?: boolean; ike?: boolean; adding?: boolean; state: State; busy: boolean; run: Run; label?: string; done(): void; back?(): void; cancel?(): void;
}) {
  const own = place ?? config;
  const form = useForm(() => ({name: own?.name ?? '', allowedIPs: (own?.allowedIPs ?? []).join(', '), dns: (own?.dns ?? []).join(', '), dnsDomains: (own?.dnsDomains ?? []).join(', '),
    probeURL: place?.probeURL ?? '', probeText: place?.probeText ?? '', probeSigner: place?.probeSigner ?? '', probeFingerprint: place?.probeFingerprint ?? '',
    addresses: (config?.addresses ?? []).join(', '), peerKey: config?.peerKey ?? '', endpoint: config?.endpoint ?? '', keepalive: String(config?.keepalive ?? 25), privateKey: '', presharedKey: '',
    identity: config?.ikev2?.identity ?? '', password: '', serverId: config?.ikev2?.serverId ?? '',
    ikeAlgorithms: (config?.ikev2?.algorithms?.ike ?? []).join(', '), espAlgorithms: (config?.ikev2?.algorithms?.esp ?? []).join(', '), signatures: (config?.ikev2?.algorithms?.signatures ?? []).join(', ')}), busy);
  // The certificate of an IKEv2 server, on a key; kept when none is chosen.
  const [certificate, setCertificate] = useState<USBFile | null>(null);
  const {prefix, draft, setDraft, field, failed, error} = form;
  // Without remote access, a network is reached on site only.
  const [onSite, setOnSite] = useState(place?.onSite ?? !remote);
  const [parts, setParts] = useState<Part[]>([]);
  const shown = (part: Part) => parts.includes(part);
  const show = (part: Part, open: boolean) => setParts(p => open ? [...p.filter(q => q !== part), part] : p.filter(q => q !== part));
  // The part folding a field an error is about opens.
  const partOf: Record<string, Part> = !remote ? {probeText: 'advanced', dns: 'advanced', dnsDomains: 'advanced'}
    : ike ? {serverId: 'advanced', ikeAlgorithms: 'advanced', espAlgorithms: 'advanced', signatures: 'advanced', dns: 'advanced', dnsDomains: 'advanced', ...(adding ? {} : {probeURL: 'check', probeSigner: 'check', probeFingerprint: 'check', probeText: 'check'} as Record<string, Part>)}
    : adding ? {presharedKey: 'advanced', dns: 'advanced', dnsDomains: 'advanced', keepalive: 'advanced'}
    : {privateKey: 'keys', presharedKey: 'keys', probeURL: 'check', probeSigner: 'check', probeFingerprint: 'check', probeText: 'check', dns: 'advanced', dnsDomains: 'advanced', keepalive: 'advanced'};
  useEffect(() => { const part = partOf[failed]; if (part) show(part, true); }, [failed, error]);
  const page = draft.probeURL.trim();
  const secure = page.toLowerCase().startsWith('https://');
  const signed = !!draft.probeSigner.trim();
  const pinned = secure && !signed && !!draft.probeFingerprint.trim();
  // Without VPN, a proof that needs no tunnel, or the key learned by its
  // remote connection (ARCHITECTURE.md 9.1).
  const proved = signed || pinned || remote && secure && !!place?.learned;
  const problem = page ? pageProblem(page, words(draft.allowedIPs), words(draft.dns)) : '';
  const onSiteNote = !onSite ? 'Quand l’ordinateur est branché sur ce réseau et que sa page le confirme, il s’y connecte directement. Le VPN reprend dès que vous partez.'
    : !page ? 'Renseignez d’abord la page qui reconnaît ce réseau.'
    : proved ? (remote ? 'Sur ce réseau, l’ordinateur s’y connecte directement ; le VPN reprend dès que vous partez.' : 'Sur ce réseau, ce qu’il permet de joindre s’ouvre ; ailleurs, cela reste fermé.')
    : !secure ? 'Pour cela, la page doit être en https, ou avoir une clé de vérification.'
    : !remote ? 'Sans accès à distance, donnez la clé de vérification de la page ou l’empreinte de son certificat.'
    : 'Sera reconnu après une première connexion à distance.';
  const network = (): PlaceInput => {
    const probeSigner = page ? draft.probeSigner.trim() : '';
    return {id: place?.id ?? '', name: draft.name.trim(), allowedIPs: words(draft.allowedIPs), dns: words(draft.dns), dnsDomains: words(draft.dnsDomains), onSite,
      probeURL: page, probeSigner, probeText: page && !probeSigner ? draft.probeText.trim() : '', probeFingerprint: secure && !probeSigner ? draft.probeFingerprint.trim() : ''};
  };
  // The page that recognizes the network, and how it proves it: in view for
  // a network on site, folded with a remote access.
  const pageFields = <>
    {field('probeURL', remote ? 'Page qui reconnaît ce réseau, si vous le souhaitez' : 'Page qui reconnaît ce réseau, par son adresse', remote ? 'https://intranet.exemple.fr' : 'https://10.1.2.3/', false,
      remote ? 'Une page de ce réseau seulement. Elle coche le bouclier de son accès à distance, et permet de le reconnaître sur place.'
        : 'Une page de ce réseau seulement, joignable sur place : c’est elle qui permet de le reconnaître.')}
    {problem && <Alert><TriangleAlert/><AlertDescription>{problem}</AlertDescription></Alert>}
    {page && field('probeSigner', remote ? 'Clé de vérification de la page, si on vous en donne une' : 'Clé de vérification de la page', '', false,
      'La page signe alors chacune de ses réponses : seul ce réseau peut la cocher.')}
    {page && secure && !signed && field('probeFingerprint', remote ? 'Empreinte de la clé du certificat de la page, si on vous la donne' : 'Ou, à défaut, empreinte de la clé du certificat de la page', '', false,
      remote ? 'Donnée par la personne qui gère la page. Sans elle, la clé est apprise par la première connexion à distance.' : 'Donnée par la personne qui gère la page, quand elle n’a pas de clé de vérification.')}
  </>;
  const textField = page && !signed && field('probeText', 'Texte attendu sur cette page, si vous le souhaitez', 'Intranet', false,
    'Quelques mots qu’on lit toujours sur la page, pour s’assurer que c’est bien elle qui répond.');
  const save = async () => {
    if (!remote) await api().SavePlace(network());
    // A connection alone takes a private network of its destinations, with
    // its islets (new_place); otherwise both are saved together.
    else await saveVPN({id: config?.id ?? '', name: draft.name.trim(), addresses: ike ? [] : words(draft.addresses), publicKey: '', peerKey: ike ? '' : draft.peerKey.trim(), endpoint: draft.endpoint.trim(), keepalive: ike ? 0 : Number(draft.keepalive),
      allowedIPs: config && !place ? words(draft.allowedIPs) : [], dns: config && !place ? words(draft.dns) : [], dnsDomains: config && !place ? words(draft.dnsDomains) : [], place: '',
      privateKey: ike ? '' : draft.privateKey.trim(), presharedKey: ike ? '' : draft.presharedKey.trim(), usbFile: ike ? certificate : null,
      ...(ike ? {ikev2: {serverId: draft.serverId.trim(), identity: draft.identity.trim(),
        algorithms: {ike: words(draft.ikeAlgorithms), esp: words(draft.espAlgorithms), signatures: words(draft.signatures)}}, ikev2Password: draft.password} : {}),
      ...(config && !place ? {newPlace: draft.name.trim()} : {network: network()})});
    done();
  };
  const hidden = config ? 'Laisser vide pour conserver la clé' : '';
  // Read by osixia-atoll-agent on the key, decoded strictly; never by the webview.
  const certificateField = <div className="grid gap-2">
    <Label>{adding ? 'Certificat du serveur' : 'Nouveau certificat du serveur'}</Label>
    <USBFileChooser kind="certificate" value={certificate} state={state} busy={busy} run={run} onChange={setCertificate}/>
    {!adding && <p className="text-sm text-muted-foreground">Sans nouveau certificat, celui d’avant est gardé.</p>}
  </div>;
  const host = (() => { try { return page ? new URL(page).hostname : ''; } catch { return page; } })();
  return <form className="grid gap-4" onSubmit={form.save(run, save)}>
    {field('name', 'Nom', 'Réseau du bureau')}
    {remote && ike && <>
      <SettingsLabel className="-mb-1 px-0">Accès à distance</SettingsLabel>
      {field('endpoint', 'Adresse du serveur', 'vpn.exemple.fr')}
      {field('identity', 'Identifiant')}
      {field('password', adding ? 'Mot de passe' : 'Nouveau mot de passe', adding ? '' : 'Laisser vide pour conserver le mot de passe', true)}
      {adding && certificateField}
    </>}
    {remote && !ike && <>
      <SettingsLabel className="-mb-1 px-0">Accès à distance</SettingsLabel>
      {field('endpoint', 'Adresse du serveur', 'vpn.exemple.fr:51820')}
      {field('peerKey', 'Clé publique du serveur')}
      {field('addresses', 'Adresse de cet ordinateur sur ce réseau', '10.10.0.2/32')}
      {adding && field('privateKey', 'Clé privée', '', true)}
    </>}
    <Destinations prefix={prefix} value={draft.allowedIPs} busy={busy} label="Ce qu’il permet de joindre" error={failed === 'allowedIPs' ? error : undefined}
      onChange={allowedIPs => setDraft(d => ({...d, allowedIPs}))}/>
    {!remote && <>{pageFields}<p className="text-sm text-muted-foreground">{onSiteNote}</p></>}
    <SettingsGroup>
      {remote && ike && !adding && <FormPart title="Certificat du serveur" summary="Gardé sur cet ordinateur" open={shown('keys')} onOpenChange={open => show('keys', open)}>
        {certificateField}
      </FormPart>}
      {remote && !ike && !adding && <FormPart title="Clés" summary="Gardées sur cet ordinateur" open={shown('keys')} onOpenChange={open => show('keys', open)}>
        {field('privateKey', 'Nouvelle clé privée', hidden, true)}
        {field('presharedKey', 'Clé partagée supplémentaire, si on vous en donne une', hidden, true)}
        {config?.publicKey && <div className="grid gap-2"><Label htmlFor={`${prefix}-public`}>Clé publique de cet ordinateur</Label><Input id={`${prefix}-public`} readOnly value={config.publicKey} onFocus={e => e.currentTarget.select()}/>
          <p className="text-sm text-muted-foreground">À donner à la personne qui gère le serveur.</p></div>}
      </FormPart>}
      {remote && !adding && <FormPart title="Reconnaître ce réseau" summary={host ? `${host}${onSite ? ' · sans VPN sur place' : ''}` : 'Aucune page'} open={shown('check')} onOpenChange={open => show('check', open)}>
        {pageFields}
        {textField}
        {(state.vpn?.presenceChoice || onSite) && <div className="flex items-start justify-between gap-4">
          <div className="grid gap-1">
            <Label htmlFor={`${prefix}-onsite`}>Sans VPN quand ce réseau est reconnu</Label>
            <p className="text-sm text-muted-foreground">{onSiteNote}</p>
          </div>
          <Switch id={`${prefix}-onsite`} checked={onSite} disabled={busy} onCheckedChange={setOnSite}/>
        </div>}
      </FormPart>}
      <FormPart title="Réglages avancés" summary={ike ? 'Nom du serveur, DNS, domaines, algorithmes' : remote ? (adding ? 'DNS, domaines, clé partagée, maintien' : 'DNS, domaines, maintien') : 'DNS, domaines, texte attendu'}
        open={shown('advanced')} onOpenChange={open => show('advanced', open)}>
        {ike && field('serverId', 'Nom du serveur dans son certificat, s’il diffère de son adresse', '', false,
          'Par défaut, le nom de l’adresse du serveur.')}
        {field('dns', 'Serveurs DNS, si nécessaire', '10.10.0.1')}
        {field('dnsDomains', 'Domaines de ce réseau, si nécessaire', 'exemple.fr', false,
          'Sans domaine, un îlot qui y a accès lui demande tous ses noms. Avec des domaines, seulement ceux-là, et jamais ailleurs.')}
        {ike && <>
          {field('ikeAlgorithms', 'Algorithmes de la connexion, si on vous en donne', 'aes256gcm16-prfsha256-ecp256')}
          {field('espAlgorithms', 'Algorithmes des données, si on vous en donne', 'aes256gcm16-ecp256')}
          {field('signatures', 'Signatures du serveur, si on vous en donne', 'ecdsa-256-sha256', false,
            'Recopiez ce que donne la personne qui gère le serveur, avec une virgule entre plusieurs : rien d’autre ne sera accepté. Sinon, laissez vide.')}
        </>}
        {remote && !ike && adding && field('presharedKey', 'Clé partagée supplémentaire, si on vous en donne une', '', true)}
        {remote && !ike && field('keepalive', 'Maintien de la connexion, en secondes', '25')}
        {!remote && textField}
      </FormPart>
    </SettingsGroup>
    {form.footer(!!words(draft.allowedIPs).length && (!ike || !!draft.endpoint.trim() && !!draft.identity.trim() && (!adding || !!draft.password && !!certificate)), back, label, cancel)}
  </form>;
}

const nameOf = (state: State, environment: string) => environment === hostEnvironment ? 'cet ordinateur' : state.environments.find(e => e.id === environment)?.name ?? environment;

// What deleting loses, said before: the islets that no longer reach it.
function DeleteDialog({name, text, lost, state, busy, onDelete}: {name: string; text: string; lost: string[]; state: State; busy: boolean; onDelete(): Promise<void>}) {
  const [open, setOpen] = useState(false);
  const names = lost.map(e => nameOf(state, e));
  return <Dialog open={open} onOpenChange={setOpen}>
    <Hint label="Supprimer"><DialogTrigger asChild><Button variant="ghost" size="icon-sm" disabled={busy || (names.length > 0 && !state.vpn?.canAssign)} aria-label={`Supprimer ${name}`}><Trash2/></Button></DialogTrigger></Hint>
    <DialogContent><DialogHeader><DialogTitle>Supprimer {name} ?</DialogTitle><DialogDescription>{text}{names.length > 0 && ` ${names.join(', ')} ${names.length > 1 ? 'n’y auront' : 'n’y aura'} plus accès.`}</DialogDescription></DialogHeader>
      <DialogFooter><Button variant="ghost" disabled={busy} onClick={() => setOpen(false)}>Annuler</Button><Button variant="destructive" disabled={busy} onClick={() => void onDelete().then(() => setOpen(false))}>Supprimer</Button></DialogFooter>
    </DialogContent>
  </Dialog>;
}


// Deleting a row deletes the private network and its remote connection
// together (osixia-atoll-agent), or the connection alone.
function DeleteNetwork({place, config, state, busy, run}: {place?: PlaceConfig; config?: VPNConfig; state: State; busy: boolean; run: Run}) {
  return <DeleteDialog name={place?.name ?? config!.name} text={config ? 'Ses réglages et ses clés seront supprimés de cet ordinateur.' : 'Ses réglages seront supprimés de cet ordinateur.'}
    lost={((place ?? config)!.uses ?? []).map(u => u.environment)} state={state} busy={busy}
    onDelete={() => run(() => place ? api().DeletePlace(place.id) : api().DeleteVPN(config!.id))}/>;
}

// The private networks and the connections given to an islet in the page
// Réseau, each turned on or off here, unless required, with the path it
// takes. Which ones it has is chosen in the page Réseau.
export function EnvironmentVPNs({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const vpn = state.vpn;
  const own = state.tunnels.filter(t => t.uses.some(u => u.environment === id));
  if (!vpn?.available || !own.length) return null;
  return <section className="grid gap-2" aria-label="Réseaux privés">
    <SettingsLabel>Réseaux privés</SettingsLabel>
    <SettingsGroup>{own.map(t => <TunnelItem key={t.id} tunnel={t} busy={busy || !vpn.canConnect} run={run} environment={id} toggle={id} frame={false}/>)}</SettingsGroup>
  </section>;
}

// A private network of the organisation: given by its policy, neither
// changed nor deleted here. Its connection by this computer waits for the
// address the administrator gives this computer in the tunnel, once the key
// of this computer, shown here, is registered with the server; or, by
// person, for her account (OrgLogin).
function OrgNetwork({place, state, busy, run}: {place: PlaceConfig; state: State; busy: boolean; run: Run}) {
  if (place.policyLogin) return <OrgLogin place={place} state={state} busy={busy} run={run}/>;
  return <OrgEnrol place={place} state={state} busy={busy} run={run}/>;
}

// The account of the person on a private network of the organisation:
// given here, kept by osixia-atoll-agent, its password never shown again.
function OrgLogin({place, state, busy, run}: {place: PlaceConfig; state: State; busy: boolean; run: Run}) {
  const [identity, setIdentity] = useState('');
  const [password, setPassword] = useState('');
  const identityId = useId(), passwordId = useId();
  const locked = busy || !state.vpn?.canConnect;
  const login = () => void run(async () => { await api().SetOrgVPNLogin(place.policy!, identity, password); setIdentity(''); setPassword(''); });
  return <div className="grid gap-2">
    <p className="text-sm text-muted-foreground">Réseau privé de l’organisation, réglé {setBy(state, 'vpns')}.</p>
    {place.policyPending ? <>
      <p className="text-sm">Pour vous y connecter, saisissez l’identifiant et le mot de passe que l’organisation vous a donnés.</p>
      <form className="flex flex-wrap items-end gap-2" onSubmit={e => { e.preventDefault(); login(); }}>
        <div className="grid gap-1"><Label htmlFor={identityId}>Identifiant</Label>
          <Input id={identityId} className="w-56" autoComplete="off" value={identity} disabled={locked} onChange={e => setIdentity(e.target.value)}/></div>
        <div className="grid gap-1"><Label htmlFor={passwordId}>Mot de passe</Label>
          <Input id={passwordId} className="w-48" type="password" autoComplete="off" value={password} disabled={locked} onChange={e => setPassword(e.target.value)}/></div>
        <Button type="submit" disabled={locked || !identity.trim() || !password}>Se connecter</Button>
      </form>
    </> : <div className="flex flex-wrap items-center gap-2">
      <p className="text-sm">Compte utilisé : <span className="font-medium">{place.policyIdentity}</span></p>
      <Button variant="ghost" size="sm" disabled={locked} onClick={() => void run(() => api().SetOrgVPNLogin(place.policy!, '', ''))}>Oublier ce compte</Button>
    </div>}
  </div>;
}

// The enrolment of this computer in a private network of the organisation
// by computer, WireGuard or IKEv2, in the administrator mode: its request,
// public, written on a key for the administrator (the key of WireGuard also
// shown), then the answer of the administrator: the address of this
// computer in the tunnel, or its certificate, chosen on a key. osixia-atoll-agent
// makes the key of this computer and checks the answer; with an MDM, the
// same exchange will be done without anyone.
function OrgEnrol({place, state, busy, run}: {place: PlaceConfig; state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const [address, setAddress] = useState('');
  const [certificate, setCertificate] = useState<USBFile | null>(null);
  const [renew, setRenew] = useState(false);
  const id = useId();
  const ike = !!place.policyCertificate;
  const save = () => reserved.guard(() => void run(async () => {
    await api().EnrolOrgVPN(place.policy!, ike ? '' : address, ike ? certificate : null);
    setAddress(''); setCertificate(null); setRenew(false);
  }));
  const asking = place.policyPending || renew;
  return <div className="grid gap-3">
    {reserved.dialog}
    <p className="text-sm text-muted-foreground">Réseau privé de l’organisation, réglé {setBy(state, 'vpns')}.</p>
    {ike && !place.policyPending && <CertificateEnd until={place.policyCertificateUntil ?? 0} state={state} lost="ce réseau privé n’est plus joignable" losing="ce réseau privé ne sera plus joignable après"/>}
    {!asking && ike && <CertificateHeld until={place.policyCertificateUntil ?? 0} busy={busy} onRenew={() => setRenew(true)}/>}
    {asking && <>
      <p className="text-sm">{ike
        ? 'Pour s’y connecter, cet ordinateur doit être enregistré auprès de son serveur : enregistrez sa demande sur une clé USB et donnez-la à l’administrateur, puis choisissez le certificat qu’il vous rend.'
        : 'Pour s’y connecter, cet ordinateur doit être enregistré auprès de son serveur : donnez sa clé à l’administrateur, ici ou sur une clé USB, puis saisissez l’adresse qu’il vous indique.'}</p>
      {!ike && <code className="w-fit rounded-md bg-muted px-2 py-1 font-mono text-xs break-all select-all">{place.policyPublicKey}</code>}
      <RequestToKey write={device => api().SaveOrgVPNRequest(place.policy!, device)} state={state} busy={busy} run={run} guard={reserved.guard}/>
      {ike ? <CertificateFile file={certificate} state={state} busy={busy} run={run} onChange={setCertificate}/> : <div className="grid gap-1"><Label htmlFor={id}>Adresse de cet ordinateur</Label>
        <Input id={id} className="w-48" placeholder="10.8.0.12/32" value={address} disabled={busy} onChange={e => setAddress(e.target.value)}/></div>}
      <div className="flex gap-2">
        <Button disabled={busy || (ike ? !certificate : !address.trim())} onClick={save}>Enregistrer</Button>
        {renew && <Button variant="ghost" disabled={busy} onClick={() => { setRenew(false); setCertificate(null); }}>Annuler</Button>}
      </div>
    </>}
  </div>;
}

const day = (until: number) => new Date(until * 1000).toLocaleDateString('fr-FR', {day: 'numeric', month: 'long', year: 'numeric'});

// The end of the certificate of this computer, once near or past, and what
// no longer works then.
export function CertificateEnd({until, state, losing, lost}: {until: number; state: State; losing: string; lost: string}) {
  const notice = certificateNotice(until, state);
  if (notice === 'soon') return <p className="flex items-center gap-2 text-sm text-muted-foreground"><Info className="size-4 shrink-0"/>Le certificat de cet ordinateur arrive à échéance le {day(until)}.</p>;
  if (notice === 'verySoon') return <Alert><TriangleAlert/><AlertDescription>Le certificat de cet ordinateur expire le {day(until)} : {losing}.</AlertDescription></Alert>;
  if (notice === 'expired') return <Alert variant="destructive"><CircleAlert/><AlertDescription>Le certificat de cet ordinateur a expiré le {day(until)} : {lost}.</AlertDescription></Alert>;
  return null;
}

export function CertificateHeld({until, busy, onRenew}: {until: number; busy: boolean; onRenew(): void}) {
  return <div className="flex flex-wrap items-center gap-2">
    <p className="text-sm">Cet ordinateur est enregistré{!!until && `, son certificat valable jusqu’au ${day(until)}`}.</p>
    <Button variant="ghost" size="sm" disabled={busy} onClick={onRenew}>Changer de certificat</Button>
  </div>;
}

export function CertificateFile({file, state, busy, run, onChange}: {file: USBFile | null; state: State; busy: boolean; run: Run; onChange(file: USBFile | null): void}) {
  return <div className="grid gap-2">
    <Label>Certificat rendu par l’administrateur</Label>
    <USBFileChooser kind="certificate" contents="le certificat de cet ordinateur (.pem, .crt ou .cer)" value={file} state={state} busy={busy} run={run} onChange={onChange}/>
  </div>;
}

// How near the end of the certificate of this computer is, by the
// thresholds of the policy, in days: soon, an information; very soon, a
// warning; past, an error. Without an MDM, the administrator gives a new
// one; with it, it comes by itself: nothing is asked here.
function certificateNotice(until: number, state: State): 'soon' | 'verySoon' | 'expired' | null {
  if (!until) return null;
  const oneDay = 24 * 3600 * 1000, left = until * 1000 - Date.now();
  const {soon = 30, verySoon = 7} = state.certificateNotice ?? {};
  return left <= 0 ? 'expired' : left <= verySoon * oneDay ? 'verySoon' : left <= soon * oneDay ? 'soon' : null;
}

// Writes the request of this computer on a key plugged in, for its
// administrator: osixia-atoll-agent chooses the name and the content.
export function RequestToKey({write: save, state, busy, run, guard}: {write(device: string): Promise<string>; state: State; busy: boolean; run: Run; guard(action: () => void): void}) {
  const write = (device: string) => guard(() => void run(async () => {
    const path = await save(device);
    toast.success(`Demande enregistrée sur la clé : ${path.split('/').pop()}`);
  }));
  return <UsbKeyButtons state={state} busy={busy} label={name => `Enregistrer la demande sur ${name}`}
    empty="Branchez une clé USB pour y enregistrer la demande de cet ordinateur." onChoose={write}/>;
}
