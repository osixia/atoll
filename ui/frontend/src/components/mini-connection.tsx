import { useState, type ReactNode } from 'react';
import { Globe, RotateCw } from 'lucide-react';
import { active, api, hostEnvironment, requires, type State } from '@/bridge';
import { internetDown, internetText, NetworkDiagnostic, PortalNotice, TunnelItem, waitingFor } from '@/components/network-control';
import { MiniSection, MiniView } from '@/components/mini-view';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { IsletText } from '@/components/environment-label';
import { Button } from '@/components/ui/button';
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from '@/components/ui/item';
import { Switch } from '@/components/ui/switch';
import { allInternet, computerWaits, internetNetworks } from '@/components/vpn-management';
import { cn } from '@/lib/utils';
import { accent } from '@/lib/colors';
import { Hint } from '@/components/hint';
import { useReserved } from '@/components/admin';

type Run = (action: () => Promise<void>) => Promise<void>;

// Compact window opened from the connection indicator of the Osixia Atoll bar
// (ARCHITECTURE.md 9.5): how the environment of the screen reaches the
// network, its profile, then its tunnels, the required ones first, with what
// to do when one of them blocks it, and the diagnostic. The access of the host, Wi-Fi or wired,
// has its own indicator and view. A captive portal blocks every environment: its
// sign-in page opens from here too.
export function MiniConnection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  // On a screen without islet, the computer itself, named so in the uses
  // of its private networks (hostEnvironment), as the islets by identifier.
  const host = !state.environment;
  const islet = host ? undefined : state.environments.find(e => e.id === state.environment);
  const id = host ? hostEnvironment : islet?.id;
  const environment = id ?? '';
  // Its name, at the start of a sentence too.
  const name = host ? 'cet ordinateur' : islet?.name ?? '';
  const subject = host ? 'Cet ordinateur' : name;
  const own = state.tunnels.filter(t => t.uses.some(u => u.environment === environment))
    .sort((a, b) => Number(requires(b, environment)) - Number(requires(a, environment)));
  const vpn = state.vpn;
  // Kept within its connections, by osixia-atoll-agent; without it, those that
  // cannot turn one off.
  const only = vpn?.available ? id !== undefined && !!vpn.tunnelsOnly?.includes(id) : own.some(t => requires(t, environment));
  // Kept from the way this computer is connected; kept from one way while
  // that is unknown, without the network VM, neither.
  const unknown = !vpn?.mediaChoice;
  const kept = id !== undefined && (unknown ? !!(vpn?.noWired?.includes(id) || vpn?.noWifi?.includes(id))
    : vpn?.medium === 'wired' && vpn.noWired?.includes(id) || vpn?.medium === 'wifi' && vpn.noWifi?.includes(id));
  const off = id !== undefined && state.environmentNetwork[id] === false || !!kept;
  // The required networks that fail, by name: one may be the organization's,
  // another added on this computer.
  const failing = own.filter(t => requires(t, environment) && t.link === 'failed').map(t => t.name);
  const retry = only && !off && !state.portal.detected && failing.length > 0;
  const failingText = failing.length > 1
    ? `Les accès à distance de ${failing.slice(0, -1).join(', ')} et ${failing[failing.length - 1]} ne fonctionnent pas.`
    : `L’accès à distance de ${failing[0]} ne fonctionne pas.`;
  // The computer's own private network, not enrolled yet or no longer:
  // trying again changes nothing, the page Réseau says what it waits for.
  const computer = host ? vpn?.computer : undefined;
  const waits = !!computer && !!computerWaits(computer) && !state.portal.detected;
  // A network of the organisation that waits for an account or an enrolment,
  // and leaves the islet without network meanwhile: the same, unless
  // another one fails, said first.
  const everywhere = id === undefined ? [] : internetNetworks(state, id).map(n => n.id);
  const pending = off || retry || state.portal.detected ? undefined
    : own.find(t => t.link === 'off' && t.waits && (only && requires(t, environment) || active(t, environment) && everywhere.includes(t.id)));
  // Only a block of the whole network belongs under the islet's name;
  // Internet access and its route are described in the Internet card.
  const wifi = vpn?.medium === 'wifi';
  const detail = kept ? (unknown ? 'Aucun réseau : un seul des deux, Wi-Fi ou câble, est permis, et cet ordinateur ne sait pas lequel il utilise.'
      : wifi ? 'Aucun réseau : le Wi-Fi n’est pas permis, et cet ordinateur est en Wi-Fi.'
      : 'Aucun réseau : le câble n’est pas permis, et cet ordinateur est branché par câble.')
    : off ? 'Aucun réseau : il est coupé dans ses réglages.' : '';
  return <MiniView title="Réseau" islet={islet}
    actions={<NetworkDiagnostic state={state} busy={busy} run={run} compact/>}>
    {/* What asks for something first: the captive portal, a lost network. */}
    {!off && <PortalNotice state={state} busy={busy} run={run} compact/>}
    {retry && <SettingsGroup>
      <SettingsRow title={<span className="text-destructive">{subject} n’a plus de réseau</span>}
        description={<IsletText text={`${failingText} Une nouvelle tentative a lieu toute seule.`} islets={state.environments}/>}>
        <Button size="sm" disabled={busy} onClick={() => void run(() => api().RetryTunnels())}><RotateCw/>Réessayer</Button>
      </SettingsRow>
    </SettingsGroup>}
    {waits && <SettingsGroup>
      <SettingsRow title={<span className="text-destructive">Cet ordinateur n’a pas de réseau</span>}
        description={`L’accès à distance de ${computer.name} n’est pas prêt. La page Réseau dit ce qu’il attend.`}/>
    </SettingsGroup>}
    {pending && <SettingsGroup>
      <SettingsRow title={<span className="text-destructive">{subject} n’a pas de réseau</span>}
        description={waitingFor(pending)}/>
    </SettingsGroup>}
    {/* Why it has no network, when it has none. */}
    {detail && <SettingsGroup><SettingsRow description={<IsletText text={detail} islets={state.environments}/>}/></SettingsGroup>}
    {/* What it reaches, its switches its own, in the colour of the islet,
        in violet for this computer alone. */}
    <div className="grid gap-3" style={accent(islet?.color)}>
      {/* Internet, as a private network: its globe, and its switch. */}
      {id !== undefined && <MiniSection title={own.length > 0 ? 'Internet' : undefined}>
        <SettingsGroup><InternetItem id={id} subject={subject} private={own.length > 0} kept={!!kept} frame={false} state={state} busy={busy} run={run}/></SettingsGroup>
      </MiniSection>}
      {!off && own.length > 0 && <MiniSection title="Réseaux privés">
        <SettingsGroup>{own.map(t => <TunnelItem key={t.id} tunnel={t} busy={busy || vpn?.canConnect === false} run={run} environment={environment} toggle={id} frame={false}/>)}</SettingsGroup>
      </MiniSection>}
    </div>
  </MiniView>;
}

// Internet for the islet, or the computer, shown as one of its private
// networks: the state of the test of the network of this computer, and a
// switch. Framed in violet when the Internet answers, as the Wi-Fi network
// joined; its globe red when it does not. With private networks, it turns
// off the rest of the Internet,
// beside them (tunnels_only); without, the network of the islet. Through a
// private network of the whole Internet, there is no rest to turn off.
// forbidden: Internet outside its private networks, forbidden to the islet
// by the policy, beside its lock.
export function InternetItem({id, subject, private: some, kept, cut = true, frame = true, state, busy, run, forbidden = false, lock}: {id: string; subject: string; private: boolean; kept: boolean; cut?: boolean; frame?: boolean; state: State; busy: boolean; run: Run; forbidden?: boolean; lock?: ReactNode}) {
  const host = id === hostEnvironment;
  const network = host || state.environmentNetwork[id] !== false;
  const rest = !state.vpn?.tunnelsOnly?.includes(id);
  const through = some && allInternet(state, id);
  // The computer without direct Internet has none even without private
  // networks: only its exceptions pass.
  const on = network && !kept && (host ? rest || through : !some || rest || through);
  const routes = through ? internetNetworks(state, id) : [];
  const names = [...new Set(routes.map(route => route.name))];
  const routeNames = names.length > 1 ? `${names.slice(0, -1).join(', ')} et ${names[names.length - 1]}` : names[0];
  const links = routes.map(route => state.tunnels.find(t => t.id === route.id));
  const failed = through && links.some(t => t?.link === 'failed' || t?.probe === 'unreachable');
  const waiting = through && links.some(t => !t || !['on', 'internal'].includes(t.link));
  const down = on && (internetDown(state) || failed);
  const text = kept ? 'Pas de réseau par ce Wi-Fi ou ce câble.'
    : !on ? 'Désactivé'
    : failed ? `Inaccessible par ${routeNames}`
    : waiting ? `En attente de ${routeNames}`
    : through && state.internet === 'full' ? `Accessible par ${routeNames}`
    : internetText(state);
  // Without private networks, an islet has its network to cut, where its
  // page does not cut it already (cut), and the computer its direct
  // Internet, behind the firewall VM (hostNetwork).
  // Kept within its own private network, the computer has no choice.
  const hostChoice = host && !!state.vpn?.available && !!state.vpn.hostNetwork && !state.vpn.computer;
  const switchable = !through && !kept && !(host && state.vpn?.computer) && (some || cut && !host || hostChoice);
  // Cutting the computer off without a private network asks first.
  const [asking, setAsking] = useState(false);
  // Taking direct Internet from the computer is reserved: the code first.
  const reserved = useReserved(state);
  // On the page of an islet without private networks, Internet is its whole
  // network: the switch beside the title of the card cuts it. This one shows
  // the state, locked, and says where to cut.
  const locked = !switchable && !through && !kept && !cut && !host;
  const apply = (next: boolean) => void run(() => host || some && network ? api().SetTunnelsOnly(id, !next) : api().SetEnvironmentNetwork(id, next));
  const set = (next: boolean) => host && !next ? reserved.guard(() => some ? apply(false) : setAsking(true)) : apply(next);
  return <Item variant="outline" size="sm" className={cn('flex-wrap', frame && on && !failed && !waiting && state.internet === 'full' && 'border-primary')}>
    <ItemMedia className="[&_svg]:size-4"><Globe className={cn(down ? 'text-destructive' : !on && 'text-muted-foreground')}/></ItemMedia>
    <ItemContent>
      <ItemTitle>Internet</ItemTitle>
      <ItemDescription className={cn(down && 'text-destructive')}>{text}</ItemDescription>
    </ItemContent>
    {switchable && <ItemActions>
      {some && lock}
      <Switch aria-label={`Internet pour ${subject}`} checked={on} disabled={busy || asking || some && forbidden || (some || host) && state.vpn?.canAssign === false} onCheckedChange={set}/>
    </ItemActions>}
    {locked && <ItemActions>
      <Hint label={`Internet est le seul réseau de ${subject} : pour le couper, désactivez tout son réseau avec « Activé », en haut de cette carte.`}><span tabIndex={0}><Switch aria-label={`Internet pour ${subject}`} checked={on} disabled/></span></Hint>
    </ItemActions>}
    {reserved.dialog}
    {asking && <div className="grid w-full gap-2 text-sm">
      <p>Cet ordinateur n’aura plus Internet : ses mises à jour et l’assistance à distance ne passeront plus. Couper quand même ?</p>
      <div className="flex gap-2">
        <Button size="sm" disabled={busy} onClick={() => { setAsking(false); apply(false); }}>Confirmer</Button>
        <Button size="sm" variant="ghost" onClick={() => setAsking(false)}>Annuler</Button>
      </div>
    </div>}
  </Item>;
}
