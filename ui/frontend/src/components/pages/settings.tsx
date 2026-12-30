import { Lock } from 'lucide-react';
import { asksKeyboard, pending, type Panel, type State } from '@/bridge';
import { joined, joinedWithoutInternet } from '@/components/network-control';
import { updatesNotice } from '@/components/pages/updates';
import { PersonDisc } from '@/components/person-menu';
import { pageIcons } from '@/components/page-icons';
import { Tile, TileButton, tileGrid, type Notice } from '@/components/page-tile';
import { usePersonName } from '@/lib/account-name';
import { administrationShown } from '@/lib/admin';
import { volumeIcon } from '@/lib/volume';
import { titles } from '@/navigation';

// What a page has for the person to do, nothing when all is well: where
// things stand is in the bar and in the Control centre, a tile that speaks is
// one to open.
export function pageNotice(state: State, panel: Panel): Notice | undefined {
  switch (panel) {
    case 'network': {
      if (joined(state) && state.internet === 'portal') return {text: 'Page de connexion à remplir', kind: 'warning'};
      return joinedWithoutInternet(state) ? {text: 'Pas d’Internet', kind: 'warning'} : undefined;
    }
    case 'energy': {
      const battery = state.power.battery;
      return battery?.measured && battery.low && !battery.onMains ? {text: 'Batterie faible', kind: 'warning'} : undefined;
    }
    case 'devices': {
      // Only what is answered on the page: a keyboard to accept, a dock to
      // lend. The islet of a device is chosen in the bar of the islet.
      const waiting = state.devices.filter(d => pending(d) && (asksKeyboard(d) || d.lend === 'waiting'));
      if (!waiting.length) return undefined;
      return {text: waiting.length > 1 ? `${waiting.length} en attente` : asksKeyboard(waiting[0]) ? 'Un clavier attend' : 'Un périphérique attend', kind: 'warning'};
    }
    case 'updates': {
      const {text, alert, waits} = updatesNotice(state);
      return alert ? {text, kind: alert} : waits ? {text, kind: 'info'} : undefined;
    }
    default: return undefined;
  }
}

// This computer, in tiles that say what their page holds, and speak up only
// when it has something to do (pageNotice). The person's space is the large
// one, their disc and their name (usePersonName), « Mon espace » without one.
export function SettingsPage({state, navigate}: {state: State; navigate(panel: Panel): void}) {
  const name = usePersonName(state);
  const shared = state.environments.length > 1, administration = administrationShown(state);
  const tile = (panel: Panel) => ({panel, navigate, notice: pageNotice(state, panel),
    icon: panel === 'sound' ? volumeIcon(state.audio.volume, state.audio.muted) : pageIcons[panel]});
  return <div className={tileGrid}>
    <TileButton panel="space" navigate={navigate} className="items-center justify-center text-center sm:row-span-2">
      {/* Hovered, the disc beats, a padlock draws itself on it in place of
          their initial and closes, then the initial comes back (styles.css). */}
      <span aria-hidden="true" className="relative flex">
        <PersonDisc state={state} name={name} className="size-24 text-4xl"/>
        <Lock className="osixia-atoll-space-lock absolute inset-0 m-auto size-10 overflow-visible text-white"/>
      </span>
      <span className="mt-5 line-clamp-2 max-w-full text-lg font-semibold tracking-tight wrap-anywhere">{name || titles.space}</span>
      <span className="mt-1 text-sm text-balance text-muted-foreground">Code de déverrouillage, verrouillage et apparence</span>
    </TileButton>
    <Tile {...tile('network')} className="lg:col-span-2">Wi-Fi, câble, Internet et réseaux privés</Tile>
    <Tile {...tile('energy')}>Batterie, profil et économies</Tile>
    <Tile {...tile('sound')}>Haut-parleurs, micro et volume</Tile>
    <Tile {...tile('screen')}>Luminosité, mode nuit et extinction</Tile>
    <Tile {...tile('devices')}>Clés USB, Bluetooth et caméra</Tile>
    <Tile {...tile('updates')}>Osixia Atoll et vos îlots</Tile>
    <Tile {...tile('input')} className="lg:col-span-2">Disposition du clavier, souris et pavé tactile</Tile>
    <Tile {...tile('protection')} motion="advanced" title="Paramètres avancés">
      {shared && administration ? 'Protection, partages et administration' : shared ? 'Protection et partages' : administration ? 'Protection et administration' : 'Protection'}
    </Tile>
  </div>;
}
