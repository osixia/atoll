import type { ReactNode } from 'react';
import { Info, Lock, RotateCcw, TriangleAlert } from 'lucide-react';
import { asksKeyboard, waitingNow, type Panel, type State } from '@/bridge';
import { updatesNotice } from '@/components/pages/updates';
import { PersonDisc } from '@/components/person-menu';
import { pageIcons } from '@/components/page-icons';
import { GradientIcon } from '@/components/icon-card';
import { usePersonName } from '@/lib/account-name';
import { administrationShown } from '@/lib/admin';
import { cn } from '@/lib/utils';
import { volumeIcon } from '@/lib/volume';
import { titles } from '@/navigation';

// What a page has for the person to do, on its tile: a warning, a restart
// the updates ask, or something that merely waits (info).
interface Notice { text: string; kind: 'warning' | 'restart' | 'info' }

// Nothing when all is well: where things stand is in the bar and in the
// Control centre, a tile that speaks is one to open.
export function pageNotice(state: State, panel: Panel): Notice | undefined {
  switch (panel) {
    case 'network': {
      if (!state.networks.some(n => n.active) && !state.ethernet.some(e => e.connected)) return undefined;
      if (state.internet === 'portal') return {text: 'Page de connexion à remplir', kind: 'warning'};
      return state.internet === 'limited' || state.internet === 'ipv6Only' ? {text: 'Pas d’Internet', kind: 'warning'} : undefined;
    }
    case 'energy': {
      const battery = state.power.battery;
      return battery?.measured && battery.low && !battery.onMains ? {text: 'Batterie faible', kind: 'warning'} : undefined;
    }
    case 'devices': {
      const waiting = state.devices.filter(d => waitingNow(d, state.environments));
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

const noticeIcons = {warning: TriangleAlert, restart: RotateCcw, info: Info};

// A tile, on the light layer of the groups of rows of the pages, that opens
// its page; its edge is coloured when the page has something to do: orange when
// something is wrong, violet for what is usual, as updates to download.
function TileButton({panel, motion = panel, notice, className, navigate, children}: {
  panel: Panel; motion?: string; notice?: Notice; className?: string; navigate(panel: Panel): void; children: ReactNode;
}) {
  return <button type="button" data-icon-motion={motion} onClick={() => navigate(panel)}
    className={cn('relative isolate flex min-w-0 flex-col overflow-hidden rounded-3xl bg-foreground/[0.045] p-5 text-left transition-colors outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:ring-inset',
      notice && 'ring-1 ring-inset', notice && (notice.kind === 'warning' ? 'ring-amber-500/60' : 'ring-primary'), className)}>
    {children}
  </button>;
}

// What a page holds, in a few everyday words, and large in the background,
// bottom right, a little cut by the edge, its icon, which plays its cartoon
// (styles.css) when the tile is hovered or focused; fainter under a notice,
// which may run over it. That of the updates is less cut, its check being in
// the corner.
function Tile({state, panel, motion, title = titles[panel], className, navigate, children}: {
  state: State; panel: Panel; motion?: string; title?: string; className?: string; navigate(panel: Panel): void; children: ReactNode;
}) {
  const notice = pageNotice(state, panel);
  const icon = panel === 'sound' ? volumeIcon(state.audio.volume, state.audio.muted) : pageIcons[panel];
  const NoticeIcon = notice && noticeIcons[notice.kind];
  return <TileButton panel={panel} motion={motion} notice={notice} className={className} navigate={navigate}>
    {icon && <span aria-hidden="true" className={cn('pointer-events-none absolute -z-10', panel === 'updates' ? '-right-1 -bottom-1' : '-right-3 -bottom-4', notice ? 'opacity-20' : 'opacity-40 dark:opacity-45')}><GradientIcon icon={icon} className="size-28"/></span>}
    <span className="text-lg font-semibold tracking-tight">{title}</span>
    <span className="mt-1 max-w-72 text-sm text-pretty text-muted-foreground">{children}</span>
    {notice && NoticeIcon && <span className="mt-auto flex items-center gap-1.5 pt-3 text-sm font-medium">
      <NoticeIcon aria-hidden="true" className={cn('size-4 shrink-0', notice.kind === 'warning' ? 'text-amber-600 dark:text-amber-400' : 'text-primary dark:text-violet-400')}/>{notice.text}
    </span>}
  </TileButton>;
}

// This computer, in tiles that say what their page holds, and speak up only
// when it has something to do (pageNotice). The person's space is the large
// one, their disc without their name, which shows only in the menu
// (PersonMenu).
export function SettingsPage({state, navigate}: {state: State; navigate(panel: Panel): void}) {
  const name = usePersonName(state);
  const shared = state.environments.length > 1, administration = administrationShown(state);
  const tile = {state, navigate};
  return <div className="grid auto-rows-[minmax(9.75rem,auto)] gap-4 sm:grid-cols-2 lg:grid-cols-4">
    <TileButton panel="space" navigate={navigate} className="items-center justify-center text-center sm:row-span-2">
      {/* Hovered, the disc turns over as a coin, shows a padlock that closes,
          then their initial again (styles.css). */}
      <span aria-hidden="true" className="relative mb-5 flex">
        <PersonDisc state={state} name={name} className="osixia-atoll-coin-front size-24 text-4xl"/>
        <PersonDisc state={state} name={name} className="osixia-atoll-coin-back absolute inset-0 size-24"><Lock className="size-10 overflow-visible"/></PersonDisc>
      </span>
      <span className="text-xl font-semibold tracking-tight">{titles.space}</span>
      <span className="mt-1 text-sm text-balance text-muted-foreground">Code de déverrouillage, verrouillage et apparence</span>
    </TileButton>
    <Tile {...tile} panel="network" className="lg:col-span-2">Wi-Fi, câble, Internet et réseaux privés</Tile>
    <Tile {...tile} panel="energy">Batterie, économies et extinction de l’écran</Tile>
    <Tile {...tile} panel="sound">Haut-parleurs, micro et volume</Tile>
    <Tile {...tile} panel="screen">Luminosité, mode nuit et disposition</Tile>
    <Tile {...tile} panel="devices">Clés USB, Bluetooth et caméra</Tile>
    <Tile {...tile} panel="updates">Osixia Atoll et vos îlots</Tile>
    <Tile {...tile} panel="input" className="lg:col-span-2">Disposition du clavier, souris et pavé tactile</Tile>
    <Tile {...tile} panel="protection" motion="advanced" title="Paramètres avancés">
      {shared && administration ? 'Protection, partages et administration' : shared ? 'Protection et partages' : administration ? 'Protection et administration' : 'Protection'}
    </Tile>
  </div>;
}
