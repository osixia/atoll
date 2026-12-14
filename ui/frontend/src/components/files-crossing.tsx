import { useEffect, useId, useState, type CSSProperties } from 'react';
import { CircleAlert, CircleCheck } from 'lucide-react';
import type { EnvironmentStatus } from '@/bridge';
import { EnvironmentIcon } from '@/components/environment-label';
import { onColor, themeViolet } from '@/lib/colors';
import { Monkey, PalmIslet, ShipDrawing } from '@/components/islet';
import { useDecorations } from '@/hooks/use-decorations';
import { Progress } from '@/components/ui/progress';

// The lagoon between the two islets: a row of wavelets in the style of the
// Lucide Waves icon, one period (10 units) longer than its 120 units, for it
// to roll on.
const lagoon = 'M0 6' + Array.from({length: 26}, (_, i) => `c2.5 0 2.5 ${i % 2 ? 3 : -3} 5 ${i % 2 ? 3 : -3}`).join('');

// The journey of the monkey of a send (styles.css): it climbs down the palm
// of the islet the files come from and jumps into the ship (board), rides
// in it (aboard), then jumps out on the islet they go to and climbs up its
// palm (land); when they do not arrive, it goes back up its own palm
// (return).
type Journey = 'board' | 'aboard' | 'land' | 'return';
// When the monkey lands on the deck, in the boarding (files-crossing-board).
const boardMs = 2950;
// The ship reaches its place before the monkey jumps out (.crossing-ship).
const dockMs = 650;

// The crossing of a send between islets (ARCHITECTURE.md 11.7), in the
// drawing of the home cards: the islet it comes from on the left, the one it
// goes to on the right, in their colours and named under them, the lagoon between them from one
// colour to the other, and on it the pirate ship of the cards, where the
// send is. The ship rocks on the waves as on the cards; the waves roll, the
// gradient staying in place; the monkey of the islet the files come from
// takes them across (Journey), and the ship waits for it before it leaves.
// Its place changes with a short transition. Nothing moves, and there is no
// monkey, when the waves are still or hidden (still) or less motion is asked
// for; the waves follow the shared clock of the decorations, only while the
// view shows. The ended crossing says whether the files arrived (outcome).
export function FilesCrossing({from, to, fromName, toName, progress, outcome, still, label, quickDeparture = false}: {
  from: string; to: string; fromName: string; toName: string; progress: number; outcome?: 'arrived' | 'stopped'; still?: boolean; label: string; quickDeparture?: boolean;
}) {
  const at = Math.min(Math.max(progress, 0), 1);
  const gradient = useId(), waves = useId();
  const ref = useDecorations<HTMLDivElement>();
  const [motion] = useState(() => !window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  const traveller = motion && !still;
  // Shown again once ended or under way, the monkey takes up its journey
  // where the ship is.
  const [journey, setJourney] = useState<Journey>(() =>
    outcome === 'arrived' ? 'land' : outcome ? 'return' : at > 0 ? 'aboard' : 'board');
  useEffect(() => {
    if (!traveller) return;
    if (journey === 'board') {
      const timer = setTimeout(() => setJourney('aboard'), quickDeparture ? 400 : boardMs);
      return () => clearTimeout(timer);
    }
    if (journey === 'aboard' && outcome) {
      const timer = setTimeout(() => setJourney(outcome === 'arrived' ? 'land' : 'return'), dockMs);
      return () => clearTimeout(timer);
    }
  }, [traveller, journey, outcome, quickDeparture]);
  // The ship waits at the shore for the monkey.
  const shown = traveller && journey === 'board' ? 0 : at;
  return <div ref={ref} role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(at * 100)}
    className="files-crossing relative h-24 w-full select-none" style={quickDeparture ? {'--crossing-board-duration': '0.45s'} as CSSProperties : undefined} data-still={still || undefined} data-journey={traveller ? journey : undefined}>
    {/* Above the ship, for the monkey jumping between them. */}
    <div aria-hidden="true" className="absolute bottom-5 left-0 z-10 h-14 w-14" style={{color: from}}>
      <PalmIslet monkey={traveller ? 'crossing-monkey-board' : undefined} turned={journey === 'return'}/>
    </div>
    <div aria-hidden="true" className="absolute right-0 bottom-5 z-10 h-14 w-14" style={{color: to}}>
      <PalmIslet lively={!still} monkey={traveller ? 'crossing-monkey-land' : undefined} monkeyColor={from || 'var(--primary)'} reach="left"/>
    </div>
    {/* Each name is centred under its islet, with long names truncated. */}
    <div aria-hidden="true" className="absolute inset-x-0 bottom-0 flex justify-between gap-4 text-xs text-muted-foreground">
      <span className="w-14 shrink-0 truncate text-center">{fromName}</span>
      <span className="w-14 shrink-0 truncate text-center">{toName}</span>
    </div>
    <svg aria-hidden="true" className="absolute inset-x-14 bottom-6 h-3 w-[calc(100%-7rem)] opacity-70" viewBox="0 0 120 12" preserveAspectRatio="none">
      <defs>
        <linearGradient id={gradient} x1="0" x2="1" y1="0" y2="0">
          <stop offset="0" stopColor={from || 'var(--primary)'}/>
          <stop offset="1" stopColor={to || 'var(--primary)'}/>
        </linearGradient>
        {/* The waves draw the mask: they roll, the colours under them stay. */}
        <mask id={waves} maskUnits="userSpaceOnUse" x="0" y="0" width="120" height="12">
          <path className="crossing-wave" d={lagoon} fill="none" stroke="white" strokeWidth="1.5" strokeLinecap="round"/>
        </mask>
      </defs>
      <rect width="120" height="12" fill={`url(#${gradient})`} mask={`url(#${waves})`}/>
    </svg>
    {/* From the shore of the source to that of the destination: the ship
        is 2.5rem wide, between the two islets of 3.5rem. A layer of its own,
        moved by the compositor; the monkey rides on its stern, at the size
        it has on the islets. */}
    <div aria-hidden="true" data-native-decoration="" className="crossing-ship absolute bottom-7 h-9 w-10"
      style={{left: `calc(3.5rem + ${shown} * (100% - 9.5rem))`, color: from || 'var(--primary)'}}>
      <div className="crossing-bob relative size-full origin-[50%_85%] will-change-transform">
        <ShipDrawing/>
        {traveller && <svg viewBox="-16 -24 32 28" className="svg-unzoomed absolute inset-0 size-full overflow-visible" focusable="false"
          fill="currentColor" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round">
          <g transform="translate(-9.5 -7) scale(0.467)"><g className="crossing-monkey crossing-monkey-aboard"><Monkey/></g></g>
        </svg>}
      </div>
    </div>
  </div>;
}

// Where a send is: waiting for the islet it goes to (opening, or someone to
// log in there), under way, arrived or not arrived.
export type RouteStep = 'waiting' | 'sending' | 'arrived' | 'stopped';

type RouteIslet = Pick<EnvironmentStatus, 'id' | 'name' | 'color' | 'icon'>;

// An islet at one end of the route: its icon in a square of its colour, as
// on its card of the home page and its row (IsletRow), its name under it, and a mark in the
// corner for the outcome.
function RouteStop({islet, mark}: {islet?: RouteIslet; mark?: 'arrived' | 'stopped'}) {
  return <div className="flex w-16 shrink-0 flex-col items-center gap-1">
    <span className="relative flex size-10 items-center justify-center rounded-xl" style={{backgroundColor: islet?.color || themeViolet}}>
      {islet && <EnvironmentIcon environment={{...islet, color: onColor(islet.color)}} className="size-5"/>}
      {mark === 'arrived' && <CircleCheck aria-hidden="true" className="absolute -right-1.5 -bottom-1.5 size-4 rounded-full bg-background text-green-600 dark:text-green-400"/>}
      {mark === 'stopped' && <CircleAlert aria-hidden="true" className="absolute -right-1.5 -bottom-1.5 size-4 rounded-full bg-background text-destructive"/>}
    </span>
    <span className="max-w-full truncate text-xs text-muted-foreground">{islet?.name}</span>
  </div>;
}

// The sober crossing, when the home cards are sober: the route of the send,
// from the islet the files come from to the one they go to, as their cards
// show them, a progress bar between them turning from the colour of the
// first one to that of the second as it fills, over a track from one
// colour to the other, as the lagoon of the crossing. It moves only as the
// send goes on; at the end, the islet reached says whether the files
// arrived.
export function FilesRoute({from, to, progress, step, label}: {
  from?: RouteIslet; to?: RouteIslet; progress: number; step: RouteStep; label: string;
}) {
  const source = from?.color || themeViolet, destination = to?.color || themeViolet;
  const value = Math.round(Math.min(Math.max(progress, 0), 1) * 100);
  // The bar goes from the colour of the source to that of the destination
  // as much as it has gone: at its end, the destination by its share. The
  // indicator slides in from the left (Progress): only its last value % show.
  const fill = `linear-gradient(to right, ${source} ${100 - value}%, color-mix(in oklab, ${destination} ${value}%, ${source}) 100%)`;
  return <div className="flex items-start gap-2">
    <RouteStop islet={from}/>
    <div className="flex h-10 min-w-0 flex-1 items-center">
      <Progress value={value} aria-label={label}
        className="[&>[data-slot=progress-indicator]]:bg-(image:--route-fill)"
        style={{'--route-fill': fill, backgroundImage: `linear-gradient(to right, ${source}33, ${destination}33)`, backgroundColor: 'transparent'} as CSSProperties}/>
    </div>
    <RouteStop islet={to} mark={step === 'arrived' || step === 'stopped' ? step : undefined}/>
  </div>;
}
