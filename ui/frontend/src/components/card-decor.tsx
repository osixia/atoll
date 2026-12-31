import type { EnvironmentStatus, HomeCards } from '@/bridge';
import { accent } from '@/lib/colors';
import { environmentIcon } from '@/lib/environment-icons';
import { cn } from '@/lib/utils';
import { GradientIcon } from '@/components/icon-card';
import { Islet, type Sky } from '@/components/islet';

// The sky of an islet on its card: the sun while it opens or is open,
// setting while it rests in pause, the moon when it is closed.
export function skyOf(e: EnvironmentStatus, opening = false): Sky {
  if (opening || e.operation === 'opening') return 'day';
  if (e.operation === 'closing') return 'night';
  if (e.operation === 'releasing') return 'dusk';
  if (e.state === 'running') return 'day';
  if (e.state === 'paused' || e.state === 'saved') return 'dusk';
  return e.state === 'off' ? 'night' : 'none';
}

// The preview and the home page use the same surface: the light layer of the
// tiles of « Cet ordinateur » (tileClass), set here as a style since the page
// restyles its cards (outlinedCards). The colour of the islet is in its glow
// under the island, away from the words and controls, and in its edge when
// outlined; otherwise only the high contrast draws one (--tile-edge).
export function cardSurface(look: HomeCards | undefined, color: string, outlined: boolean) {
  return {
    ...accent(color),
    backgroundColor: 'color-mix(in oklab, var(--foreground) 4.5%, transparent)',
    backgroundImage: look === 'sober' ? 'none' : 'var(--tile-glow, radial-gradient(ellipse 13rem 9rem at 90% 100%, color-mix(in oklab, var(--environment) 23%, transparent), transparent))',
    // Under the edge too: the glow would repeat there.
    backgroundOrigin: 'border-box',
    borderColor: outlined ? color : 'var(--tile-edge, transparent)',
  };
}

// A card of the home page lightens a little under the pointer, over its
// background and its islet, under its words: a look only, the card itself does
// nothing.
export const cardHover = "before:pointer-events-none before:absolute before:inset-0 before:z-0 before:transition-colors before:content-[''] hover:before:bg-foreground/[0.025]";

// Sober: the icon of the islet, large at the bottom right, a little cut by
// the edge, as on the tiles of « Cet ordinateur », in its colour; fainter
// under a question of the card, which may run over it.
export function CardIcon({environment, faint}: {environment: Pick<EnvironmentStatus, 'id' | 'color' | 'icon'>; faint?: boolean}) {
  return <span aria-hidden="true" className={cn('pointer-events-none absolute -right-3 -bottom-4 -z-10', faint ? 'opacity-25' : 'opacity-60')}>
    <GradientIcon icon={environmentIcon(environment.id, environment.icon)} color={environment.color || undefined} className="size-28"/>
  </span>;
}

// What a card of the home page shows behind its content, as the
// personalization chooses: Atoll, the islet of its environment moving under
// its sky, at the bottom right, its front wavelets at the edge of the card;
// Sober, no scene, its icon alone (CardIcon).
// Always lively, whatever the waves of the background: who wants it calm takes
// Sober; still only while the energy profile saves energy.
export function CardDecor({look, color, phase, sky, still}: {look?: HomeCards; color: string; phase: number; sky: Sky; still?: boolean}) {
  if (look === 'sober') return null;
  // A layer over the whole card holds the width the ship crosses (cqw), so
  // that the card itself, a grid item, is not size-contained: WebKitGTK kept
  // the height of a contained card laid out narrow, in the compact window.
  return <div className="osixia-atoll-decor @container pointer-events-none absolute inset-0 z-0">
    <Islet color={color} phase={phase} sky={sky} still={still} place="right-2 bottom-0"/>
  </div>;
}
