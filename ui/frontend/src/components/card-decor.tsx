import type { EnvironmentStatus, HomeCards } from '@/bridge';
import { accent } from '@/lib/colors';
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

// The preview and the home page use the same surface. Keep the colour
// strongest under the island, away from the words and controls.
export function cardSurface(look: HomeCards | undefined, color: string, outlined: boolean) {
  const sober = look === 'sober';
  return {
    ...accent(color),
    backgroundColor: sober ? 'var(--card)' : 'color-mix(in oklab, var(--environment) 7%, var(--card))',
    backgroundImage: sober ? 'none' : 'radial-gradient(ellipse 13rem 9rem at 90% 100%, color-mix(in oklab, var(--environment) 23%, transparent), transparent)',
    borderColor: outlined ? color : sober ? 'var(--border)' : 'transparent',
  };
}

// What a card of the home page shows behind its content, as the
// personalization chooses: Atoll, the islet of its environment moving under
// its sky, at the bottom right, its front wavelets at the edge of the card;
// Sober, nothing.
export function CardDecor({look, color, phase, sky, still}: {look?: HomeCards; color: string; phase: number; sky: Sky; still?: boolean}) {
  if (look === 'sober') return null;
  // A layer over the whole card holds the width the ship crosses (cqw), so
  // that the card itself, a grid item, is not size-contained: WebKitGTK kept
  // the height of a contained card laid out narrow, in the compact window.
  return <div className="osixia-atoll-decor @container pointer-events-none absolute inset-0 z-0">
    <Islet color={color} phase={phase} sky={sky} still={still} place="right-2 bottom-0"/>
  </div>;
}
