import { createLucideIcon } from 'lucide-react';

// The mark of Osixia Atoll: the lagoon kept safe, a shield and two waves in
// it, drawn like the Lucide icons (24 units, stroke 2) so that it sits among
// them. Children in this order for its animation (styles.css): the shield,
// then the waves, fading in one after the other.
export const OsixiaAtollLogo = createLucideIcon('osixia-atoll-logo', [
  ['path', {d: 'M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z', key: 'shield'}],
  ['path', {d: 'M8 10.5c1.33-1 2.67-1 4 0s2.67 1 4 0', pathLength: 1, key: 'wave-top'}],
  ['path', {d: 'M8 15c1.33-1 2.67-1 4 0s2.67 1 4 0', pathLength: 1, key: 'wave-bottom'}],
]);

// Plays again the appearance of the marks under root (styles.css), when the
// window shows; only the waves draw again (waves) when the mark of the menu
// is hovered. Nothing runs otherwise; without motion, there is nothing to play.
export function replayLogo(root: ParentNode, waves = false) {
  for (const part of root.querySelectorAll(waves ? '.osixia-atoll-logo > path:not(:first-child)' : '.osixia-atoll-logo')) {
    for (const animation of part.getAnimations({subtree: true})) {
      // The waves alone start at once, past the shield they wait for on
      // appearance (120 ms, styles.css), one after the other.
      animation.currentTime = waves ? 120 : 0;
      animation.play();
    }
  }
}
