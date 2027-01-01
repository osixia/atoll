import { useEffect, useRef } from 'react';
import { wavePositionsPerSecond } from '@/lib/waves';

type Decoration = {
  visible: boolean;
  animations: Map<Animation, number>;
};

// One clock for decorative loops in this window. Independent CSS animations
// keep WebKit painting continuously, even for invisible parts of an SVG.
// Advancing their paused timelines together preserves CSS easing and delays.
// The waves of the pages drift by WebKit alone instead (waves.tsx).
// Controls, progress indicators and finite entrance/hover animations stay native.
const decorations = new Set<Decoration>();
let timer: ReturnType<typeof setInterval> | undefined;

// A window may let its decorations rest (restDecorations): still after a
// while without change, they go on where they stopped when something
// changes. WebKitGTK 6 spends some 5 ms of processor at each step, even on
// the bar.
let restAfter = 0;
let resting = false;
let restedAt = 0;
let restTimer: ReturnType<typeof setTimeout> | undefined;
// Held awake (holdDecorations): no rest until released.
let held = false;
// The clock of the page starts near 0: the first wake is never a repeat.
let wokenAt = -Infinity;

function updateClock() {
  const active = !document.hidden && !resting && [...decorations].some(d => d.visible && d.animations.size);
  if (active && timer === undefined) {
    timer = setInterval(() => {
      const now = performance.now();
      for (const d of decorations) {
        if (!d.visible) continue;
        for (const [animation, origin] of d.animations) {
          // An animation its style no longer asks for is over: setting its
          // time would start it again.
          if (animation.playState !== 'idle') animation.currentTime = now - origin;
        }
      }
    }, 1000 / wavePositionsPerSecond);
  } else if (!active && timer !== undefined) {
    clearInterval(timer);
    timer = undefined;
  }
}

function follow(element: Element) {
  const d: Decoration = {visible: true, animations: new Map()};
  const refresh = () => {
    // A change of a drawing wakes them all, before its timelines are read.
    wakeDecorations();
    const next = new Map<Animation, number>();
    const now = performance.now();
    for (const animation of element.getAnimations({subtree: true})) {
      if (animation.effect?.getTiming().iterations !== Infinity) continue;
      // Small HTML layers can move smoothly in the compositor without
      // repainting their SVG. Keep these explicitly marked loops native.
      if (animation.effect instanceof KeyframeEffect && animation.effect.target?.closest('[data-native-decoration]')) continue;
      let origin = d.animations.get(animation);
      if (origin === undefined) {
        const elapsed = typeof animation.currentTime === 'number' ? animation.currentTime : 0;
        origin = now - elapsed;
        animation.pause();
        animation.currentTime = elapsed;
      }
      next.set(animation, origin);
    }
    d.animations = next;
    updateClock();
  };
  if (!decorations.size) document.addEventListener('visibilitychange', updateClock);
  decorations.add(d);
  const intersection = new IntersectionObserver(entries => {
    d.visible = entries[entries.length - 1].isIntersecting;
    if (d.visible) refresh();
    else updateClock();
  });
  intersection.observe(element);
  // Sky, colour, operation under way and SVG children can change without
  // remounting the drawing.
  // Timeline updates do not mutate attributes, so they never trigger this.
  const mutation = new MutationObserver(refresh);
  mutation.observe(element, {subtree: true, childList: true, attributes: true,
    attributeFilter: ['class', 'style', 'data-sky', 'data-sky-from', 'data-busy', 'data-decor-still']});
  const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
  motion.addEventListener('change', refresh);
  refresh();
  return () => {
    mutation.disconnect();
    intersection.disconnect();
    motion.removeEventListener('change', refresh);
    decorations.delete(d);
    if (!decorations.size) document.removeEventListener('visibilitychange', updateClock);
    updateClock();
    // Also supports an effect being remounted on an existing DOM tree.
    if (element.isConnected) {
      for (const animation of d.animations.keys()) {
        if (animation.playState === 'paused') animation.play();
      }
    }
  };
}

export function useDecorations<T extends Element>() {
  const ref = useRef<T>(null);
  useEffect(() => {
    if (ref.current) return follow(ref.current);
  }, []);
  return ref;
}

// Wakes the decorations that rest, for restAfter again: their timelines go
// on from where they stopped, without a jump. It tells whether it did, a
// wake grouped with the one before doing nothing, unless together: told to
// every screen at once, it counts for each, or they would rest apart.
export function wakeDecorations(together = false): boolean {
  if (!restAfter) return false;
  const now = performance.now();
  if (resting) {
    const paused = now - restedAt;
    for (const d of decorations) {
      for (const [animation, origin] of d.animations) d.animations.set(animation, origin + paused);
    }
    resting = false;
    document.documentElement.removeAttribute('data-decorations-resting');
    updateClock();
  } else if (!together && now - wokenAt < Math.min(1000, restAfter / 4)) {
    // Group mouse moves, but always refresh well before even a short rest
    // delay expires, so a moving pointer does not let the waves disappear.
    return false;
  }
  wokenAt = now;
  clearTimeout(restTimer);
  if (held) return true;
  restTimer = setTimeout(() => {
    resting = true;
    restedAt = performance.now();
    updateClock();
    // Outside the observed drawings: this must not wake its own clock.
    // The wave wrappers finish a finite CSS exit with their loops paused.
    document.documentElement.setAttribute('data-decorations-resting', '');
  }, restAfter);
  return true;
}

// Keeps the decorations of a window that rests awake while held, as the
// background of a screen behind the full interface: they wake if they
// rest, and rest again after the delay once released.
export function holdDecorations(hold: boolean) {
  if (held === hold) return;
  held = hold;
  wokenAt = -Infinity;
  wakeDecorations();
}

// Lets the decorations of this window rest after the given delay without
// change; the mouse over the window, or a key, wakes them, and tells
// used, when given, at most once for each wake, and as the delay starts:
// the other screens then wake with this one. The returned function lets
// them drift again for good.
export function restDecorations(after: number, used?: () => void): () => void {
  if (restAfter) return () => {};
  restAfter = after;
  const wake = () => { if (wakeDecorations()) used?.(); };
  document.addEventListener('pointermove', wake, {passive: true});
  document.addEventListener('pointerover', wake, {passive: true});
  document.addEventListener('keydown', wake, {passive: true, capture: true});
  wake();
  return () => {
    document.removeEventListener('pointermove', wake);
    document.removeEventListener('pointerover', wake);
    document.removeEventListener('keydown', wake, {capture: true});
    wakeDecorations();
    restAfter = 0;
    clearTimeout(restTimer);
  };
}

// The rest of the screens nobody uses, the locked screen and that of the
// start with their veils: their waves leave after this long without a key
// nor the mouse.
export const unattendedRest = 30_000;

// Lets the decorations rest while on (restDecorations), and drift again
// once off; used, which must not change at each render, as restDecorations.
export function useRestingDecorations(on: boolean, used?: () => void) {
  useEffect(() => on ? restDecorations(unattendedRest, used) : undefined, [on, used]);
}
