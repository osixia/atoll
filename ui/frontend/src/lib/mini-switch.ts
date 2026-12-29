// From a compact view to another on the right of the same screen, the window
// stays (switchMini in the interface): its frame, the rounded background and
// the content it clips, goes from the height of the previous view to that of
// the next, while the content comes in. The window itself takes the new height
// once, before growing or after shrinking, so that its edges never jump: a
// window resized at each frame would stutter and cost.

const duration = 200;
const easing = 'cubic-bezier(0.2, 0, 0, 1)';
// The smallest compact view (MiniMinHeight of the interface): the window does
// not shrink below it.
const minHeight = 75;

let frame: HTMLElement | null = null;
// The height of the frame when the switch began, 0 out of a switch.
let from = 0;
// Each switch cancels the steps of the previous one still under way.
let generation = 0;
let animating = false;
// A height asked meanwhile, sent once the frame reached the new one.
let queued: {height: number; fit: Fit} | null = null;
// The frame keeps the height of its view under a menu (holdMiniFrame).
let held = false;

type Fit = (height: number) => Promise<number | void>;

// React gives the element of the frame to the full window: leaving, it keeps
// none of the height set here, or that window would be cut at it.
export function setMiniFrame(element: HTMLElement | null) {
  if (!element && frame) {
    frame.style.height = '';
    held = false;
  }
  frame = element;
}

function still() { return matchMedia('(prefers-reduced-motion: reduce)').matches; }

// The window is about to show another view: the frame keeps its height until
// that of the new view is known.
export function beginMiniSwitch() {
  if (!frame || still()) return;
  generation++;
  const height = frame.getBoundingClientRect().height;
  for (const animation of frame.getAnimations()) animation.cancel();
  from = height;
  frame.style.height = `${height}px`;
}

// The new view comes in, once drawn: it fades in from slightly on the right.
export function enterMiniContent(content: HTMLElement | null) {
  if (!content || still()) return;
  content.animate([{opacity: 0, transform: 'translateX(12px)'}, {opacity: 1, transform: 'none'}], {duration, easing});
}

// Under a menu that overflows the view, the window is taller than it: the
// frame keeps the height of the view, the rest of the window transparent,
// until the menu closes and the window has shrunk back.
export function holdMiniFrame(view: number, overflows: boolean) {
  if (!frame || from || animating) { held = false; return; }
  const height = Math.max(view, minHeight);
  if (overflows || (held && window.innerHeight > height + 2)) {
    held = true;
    const style = `${Math.min(height, window.innerHeight)}px`;
    if (frame.style.height !== style) frame.style.height = style;
  } else if (held) {
    held = false;
    frame.style.height = '';
  }
}

// Fits the window to the height of the view: at once out of a switch, else
// after or before the frame goes there.
export function fitMiniHeight(height: number, fit: Fit) {
  if (animating && !from) { queued = {height, fit}; return; }
  if (!from || !frame) { void fit(height).catch(() => {}); return; }
  const start = from, current = generation, element = frame;
  from = 0;
  animating = true;
  const release = () => {
    if (current !== generation) return;
    for (const animation of element.getAnimations()) animation.cancel();
    element.style.height = '';
    animating = false;
    const next = queued;
    queued = null;
    if (next) fitMiniHeight(next.height, next.fit);
  };
  const move = (to: number) => element.animate([{height: `${start}px`}, {height: `${to}px`}], {duration, easing, fill: 'forwards'}).finished;
  void (async () => {
    if (height > start) {
      // Growing: the window first, its new bottom transparent while the frame
      // goes down to it.
      const to = (await fit(height).catch(() => undefined)) || height;
      if (current !== generation) return;
      element.style.height = `${start}px`;
      await move(to).catch(() => {});
      release();
      return;
    }
    // Shrinking: the frame first, then the window, which the frame follows
    // once the window has its new height.
    const to = Math.max(height, minHeight);
    if (to < start) await move(to).catch(() => {});
    if (current !== generation) return;
    element.style.height = `${to}px`;
    for (const animation of element.getAnimations()) animation.cancel();
    await fit(height).catch(() => {});
    if (current !== generation) return;
    if (Math.abs(window.innerHeight - to) > 1) {
      await new Promise<void>(resolve => {
        const done = () => { window.removeEventListener('resize', done); resolve(); };
        window.addEventListener('resize', done);
        setTimeout(done, 150);
      });
    }
    release();
  })();
}
