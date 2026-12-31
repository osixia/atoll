import { isIsletBackupsPanel, isletOfBackups, isIsletResourcesPanel, isIsletSettingsPanel, isletOfResources, isletOfSettings, type Panel } from '../bridge';
import { administrationPanels, advancedPanels, tabOf, tabs, trail } from '../navigation';

// How the full window goes from a page to another, without changing size: the
// content only moves, the menu, the header and the waves stay. From a tab of
// the header to another, it slides in their order, whatever the pages; within
// a tab, a card opens into its page, which grows slightly, and back out to
// the tab, it shrinks slightly; to a page beside, it rises slightly. The tabs
// of an islet slide in their order, its name and its actions staying
// (IsletPageLayout). Played with the Web Animations API, on opacity and
// transform only, which the compositor draws; the page can be used at once.

export type PageMotion = 'forward' | 'back' | 'into' | 'out' | 'beside';

const duration = 220;
const easing = 'cubic-bezier(0.2, 0, 0, 1)';

const frames: Record<PageMotion, Keyframe> = {
  forward: {opacity: 0, transform: 'translateX(24px)'},
  back: {opacity: 0, transform: 'translateX(-24px)'},
  into: {opacity: 0, transform: 'scale(0.97)'},
  out: {opacity: 0, transform: 'scale(1.03)'},
  beside: {opacity: 0, transform: 'translateY(8px)'},
};

function still() { return matchMedia('(prefers-reduced-motion: reduce)').matches; }

// The tabs of a page: the islet of its permissions, its backups or its resources, else
// the page itself, the overview of an islet among them. The islets that
// come with Osixia Atoll (debian, internet…) are not islet-… panels:
// isIsletPanel does not tell them.
export function tabsOf(panel: Panel): string {
  if (advancedPanels.includes(panel) || administrationPanels.includes(panel)) return 'advanced';
  if (isIsletSettingsPanel(panel)) return isletOfSettings(panel);
  if (isIsletBackupsPanel(panel)) return isletOfBackups(panel);
  if (isIsletResourcesPanel(panel)) return isletOfResources(panel);
  return panel;
}

export function pageMotion(from: Panel, to: Panel): PageMotion {
  const step = tabs.indexOf(tabOf(to)) - tabs.indexOf(tabOf(from));
  if (step) return step > 0 ? 'forward' : 'back';
  if (trail(to).includes(from)) return 'into';
  if (trail(from).includes(to)) return 'out';
  return 'beside';
}

export function playPageMotion(element: Element | null | undefined, motion: PageMotion) {
  if (!element || still()) return;
  for (const animation of element.getAnimations()) animation.cancel();
  element.animate([frames[motion], {opacity: 1, transform: 'none'}], {duration, easing});
}

// The full window closes: its content (full-window, App.tsx) fades out
// before the page blanks and the window hides, the veil behind it, with
// its waves, staying a little longer. The returned function puts the
// content back, once the page is blank.
export async function fadeOutWindow(): Promise<() => void> {
  const frame = document.querySelector<HTMLElement>('[data-slot="full-window"]');
  if (!frame || still() || document.visibilityState !== 'visible') return () => {};
  const animation = frame.animate([{opacity: 1}, {opacity: 0}], {duration: 150, easing: 'cubic-bezier(0.4, 0, 1, 1)', fill: 'forwards'});
  await animation.finished.catch(() => {});
  return () => animation.cancel();
}

// The full window shows: its content appears in 80 ms, over the veil, almost
// there from the first frame. Short enough to feel immediate, only less
// abrupt; leaving stays slower (fadeOutWindow). The window maps as before:
// nothing waits for it. Not the compact views: it made them feel heavy.
export function fadeInWindow() {
  const frame = document.querySelector<HTMLElement>('[data-slot="full-window"]');
  if (!frame || still()) return;
  frame.animate([{opacity: 0}, {opacity: 1}], {duration: 80, easing: 'cubic-bezier(0, 0, 0.2, 1)'});
}

// The icon of an islet floats when its page opens, as an islet on the water
// a wave lifts: raised a little, tilted one way then the other, back flat.
// A whole movement of the element, whatever its drawing or its picture.
// The menu plays the same on hover (osixia-atoll-float, styles.css).
// Not again from one of its tabs to another: each tab builds its header
// anew, right after the former left (left).
let left: {islet: string; at: number} | null = null;
export function floatIsletIcon(element: Element | null | undefined, islet: string) {
  const fromItsTab = left?.islet === islet && performance.now() - left.at < 500;
  if (!element || fromItsTab || still()) return;
  element.animate([
    {transform: 'none'},
    {transform: 'translateY(-2px) rotate(-6deg)', offset: 0.3},
    {transform: 'translateY(0) rotate(4deg)', offset: 0.6},
    {transform: 'none'},
  ], {duration: 700, easing: 'ease-in-out'});
}
export function isletIconLeft(islet: string) { left = {islet, at: performance.now()}; }
