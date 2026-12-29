import { fitMiniHeight, holdMiniFrame } from '@/lib/mini-switch';

// The height the content of a compact view needs. The view fills the window
// and its lists scroll within it: the window height, less the free space
// at the bottom of the view and of its lists, plus what they hide. Every
// length is measured unrounded: at the zoom of the screen, the window is a
// fraction of a pixel of the page high, which innerHeight and clientHeight
// round; mixed with the rest, the measure changed with the height of the
// window, and the window went up and down a pixel without end.
function contentHeight() {
  const main = document.querySelector('main');
  // The view fills the window: its main, h-dvh, ends at its bottom.
  let height = main ? main.getBoundingClientRect().bottom : window.innerHeight;
  const last = main?.lastElementChild;
  // Negative when the content overflows the view, scrolled or not.
  if (main && last) height -= main.getBoundingClientRect().bottom - parseFloat(getComputedStyle(main).paddingBottom) - (last.getBoundingClientRect().bottom + main.scrollTop);
  for (const viewport of document.querySelectorAll('[data-radix-scroll-area-viewport]')) {
    const content = viewport.firstElementChild;
    if (content instanceof HTMLElement) height += content.getBoundingClientRect().height - viewport.getBoundingClientRect().height;
  }
  // A dialog open over the view, the diagnostic of the network: the window
  // grows to show it whole, with the margin it keeps around it (DialogContent,
  // 1rem each side), and shrinks back once it closes.
  for (const dialog of document.querySelectorAll('[role="dialog"]')) {
    if (dialog instanceof HTMLElement) height = Math.max(height, dialog.scrollHeight + dialog.offsetHeight - dialog.clientHeight + 32);
  }
  // Rounding errors of a hundredth of a pixel do not add a pixel.
  return Math.ceil(height - 0.01);
}

// The height a menu open over the view needs, below its button: the window
// alone grows to show it whole, the view keeping its height above it. In
// layout pixels: the menu is scaled while it comes in. Closing, it counts
// until it left: the window shrinking under it would move it.
function menuHeight() {
  let height = 0;
  for (const menu of document.querySelectorAll('[data-slot="dropdown-menu-content"]')) {
    const button = document.getElementById(menu.getAttribute('aria-labelledby') ?? '');
    if (!(menu instanceof HTMLElement) || !button) continue;
    height = Math.max(height, button.getBoundingClientRect().bottom + menu.scrollHeight + menu.offsetHeight - menu.clientHeight + menuMargin);
  }
  return Math.ceil(height);
}
// Between the button and the menu (DropdownMenuContent, 4), then under it,
// for its shadow (menuSurface), which the window would cut.
const menuMargin = 52;

// The window of a compact view follows, until stopped, the height its
// content needs. At each opening, the interface waits for this height to
// show the window (App.show): sent at once, even unchanged, without waiting
// for a frame, which a hidden window does not draw.
export function followMiniHeight(fit: (height: number) => Promise<number | void>) {
  let frame = 0, sent = 0;
  const send = () => {
    const view = contentHeight(), height = Math.max(view, menuHeight());
    holdMiniFrame(view, height > view);
    if (height === sent) return;
    sent = height;
    fitMiniHeight(height, fit);
  };
  const measure = () => {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(send);
  };
  const resize = new ResizeObserver(measure);
  resize.observe(document.documentElement);
  const mutation = new MutationObserver(measure);
  mutation.observe(document.body, {childList: true, subtree: true, characterData: true, attributes: true});
  send();
  return () => { cancelAnimationFrame(frame); resize.disconnect(); mutation.disconnect(); };
}
