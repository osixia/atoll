import { Window } from 'happy-dom';
import { act, type ReactNode } from 'react';
import { createRoot, type Root } from 'react-dom/client';

// A simulated page for the tests of the interface (test.mjs): the globals a
// component expects in WebKit, taken from happy-dom. Imported first by
// every test.
const window = new Window({url: 'http://localhost/'});
const globals = ['window', 'document', 'location', 'navigator', 'Node', 'Element', 'HTMLElement', 'HTMLInputElement', 'HTMLButtonElement',
  'SVGElement', 'Text', 'DocumentFragment', 'Event', 'CustomEvent', 'KeyboardEvent', 'InputEvent', 'MouseEvent', 'PointerEvent', 'FocusEvent',
  'MutationObserver', 'ResizeObserver', 'IntersectionObserver', 'NodeFilter', 'localStorage', 'getComputedStyle', 'requestAnimationFrame', 'cancelAnimationFrame', 'matchMedia'];
// Every element class too (HTMLTextAreaElement, SVGTitleElement…), for the
// checks of type the page and its libraries make.
const elements = Object.getOwnPropertyNames(window).filter(name => /^(HTML|SVG)\w*Element$/.test(name));
for (const name of [...globals, ...elements]) {
  const value = (window as unknown as Record<string, unknown>)[name];
  Object.defineProperty(globalThis, name, {value: typeof value === 'function' && /^[a-z]/.test(name) ? value.bind(window) : value, configurable: true, writable: true});
}
(globalThis as {IS_REACT_ACT_ENVIRONMENT?: boolean}).IS_REACT_ACT_ENVIRONMENT = true;
// await act(async () => …) waits through a MessageChannel React opens and
// never closes (it cannot reach Node's setImmediate from the bundle): its
// open port kept the tests alive after they passed. Each channel here
// closes once its message is read, as React posts only one.
const NativeMessageChannel = globalThis.MessageChannel;
class OneMessageChannel {
  port2: MessagePort;
  port1: {onmessage: ((event: MessageEvent) => void) | null};
  constructor() {
    const channel = new NativeMessageChannel();
    this.port2 = channel.port2;
    this.port1 = {set onmessage(callback: ((event: MessageEvent) => void) | null) {
      channel.port1.onmessage = callback && (event => { channel.port1.close(); callback(event); });
    }, get onmessage() { return null; }};
  }
}
Object.defineProperty(globalThis, 'MessageChannel', {value: OneMessageChannel, configurable: true, writable: true});

// Renders ui in a fresh container; rerender changes it, unmount removes it.
export function render(ui: ReactNode) {
  const container = document.createElement('div');
  document.body.append(container);
  let root: Root;
  act(() => { root = createRoot(container); root.render(ui); });
  return {
    container,
    rerender(next: ReactNode) { act(() => root.render(next)); },
    unmount() { act(() => root.unmount()); container.remove(); },
  };
}
