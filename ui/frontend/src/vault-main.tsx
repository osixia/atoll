import './wails';
import { VaultPage } from './components/vault-page';
import { InstallWindow } from './components/install-page';
import { StartOff } from './components/start-off';
import { PowerKeyDialog } from './components/power-key-dialog';
import { mount } from './mount';
import { hiddenPage } from './lib/page-visibility';
import { restDecorations, unattendedRest, wakeDecorations } from './hooks/use-decorations';

// The window of the vault, before the interface (cmd/osixia-atoll-ui vault.go):
// shown at once, unlike the window of the interface, which a bar opens.
// Over the whole screen, it is never resized: the edges Wails gives a page
// of its own show the resize cursor at its top and bottom, off as for the
// bars (mount.tsx).
const internal = (window as unknown as {_wails?: {setResizable?: (value: boolean) => void}})._wails;
if (internal?.setResizable) {
  const setResizable = internal.setResizable;
  Object.defineProperty(internal, 'setResizable', {value: () => setResizable(false)});
  setResizable(false);
}
// The start screen left alone turns the computer off: the keys and clicks
// told, on every screen of the start (start-off.tsx); its last minute,
// under their pane. Not the window of the installation of our ISO
// (?install, cmd/osixia-atoll-ui install.go), which waits for its choices.
// Both ask « Éteindre ? » at the power key (power-key-dialog.tsx).
if (new URLSearchParams(location.search).has('install')) mount(() => <><InstallWindow/><PowerKeyDialog install/></>);
else mount(() => <><VaultPage/><StartOff/><PowerKeyDialog/></>);
// Nobody uses it yet: its waves rest after a while without a key nor the
// mouse, with those of its veils on the other screens: used, one screen
// wakes them all (VaultAPI.Wake), told back by an event.
const wails = (window as unknown as {wails?: {
  Call: {ByName(name: string): Promise<unknown>};
  Events: {On(name: string, callback: () => void): () => void};
}}).wails;
wails?.Events.On('waves-wake', () => { wakeDecorations(true); });
restDecorations(unattendedRest, wails && (() => void wails.Call.ByName('main.VaultAPI.Wake').catch(() => {})));
document.documentElement.classList.remove(...hiddenPage);
document.documentElement.removeAttribute('data-waves-out');
