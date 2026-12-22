import { hiddenPage } from './lib/page-visibility';
import { snapshotEvents } from './lib/snapshot-events';
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { beginMiniSwitch, enterMiniContent, fitMiniHeight, setMiniFrame } from './lib/mini-switch';
import { fadeInWindow, fadeOutWindow, pageMotion, playPageMotion, tabsOf } from './lib/page-motion';
import { LifeBuoy } from 'lucide-react';
import { isIsletResourcesPanel, isletOfResources, isletResources, isIsletPanel, isIsletSettingsPanel, isletOfSettings, isletSettings, api, viewKeys, onAudio, onBlank, onShutdownAsk, onDisplay, onPointer, onEnvironments, onFiles, onNetwork, onPower, onView, applyAudioUpdate, audioUpdateFromState, type AudioUpdate, type Device, type Panel, type State, type View } from './bridge';
import { administrationPanels, pageTitle, titles } from './navigation';
import { administrationShown } from './lib/admin';
import { pageIcons } from './components/page-icons';
import { replayLogo } from './components/osixia-atoll-logo';
import { PageTrail, SiteHeader } from './components/site-header';
import { MiniCable, MiniWiFi } from './components/mini-network';
import { MiniBluetooth, MiniIsletDevices } from './components/mini-devices';
import { MiniCamera } from './components/camera-control';
import { MiniAttention } from './components/osixia-atoll-bar';
import { MiniAdmin, MiniProtection, MiniUpdates } from './components/mini-states';
import { MiniEnergy } from './components/mini-energy';
import { MiniDisplay } from './components/mini-display';
import { groupName, groupOf } from './lib/environments';
import { MiniEnvironments } from './components/mini-environments';
import { MiniConnection } from './components/mini-connection';
import { NetworkDiagnostic } from './components/network-control';
import { MiniFiles } from './components/mini-files';
import { MiniClipboard } from './components/mini-clipboard';
import { MiniControl } from './components/mini-control';
import { LockScreen } from './components/lock-screen';
import { KeyboardWaitingCorner, waitingKeyboards } from './components/keyboard-waiting';
import { ShutdownOverlay } from './components/shutdown-screen';
import { Toaster } from './components/ui/sonner';
import { toast } from 'sonner';
import { ShutdownDialog, ShutdownView, ShutdownWindow } from './components/shutdown-dialog';
import { HomePage } from './components/pages/home';
import { AdvancedPage } from './components/pages/advanced';
import { KeyRequiredPrompt } from './components/pages/protection';
import { UpdatesPage, UpdateSearch } from './components/pages/updates';
import { SettingsPage } from './components/pages/settings';
import { SoundPage } from './components/pages/sound';
import { NetworkPage } from './components/pages/network';
import { EnergyPage } from './components/pages/energy';
import { ScreenPage } from './components/pages/screen';
import { DevicesPage } from './components/pages/devices';
import { InputPage } from './components/pages/input';
import { AboutPage, MiniAbout } from './components/pages/about';
import { EnvironmentResourcesPage, EnvironmentPage, EnvironmentSettingsPage } from './components/pages/environment';
import { IsletPageLayout } from './components/islet-page-layout';
import { Placeholder } from './components/pages/placeholder';
import { Alert, AlertDescription } from './components/ui/alert';
import { Skeleton } from './components/ui/skeleton';
import { outlinedCards } from './components/vault-page';
import { isReaderKeys, startScreenReader } from './lib/screen-reader';
import { statusWords } from './lib/reader-status';
import { cn } from './lib/utils';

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

// The window shows its last frame again when it is mapped: before it hides,
// the page shows nothing, and shows the next view once drawn. Only the frame
// of the full window fades, in 80 ms as it shows and 150 ms as it closes
// (lib/page-motion): a fade of the whole page cut the edges of the window.
// The page starts hidden too (main.tsx).

// Its waves leave at once with it, to rise again, layer by layer, as on
// the veil, when the page shows (data-waves-out, styles.css).
let pageRevision = 0;
function blankPage() {
  pageRevision++;
  if (pendingReveal) document.removeEventListener('visibilitychange', pendingReveal);
  pendingReveal = null;
  document.documentElement.classList.add(...hiddenPage);
  document.documentElement.setAttribute('data-waves-out', '');
}
// The page shows its view once the window is mapped, which the interface
// does after the view is sent (veilDelay), and once a first frame is drawn.
let pendingReveal: (() => void) | null = null;
// Put the focus inside views opened from the keyboard and compact views
// opened while the screen reader is active.
const focusable = 'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
function focusView(revision: number) {
  requestAnimationFrame(() => requestAnimationFrame(() => {
    if (revision !== pageRevision) return;
    const view = document.querySelector('main');
    if (!view || view.contains(document.activeElement)) return;
    const first = [...view.querySelectorAll<HTMLElement>(focusable)].find(el => el.tabIndex >= 0 && !el.matches(':disabled') && el.getClientRects().length > 0);
    if (first) first.focus();
    else {
      view.tabIndex = -1;
      view.focus();
    }
  }));
}

function reveal() {
  const revision = pageRevision;
  if (pendingReveal) document.removeEventListener('visibilitychange', pendingReveal);
  pendingReveal = null;
  const start = () => requestAnimationFrame(() => requestAnimationFrame(() => {
    if (revision !== pageRevision) return;
    if (document.documentElement.classList.contains('opacity-0')) {
      fadeInWindow();
      replayLogo(document);
    }
    document.documentElement.classList.remove(...hiddenPage);
    document.documentElement.removeAttribute('data-waves-out');
  }));
  if (document.visibilityState === 'visible') { start(); return; }
  pendingReveal = () => {
    if (document.visibilityState !== 'visible') return;
    document.removeEventListener('visibilitychange', pendingReveal!);
    pendingReveal = null;
    start();
  };
  document.addEventListener('visibilitychange', pendingReveal);
}

export default function App() {
  const [state, setState] = useState<State | null>(null);
  const [panel, setPanel] = useState<Panel>('sound');
  const [view, setView] = useState<View>('mini');
  const [device, setDevice] = useState<Device>('control');
  const [busy, setBusy] = useState(false);
  // A press of the power key, until the dialog to turn off opens.
  const [shutdownAsked, setShutdownAsked] = useState(false);
  // Each opening of the question asked alone starts it afresh.
  const [opening, setOpening] = useState(0);
  const [error, setError] = useState('');
  // The last failed action, shown in the window until the next action, a
  // change of page or of window, or until dismissed.
  const [failure, setFailure] = useState('');
  useEffect(() => window.runtime?.EventsOn('audio:output-failed', () => {
    setFailure('Le son d’un îlot n’a pas pu être activé.');
  }), []);
  useEffect(() => window.runtime?.EventsOn('environments:memory-kill', value => {
    if (typeof value === 'string') setFailure(`« ${value} » s’est fermé faute de mémoire, ce qui n’était pas enregistré est perdu.`);
  }), []);
  const mounted = useRef(true);
  const navigated = useRef(false);
  const operation = useRef(false);
  const editing = useRef(false);
  const sequence = useRef(0);
  // A compact view comes in, the window shown (onView switched).
  const entering = useRef(false);
  const content = useRef<HTMLDivElement>(null);
  // The page the full window leaves, when the person goes to another
  // (navigate): the new one comes in by its place (lib/page-motion).
  const leaving = useRef<Panel | null>(null);
  const main = useRef<HTMLElement>(null);
  const focusPage = useRef<Panel | null>(null);
  const latestAudio = useRef<AudioUpdate | null>(null);

  async function refresh(): Promise<State | undefined> {
    const current = ++sequence.current;
    let next = await api().Snapshot();
    if (!mounted.current || current !== sequence.current) return undefined;
    const latest = latestAudio.current;
    if (latest && latest.audio.revision > next.audio.revision) next = applyAudioUpdate(next, latest);
    latestAudio.current = audioUpdateFromState(next);
    setState(next);
    if (!navigated.current) { setPanel(next.panel); setView(next.view); setDevice(next.device); }
    return next;
  }

  useEffect(() => {
    mounted.current = true;
    // Built, the page says so: WebKit does not always tell its load finished,
    // and a window never shown runs no animation frame.
    void api().Loaded().catch(() => {});
    const offAudio = onAudio(update => {
      if (latestAudio.current && update.audio.revision < latestAudio.current.audio.revision) return;
      latestAudio.current = update;
      setState(current => current ? applyAudioUpdate(current, update) : current);
    });
    const updates = snapshotEvents(refresh, () => document.hidden);
    const offView = onView((nextView, nextPanel, nextDevice, switched, keys) => {
      const revision = ++pageRevision;
      navigated.current = true;
      // The window stays: the frame keeps its height until the new view
      // gives its own, and the content comes in (lib/mini-switch).
      if (switched) { beginMiniSwitch(); entering.current = true; }
      setView(nextView); setPanel(nextPanel); setDevice(nextDevice);
      setFailure('');
      setOpening(n => n + 1);
      void updates.now().catch(e => setFailure(e instanceof Error ? e.message : String(e))).finally(() => {
        if (revision !== pageRevision) return;
        reveal();
        if (keys || nextView === 'mini' && latestState.current?.screenReader) focusView(revision);
      });
    });
    // Locked, the locked screen alone shows: the press asks nothing, and
    // no question waits behind it to show, and count down, once unlocked.
    const offShutdown = onShutdownAsk(() => { if (!latestState.current?.lock.phase) setShutdownAsked(true); });
    const offBlank = onBlank(async fade => {
      // Hidden, the window drops the question of the power key: shown
      // again, it does not count down out of sight.
      setShutdownAsked(false);
      // Closed, the full window fades out first (lib/page-motion).
      const restore = fade ? await fadeOutWindow() : () => {};
      blankPage();
      restore();
      requestAnimationFrame(() => requestAnimationFrame(() => void api().Blanked().catch(() => {})));
    });
    // Shown without a view change, for example before the page was ready.
    const onVisible = () => {
      if (document.visibilityState !== 'visible') return;
      updates.resume();
      const revision = pageRevision;
      setTimeout(() => { if (revision === pageRevision) reveal(); }, 300);
    };
    document.addEventListener('visibilitychange', onVisible);
    const offNetwork = onNetwork(lockChanged => {
      if (lockChanged) void updates.now().catch(() => {});
      else updates.changed();
    });
    const offPower = onPower(updates.changed);
    const offDisplay = onDisplay(updates.changed);
    const offPointer = onPointer(updates.changed);
    const offEnvironments = onEnvironments(updates.changed);
    const offFiles = onFiles(updates.changed);
    // Audio, simulated network transitions and screen changes are pushed by
    // events; the other settings only change through the interface, which
    // refreshes after each action.
    // The window starts hidden: the first view shows on the first view change,
    // or at once when the window shows already, shown at startup before the
    // page was ready to receive that change.
    const initialRevision = pageRevision;
    void updates.now().then(next => { if (initialRevision === pageRevision && next?.visible) reveal(); }).catch(e => setError(String(e)));
    return () => {
      updates.stop();
      mounted.current = false; offAudio(); offView(); offBlank(); offShutdown(); offNetwork(); offPower(); offDisplay(); offPointer(); offEnvironments(); offFiles();
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, []);

  // The screen reader: on, the page says what has the focus; Alt and S
  // turn it on or off from the page (lib/screen-reader.ts).
  const reader = !!state?.screenReader;
  // The state now, for the reader, which says the battery and the
  // connection when asked.
  const latestState = useRef(state);
  latestState.current = state;
  // A lock drops the question of the power key asked before it.
  const lockPhase = state?.lock.phase;
  useEffect(() => { if (lockPhase) setShutdownAsked(false); }, [lockPhase]);
  useEffect(() => {
    if (!reader) return;
    return startScreenReader((text, interrupt) => void api().Speak(text, interrupt).catch(() => {}), document,
      () => latestState.current ? statusWords(latestState.current) : '');
  }, [reader]);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (!isReaderKeys(event)) return;
      event.preventDefault();
      void api().SetScreenReader(!reader).catch(() => {});
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [reader]);
  // Alt and 1, 2 or 3 go to « Afficher », the Control centre or the full
  // window, or close the one shown, read by the page only: in an islet, the keys are the islet's.
  // Not Windows: WebKitGTK never gives it as held with the next key.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey ? viewKeys[event.code] : undefined;
      if (!target) return;
      event.preventDefault();
      void api().OpenView(target).catch(() => {});
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  // Escape closes a compact view (« Afficher », the Control centre…), as it
  // does the full window (SiteHeader), unless it closes first a dialog, a
  // menu or a list open in it, or a field keeps it.
  useEffect(() => {
    if (view !== 'mini') return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) return;
      if (document.querySelector('[role="dialog"], [role="alertdialog"], [role="menu"], [role="listbox"], [data-radix-popper-content-wrapper]')) return;
      void api().Close().catch(() => {});
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [view]);
  const contrast = state?.highContrast;
  useEffect(() => {
    if (contrast) document.documentElement.dataset.contrast = 'high';
    else delete document.documentElement.dataset.contrast;
  }, [contrast]);
  // A click outside a compact view, in an environment or another window,
  // closes it: the window loses the focus.
  useEffect(() => {
    if (view !== 'mini') return;
    const onBlur = () => void api().Dismiss().catch(() => {});
    window.addEventListener('blur', onBlur);
    return () => window.removeEventListener('blur', onBlur);
  }, [view]);
  // The views have rounded corners: the window is transparent and the page
  // paints its background. The compact views are slightly translucent over
  // the environment; the compositor cannot blur it behind them.
  useEffect(() => {
    document.body.classList.add('bg-transparent');
  }, []);
  // The veils follow the page of the full view, for the colour of their
  // waves.
  useEffect(() => {
    if (view === 'full') void api().ShowPanel(panel).catch(() => {});
  }, [view, panel]);
  // A compact view fits its content: the window follows the height it
  // needs, within a minimum and a maximum, as the content changes.
  const ready = !!state;
  useEffect(() => {
    if (view !== 'mini' || !ready) return;
    let frame = 0, sent = 0;
    const send = () => {
      const height = contentHeight();
      if (height === sent) return;
      sent = height;
      fitMiniHeight(height, value => api().FitMini(device, value));
    };
    const measure = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(send);
    };
    const resize = new ResizeObserver(measure);
    resize.observe(document.documentElement);
    const mutation = new MutationObserver(measure);
    mutation.observe(document.body, {childList: true, subtree: true, characterData: true, attributes: true});
    // At each opening, the interface waits for this height to show the
    // window (App.show): sent at once, even unchanged, without waiting for a
    // frame, which a hidden window does not draw.
    send();
    return () => { cancelAnimationFrame(frame); resize.disconnect(); mutation.disconnect(); };
  }, [view, device, ready, opening]);
  // Another compact view, the window shown: once drawn, it comes in.
  useLayoutEffect(() => {
    if (!entering.current || view !== 'mini') return;
    entering.current = false;
    enterMiniContent(content.current);
  }, [view, device, opening]);
  // Another page of the full window: it starts at its top and comes in; the
  // tabs of an islet move only their content (IsletPageLayout).
  useLayoutEffect(() => {
    const from = leaving.current;
    leaving.current = null;
    if (focusPage.current === panel && view === 'full') focusPageTitle();
    focusPage.current = null;
    if (!from || from === panel || view !== 'full') return;
    main.current?.scrollTo({top: 0});
    if (tabsOf(panel) === tabsOf(from)) return;
    playPageMotion(main.current, pageMotion(from, panel));
  }, [panel, view]);

  // Runs an action, one at a time, the interface busy meanwhile. An action on
  // the environments (free), which can take a while, leaves the rest of the
  // interface free: the environments say their operation under way, and the
  // host refuses a second one.
  async function run(action: () => Promise<void>, {free = false}: {free?: boolean} = {}) {
    if (!free) {
      if (operation.current) return;
      operation.current = true;
      setBusy(true);
    }
    setFailure('');
    try { await action(); await refresh(); }
    catch (e) { setFailure(e instanceof Error ? e.message : String(e)); await refresh().catch(() => {}); }
    finally { if (!free) { operation.current = false; if (mounted.current) setBusy(false); } }
  }
  const onEditing = (value: boolean) => { editing.current = value; };
  const [deviceRules, setDeviceRules] = useState(false);
  // A failure belongs to the page or the window it happened in: another
  // one starts without it.
  function navigate(next: Panel) { if (next !== panel) leaving.current = panel; navigated.current = true; setPanel(next); setFailure(''); setDeviceRules(false); }
  function focusPageTitle() {
    const title = main.current?.querySelector<HTMLElement>('h1') ?? main.current;
    if (!title) return;
    title.tabIndex = -1;
    title.focus();
  }
  function navigateFromSidebar(next: Panel, keyboard = false) {
    if (keyboard && next === panel) focusPageTitle();
    focusPage.current = keyboard && next !== panel ? next : null;
    navigate(next);
  }
  // The page of the devices, its advanced settings open and in view.
  // The page of an islet that left has nothing to show; a tab of the
  // administration, the administrator mode closed, neither.
  useEffect(() => {
    if (state && panel === 'sharing' && state.environments.length < 2) setPanel('protection');
    if (state && administrationPanels.includes(panel) && !administrationShown(state)) setPanel('protection');
    const islet = isIsletSettingsPanel(panel) ? isletOfSettings(panel) : isIsletResourcesPanel(panel) ? isletOfResources(panel) : panel;
    if (state && (isIsletPanel(islet) || isIsletSettingsPanel(panel) || isIsletResourcesPanel(panel)) && !state.environments.some(e => e.id === islet)) setPanel('home');
  }, [state, panel]);
  function openDeviceRules() { navigate('devices'); setDeviceRules(true); }

  // The failure shows as a toast, red, at the bottom right of the window, over the
  // content, until closed, the next action or a change of page or window.
  useEffect(() => {
    if (failure) toast.error(failure, {id: 'failure', duration: Infinity, onDismiss: () => setFailure('')});
    else toast.dismiss('failure');
  }, [failure]);
  const toaster = <Toaster theme="dark" position="bottom-right" richColors closeButton containerAriaLabel="Messages" toastOptions={{closeButtonAriaLabel: 'Masquer le message'}}/>;

  // The question of turning off or locking asked alone, over the veils.
  // Locked or turning off, the host shows the full window, which alone
  // draws the locked screen and that of the shutdown: neither this question
  // nor a compact view shows them meanwhile.
  if (view === 'dialog') return <>
    <ShutdownWindow key={opening} state={state} busy={busy} run={run}/>
    {toaster}
  </>;

  if (view === 'mini') {
    if (!state) return <div className="flex h-dvh items-center px-4"><Skeleton className="h-8 w-full"/></div>;
    // Without window border, a thin line around its rounded background sets
    // the compact view apart from the environment. The frame, background and
    // content, goes from the height of a view to that of the next when the
    // window stays (lib/mini-switch).
    return <>
      <div ref={setMiniFrame} className="fixed inset-x-0 top-0 h-full overflow-hidden rounded-xl">
        <div aria-hidden className="pointer-events-none absolute inset-0 rounded-xl border bg-background/95"/>
        <div ref={content} className="relative">{miniView(state)}</div>
      </div>
      {toaster}</>;
  }

  function miniView(state: State) {
    if (device === 'attention') return <MiniAttention state={state}/>;
    if (device === 'protection') return <MiniProtection state={state} busy={busy} run={run}/>;
    if (device === 'admin') return <MiniAdmin state={state} busy={busy} run={run}/>;
    if (device === 'updates') return <MiniUpdates state={state} busy={busy} run={run}/>;
    if (device === 'about') return <MiniAbout state={state} busy={busy} run={run}/>;
    if (device === 'camera') return <MiniCamera state={state} busy={busy} run={run}/>;
    if (device === 'wifi') return <MiniWiFi state={state} busy={busy} run={run}/>;
    if (device === 'cable') return <MiniCable state={state} busy={busy} run={run}/>;
    // The target usb opens the view « Périphériques » of the islet, USB and Bluetooth.
    if (device === 'usb') return <MiniIsletDevices state={state} busy={busy} run={run}/>;
    if (device === 'bluetooth') return <MiniBluetooth state={state} busy={busy} run={run}/>;
    if (device === 'energy') return <MiniEnergy state={state} busy={busy} run={run}/>;
    if (device === 'display') return <MiniDisplay state={state} busy={busy} run={run}/>;
    if (device === 'environment') return <MiniEnvironments state={state} busy={busy} run={run}/>;
    if (device === 'connection') return <MiniConnection state={state} busy={busy} run={run}/>;
    if (device === 'files') return <MiniFiles state={state} busy={busy} run={run}/>;
    if (device === 'clipboard') return <MiniClipboard state={state} busy={busy} run={run}/>;
    // Hidden, its choices are unmounted: a shutdown under way is cancelled,
    // as when the question is closed.
    if (device === 'shutdown') return state.visible ? <ShutdownView state={state} busy={busy} run={run}/> : null;
    // The sound and the microphone are in the Control centre.
    return <MiniControl state={state} busy={busy} run={run} onEditing={onEditing}/>;
  }

  let page: ReactNode = null;
  if (state) {
    switch (panel) {
      case 'home': page = <HomePage state={state} busy={busy} run={run} navigate={navigate}/>; break;
      case 'settings': page = <SettingsPage state={state} busy={busy} run={run} navigate={navigate}/>; break;
      case 'sound': page = <SoundPage state={state} busy={busy} run={run} onEditing={onEditing}/>; break;
      case 'network': page = <NetworkPage state={state} busy={busy} run={run}/>; break;
      case 'energy': page = <EnergyPage state={state} busy={busy} run={run}/>; break;
      case 'screen': page = <ScreenPage state={state} busy={busy} run={run}/>; break;
      case 'devices': page = <DevicesPage state={state} busy={busy} run={run} showRules={deviceRules}/>; break;
      case 'updates': page = <UpdatesPage state={state} busy={busy} run={run}/>; break;
      case 'protection': case 'sharing': case 'appearance':
      case 'organization': case 'computer': case 'persons': case 'transfer': case 'administration': page = <AdvancedPage panel={panel} state={state} busy={busy} run={run} navigate={navigate}/>; break;
      case 'input': page = <InputPage state={state} busy={busy} run={run}/>; break;
      case 'about': page = state && <AboutPage state={state} busy={busy} run={run} navigate={navigate}/>; break;
      case 'windows': page = <EnvironmentPage id={panel} state={state} busy={busy} run={run} navigate={navigate}/>; break;
      default: page = isIsletResourcesPanel(panel) ? <EnvironmentResourcesPage key={panel} id={isletOfResources(panel)} state={state} busy={busy} run={run}/>
        : isIsletSettingsPanel(panel) ? <EnvironmentSettingsPage id={isletOfSettings(panel)} state={state} busy={busy} run={run} openDeviceRules={openDeviceRules}/>
        : isIsletPanel(panel) ? <EnvironmentPage id={panel} state={state} busy={busy} run={run} navigate={navigate}/> : <Placeholder icon={pageIcons[panel] ?? LifeBuoy} title={titles[panel]} description=""/>;
    }
  }
  // The waves of the pages are in the colour of the interface, and in the
  // colour of the environment on its page.
  // The page of an islet, or that of its settings.
  const settingsOf = isIsletSettingsPanel(panel) ? isletOfSettings(panel) : isIsletResourcesPanel(panel) ? isletOfResources(panel) : undefined;
  const environment = state?.environments.find(e => e.id === (settingsOf ?? panel));
  // Its archipelago in the trail, leading to it on home; none when there
  // is only one: « Mes îlots » then leads straight to the islet.
  const archipelago = state && environment && new Set(state.environments.map(e => groupOf(state, e.id))).size > 1 ? {group: groupOf(state, environment.id), name: groupName(state, groupOf(state, environment.id))} : undefined;
  // The full view takes its screen under the bar, transparent: the veil of
  // its screen, or its background, shows its lights, its picture and its
  // waves, in the colour of the page (ARCHITECTURE.md 10.7), already there
  // as the window shows.
  // Locked or turning off, the window shows nothing else than its screen:
  // transparent over the veil, it would let the pages show through it.
  const covered = !!state?.lock.phase || !!state?.leaving;
  return <div data-slot="full-window" className="relative flex h-dvh flex-col overflow-hidden">
    {!covered && <>
    <SiteHeader panel={panel} navigate={navigateFromSidebar} state={state} busy={busy} run={run}/>
    {/* The power key pressed while the window shows: the complete question
        here, once. */}
    {shutdownAsked && <ShutdownDialog open mode="full" countdown state={state} busy={busy} run={run} onOpenChange={open => { if (!open) setShutdownAsked(false); }}/>}
      {/* The security key the policy imposes, asked once the space is
          open. */}
      {state && <KeyRequiredPrompt state={state} busy={busy} run={run}/>}
      <main ref={main} className={cn('relative min-h-0 flex-1 overflow-auto px-8 pt-4 pb-10', outlinedCards)}>
       <div className="mx-auto flex w-full max-w-6xl flex-col gap-6">
        <PageTrail panel={panel} title={environment?.name} archipelago={archipelago} navigate={navigate}/>
        {environment && state ? <IsletPageLayout environment={environment} panel={panel} state={state} busy={busy} run={run} navigate={navigate}>
          {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
          {page}
        </IsletPageLayout> : <>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h1 className="osixia-atoll-page-title flex items-center gap-2 text-3xl font-semibold tracking-tight">
              {pageTitle(panel)}
            </h1>
            {panel === 'updates' && state && <UpdateSearch state={state} busy={busy} run={run}/>}
            {panel === 'network' && state && <div className="ml-auto"><NetworkDiagnostic state={state} busy={busy} run={run}/></div>}
          </div>
          {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
          {!state && !error ? <Skeleton className="h-40 w-full"/> : page}
        </>}
       </div>
      </main>
      {/* A keyboard that waits, over the page: the window has the keyboard
          already. With the window closed, its compact view opens by itself
          (App.askDevice in osixia-atoll-ui). */}
      {state && <KeyboardWaitingCorner keyboards={waitingKeyboards(state.devices)} answer={(id, accept) => accept ? api().AcceptKeyboard(id) : api().RefuseKeyboard(id)}/>}
    </>}
    {state && <LockScreen state={state}/>}
    {state && <ShutdownOverlay state={state} busy={busy} run={run}/>}
    {toaster}
  </div>;
}
