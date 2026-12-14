// Wails 3 gives the page window.wails (/wails/runtime.js, loaded before the
// page): the methods of the Go services are called by their name, package
// path, type and method, and the events come with their data. This gives the
// pages the same window.go and window.runtime as before. A bar process binds
// only BarAPI: its windows open on /bar.html?bar. Without Wails, as in the browser
// preview, nothing is defined.
type Wails = {
  Call: { ByName(name: string, ...args: unknown[]): Promise<unknown> };
  Events: { On(name: string, callback: (event: { data: unknown }) => void): () => void };
  Clipboard: { SetText(text: string): Promise<void> };
};

const groupedBar = new URLSearchParams(location.search).has('group');
const barService = groupedBar ? 'main.ScreenAPI' : 'github.com/osixia/atoll/ui/internal/desktop.BarAPI';

const wails = (window as unknown as { wails?: Wails }).wails;

function service(name: string): unknown {
  return new Proxy({}, {
    get: (_target, method) => typeof method === 'string' && method !== 'then'
      ? (...args: unknown[]) => wails!.Call.ByName(`${name}.${method}`, ...args)
      : undefined,
  });
}

if (wails) {
  const desktop = 'github.com/osixia/atoll/ui/internal/desktop';
  const bar = new URLSearchParams(location.search).has('bar');
  Object.assign(window, {
    go: {
      desktop: bar ? { BarAPI: service(barService) } : { API: service(`${desktop}.API`) },
      // The tool that creates islets (cmd/osixia-atoll-islet).
      main: { API: service('main.API') },
    },
    runtime: {
      EventsOn: (name: string, callback: (data: unknown) => void) => wails.Events.On(name, event => callback(event.data)),
      ClipboardSetText: (text: string) => wails.Clipboard.SetText(text).then(() => true, () => false),
    },
  });
}

// The errors of the page go to the log of the interface, for the assistance.
const errorService = new URLSearchParams(location.search).has('bar') ? barService : 'github.com/osixia/atoll/ui/internal/desktop.API';
export function reportPageError(message: string) {
  if (wails) void wails.Call.ByName(`${errorService}.PageError`, message).catch(() => {});
}
if (wails) {
  const report = reportPageError;
  // Event-driven diagnostics for the size jump seen when a monitor is
  // plugged. No page content or personal data is included, and identical
  // metrics are logged only once.
  let displayTimer: ReturnType<typeof setTimeout> | undefined;
  let lastDisplay = '';
  const displayMetrics = () => {
    clearTimeout(displayTimer);
    displayTimer = setTimeout(() => {
      const metrics = `display: page=${innerWidth}x${innerHeight} screen=${screen.width}x${screen.height} dpr=${devicePixelRatio} font=${getComputedStyle(document.documentElement).fontSize} viewport=${window.visualViewport?.scale ?? 1}`;
      if (metrics !== lastDisplay) { lastDisplay = metrics; report(metrics); }
    }, 100);
  };
  window.addEventListener('resize', displayMetrics);
  window.addEventListener('load', displayMetrics);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) displayMetrics(); });
  window.addEventListener('error', event => report(`${event.message} (${event.filename}:${event.lineno})`));
  window.addEventListener('unhandledrejection', event => report(String(event.reason instanceof Error ? event.reason.stack ?? event.reason.message : event.reason)));
}
