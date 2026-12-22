import { Component, type ErrorInfo, type ReactNode } from 'react';
import { TriangleAlert } from 'lucide-react';
import { Button } from './ui/button';
import { Card } from './ui/card';
import { hiddenPage } from '../lib/page-visibility';
import { reportPageError } from '../wails';

// A page whose drawing fails (an exception, or React stopping a loop of
// updates, error #185, seen on 18 novembre 2026) stays blank or frozen until
// the interface restarts. The guard writes it in the log of the interface,
// with the components where it happened, then loads the page again: it asks
// its state back at its start and shows itself if its window shows, the
// person finding where it was, a dialog open aside. A page failing again
// within crashWindow after being loaded again stops there: it says so, with
// « Réessayer », instead of blinking. The errors outside the drawing (a
// click, a wait) do not break the page; wails.ts writes them already.
const crashKey = 'osixia-atoll-page-crash';
const crashWindow = 10_000;

function lastCrash(): number {
  try {
    return Number(sessionStorage.getItem(crashKey)) || 0;
  } catch {
    return 0;
  }
}

function keepCrash(at: number | null) {
  try {
    if (at === null) sessionStorage.removeItem(crashKey);
    else sessionStorage.setItem(crashKey, String(at));
  } catch {
    // Without storage, a page failing again loads again: bounded by the
    // time a load takes, never a tight loop.
  }
}

export class PageGuard extends Component<{ children: ReactNode }, { failed: boolean; kept: boolean }> {
  state = { failed: false, kept: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    const where = (info.componentStack ?? '').trim().split('\n').slice(0, 6).map(line => line.trim()).join(' < ');
    reportPageError(`page failed: ${error.message}${where ? ` (in ${where})` : ''}`);
    const now = Date.now();
    if (now - lastCrash() < crashWindow) {
      reportPageError('page failed again just after being loaded again: kept as is');
      // Shown even while the page waits to be revealed.
      document.documentElement.classList.remove(...hiddenPage);
      document.documentElement.removeAttribute('data-waves-out');
      this.setState({ kept: true });
      return;
    }
    keepCrash(now);
    location.reload();
  }

  render() {
    if (!this.state.failed) return this.props.children;
    // Nothing until loaded again.
    if (!this.state.kept) return null;
    return <PageFailure retry={() => { keepCrash(null); location.reload(); }}/>;
  }
}

// Keep this independent of the page that failed, including its background
// and state. The same guard also runs in the 28px bar.
export function PageFailure({retry}: {retry: () => void}) {
  return <main className="flex h-dvh overflow-auto bg-black text-foreground bg-radial-[at_50%_0%] from-primary/25 to-transparent">
    <Card role="alert" className="m-auto w-[calc(100%-2rem)] max-w-lg items-center gap-6 rounded-[28px] border-foreground/12 bg-foreground/[0.06] px-6 py-8 text-center shadow-2xl shadow-black/50 short-window:w-full short-window:flex-row short-window:justify-center short-window:gap-3 short-window:border-0 short-window:bg-transparent short-window:p-0">
      <span aria-hidden className="osixia-gradient -mt-20 flex size-24 items-center justify-center rounded-full text-white shadow-lg ring-[6px] ring-black/60 [@media(max-height:359px)]:hidden"><TriangleAlert className="size-10"/></span>
      <h1 className="text-3xl font-bold tracking-tight text-balance short-window:text-sm">Un problème est survenu.</h1>
      <Button size="lg" className="px-8 short-window:h-6 short-window:px-3" onClick={retry}>Réessayer</Button>
    </Card>
  </main>;
}
