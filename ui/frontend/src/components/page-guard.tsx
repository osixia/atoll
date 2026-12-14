import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Button } from './ui/button';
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
    return (
      <div className="flex h-full min-h-0 flex-col items-center justify-center gap-3 p-4 text-center text-sm">
        <p>Un problème est survenu.</p>
        <Button onClick={() => { keepCrash(null); location.reload(); }}>Réessayer</Button>
      </div>
    );
  }
}
