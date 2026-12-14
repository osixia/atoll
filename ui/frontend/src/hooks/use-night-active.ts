import { useEffect, useState } from 'react';
import type { NightLight } from '@/bridge';

// Whether the night light warms the screens at this time of day, in minutes
// after midnight. A schedule may go past midnight.
type Hours = Pick<NightLight, 'mode' | 'from' | 'to'>;

export function nightActive(night: Hours | undefined, minutes: number): boolean {
  if (night?.mode === 'always') return true;
  if (night?.mode !== 'schedule' || night.from === night.to) return false;
  return night.from < night.to
    ? minutes >= night.from && minutes < night.to
    : minutes >= night.from || minutes < night.to;
}

// A late timer after a sleep or a change of the clock is caught up by then.
const longestWait = 10 * 60_000;

const minutesNow = () => { const now = new Date(); return now.getHours() * 60 + now.getMinutes(); };

// Follows a schedule with one timer, set to its next change; no timer unless
// the night light follows one.
export function useNightActive(night: NightLight | undefined): boolean {
  const [active, setActive] = useState(() => nightActive(night, minutesNow()));
  const mode = night?.mode, from = night?.from ?? 0, to = night?.to ?? 0;
  useEffect(() => {
    const current: Hours | undefined = mode ? {mode, from, to} : undefined;
    setActive(nightActive(current, minutesNow()));
    if (mode !== 'schedule') return;
    let timer: ReturnType<typeof setTimeout>;
    const follow = () => {
      const now = new Date();
      const minutes = now.getHours() * 60 + now.getMinutes();
      setActive(nightActive(current, minutes));
      const until = Math.min(...[from, to].map(edge => (edge - minutes + 1440 - 1) % 1440 + 1));
      const wait = until * 60_000 - now.getSeconds() * 1000 - now.getMilliseconds();
      timer = setTimeout(follow, Math.min(wait, longestWait));
    };
    follow();
    return () => clearTimeout(timer);
  }, [mode, from, to]);
  return active;
}
