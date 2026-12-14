import { useEffect, useRef, useState } from 'react';
import { Clock } from 'lucide-react';
import { fadeIn } from '@/components/code-kind-choice';
import { cn } from '@/lib/utils';

// The start screen left alone (ARCHITECTURE.md 6.0.1, « Écran laissé
// seul »): osixia-atoll-agent keeps the time and turns the computer off; this page
// only tells it a key or a click (StartOff), and shows the last minute,
// which any key or click cancels, under the pane of every screen of the
// start (StartOffLine), the emergency of the battery apart, which already
// says the computer turns off.
type Wails = {
  Call: {ByName(name: string, ...args: unknown[]): Promise<unknown>};
  Events: {On(name: string, callback: (event: {data: unknown}) => void): () => void};
};
interface View { startOffAt?: number; battery?: {offAt?: number; turningOff?: boolean} }
const wails = (window as unknown as {wails?: Wails}).wails;

// A key or a click is told at most every few seconds, but at once during
// the last minute: osixia-atoll-ui tells osixia-atoll-agent more rarely still.
const tellEvery = 5000;

export function StartOff() {
  const [view, setView] = useState<View | null>(null);
  const told = useRef(0);
  const offAt = view?.startOffAt ?? 0;
  useEffect(() => {
    if (!wails) return;
    void wails.Call.ByName('main.VaultAPI.State').then(v => setView(v as View));
    return wails.Events.On('vault', event => setView(event.data as View));
  }, []);
  useEffect(() => {
    if (!wails) return;
    const used = () => {
      if (!offAt && Date.now() - told.current < tellEvery) return;
      told.current = Date.now();
      void wails.Call.ByName('main.VaultAPI.Activity');
    };
    const options = {capture: true, passive: true};
    window.addEventListener('keydown', used, options);
    window.addEventListener('pointerdown', used, options);
    return () => {
      window.removeEventListener('keydown', used, options);
      window.removeEventListener('pointerdown', used, options);
    };
  }, [offAt]);
  return null;
}

// StartOffLine: the last minute, in one grey line under the pane, centred,
// as the other countdowns of the start (LockDeadline, BatteryCountdown
// brief), fading in when it appears and when its sentence changes, not at
// each second. Nothing while the battery says it already.
export function StartOffLine({offAt = 0, battery}: {offAt?: number; battery?: {offAt?: number; turningOff?: boolean}}) {
  const [now, setNow] = useState(Date.now());
  // Its clock ticks only during the last minute.
  useEffect(() => {
    if (!offAt) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [offAt]);
  if (!offAt || battery?.offAt || battery?.turningOff) return null;
  const seconds = Math.max(0, Math.ceil((offAt - now) / 1000));
  return <p key={seconds ? 'counting' : 'off'} role="alert" className={cn('mt-6 flex items-center justify-center gap-2.5 text-[15px] text-muted-foreground tabular-nums', fadeIn)}>
    <Clock aria-hidden className="size-4 shrink-0"/>{seconds ? `L’ordinateur s’éteint dans ${seconds} s. Appuyez sur une touche pour continuer.` : 'L’ordinateur s’éteint.'}
  </p>;
}
