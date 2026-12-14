import { useEffect, useState } from 'react';
import { BatteryWarning, Clock } from 'lucide-react';
import type { BatteryGuard } from '@/bridge';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { fadeIn } from '@/components/code-kind-choice';
import { cn } from '@/lib/utils';

// The emergency shutdown that osixia-atoll-agent decided (ARCHITECTURE.md 10.3):
// the seconds left, plugging in cancels; then the islets closing. Nothing
// without it. Its clock ticks only while it shows, a minute at most.
// brief: the seconds alone, in a grey line under the pane, centred, where
// the screen already says the battery and to plug in.
// line: under the pane of the locked screen, one red line, centred.
// Both lines fade in when they appear and when their sentence changes, from
// the seconds to the islets closing (keyed by it), not at each second.
export function BatteryCountdown({guard, brief, line}: {guard?: BatteryGuard; brief?: boolean; line?: boolean}) {
  const [now, setNow] = useState(Date.now());
  const offAt = guard?.offAt ?? 0;
  useEffect(() => {
    if (!offAt) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [offAt]);
  const sentence = guard?.turningOff ? 'turningOff' : 'seconds';
  const said = (text: string) => <p key={sentence} role="alert" className={cn('mt-6 flex items-center justify-center gap-2.5 text-[15px] text-destructive tabular-nums', fadeIn)}>
    <BatteryWarning aria-hidden className="size-4 shrink-0"/>{text}
  </p>;
  if (guard?.turningOff && line) return said('Batterie presque vide : fermeture des îlots, puis l’ordinateur s’éteint.');
  // Brief, still the grey line: the islets close, then the computer turns off.
  if (guard?.turningOff && brief) return <p key={sentence} role="status" className={cn('mt-6 flex items-center justify-center gap-2.5 text-[15px] text-muted-foreground', fadeIn)}>
    <Clock aria-hidden className="size-4 shrink-0"/>Fermeture des îlots, puis l’ordinateur s’éteint.
  </p>;
  if (guard?.turningOff) return <Alert variant="destructive">
    <BatteryWarning/>
    <AlertTitle>Batterie presque vide</AlertTitle>
    <AlertDescription>Fermeture des îlots, puis l’ordinateur s’éteint.</AlertDescription>
  </Alert>;
  if (!offAt) return null;
  const seconds = Math.max(0, Math.ceil((offAt - now) / 1000));
  // Brief, the seconds in one grey line under the pane, centred, as the
  // other countdowns of the start: the screen already says the battery.
  if (brief) return <p key={sentence} role="alert" className={cn('mt-6 flex items-center justify-center gap-2.5 text-[15px] text-muted-foreground tabular-nums', fadeIn)}>
    <Clock aria-hidden className="size-4 shrink-0"/>L’ordinateur s’éteint dans {seconds} s.
  </p>;
  if (line) return said(`Batterie presque vide : l’ordinateur s’éteint dans ${seconds} s. Branchez-le pour l’éviter.`);
  return <Alert variant="destructive" role="alert">
    <BatteryWarning/>
    <AlertTitle>L’ordinateur s’éteint dans {seconds} s</AlertTitle>
    <AlertDescription>La batterie est presque vide. Branchez l’ordinateur pour l’éviter.</AlertDescription>
  </Alert>;
}
