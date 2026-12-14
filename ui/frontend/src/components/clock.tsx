import { useEffect, useState } from 'react';

const day = new Intl.DateTimeFormat('fr-FR', {weekday: 'long', day: 'numeric', month: 'long'});
const time = new Intl.DateTimeFormat('fr-FR', {hour: '2-digit', minute: '2-digit'});

// The date and the time of this computer, as « Mercredi 12 novembre ·
// 14:32 », updated at each minute, only while it shows. In À propos
// only, its page and its window: what the help desk may ask, when a clock
// seems wrong.
export function Clock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = setTimeout(() => setNow(new Date()), 60_000 - now.getSeconds() * 1000 - now.getMilliseconds());
    return () => clearTimeout(timer);
  }, [now]);
  const date = day.format(now);
  return <time dateTime={now.toISOString()} className="tabular-nums select-text">{date.charAt(0).toUpperCase() + date.slice(1)} · {time.format(now)}</time>;
}
