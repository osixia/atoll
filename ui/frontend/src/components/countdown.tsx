import { useEffect, useState } from 'react';

// Seconds left before deadline (Unix milliseconds), 0 once passed; counted
// only while there is a deadline.
export function useCountdown(deadline: number) {
  const [, tick] = useState(0);
  useEffect(() => {
    if (!deadline) return;
    const timer = setInterval(() => tick(value => value + 1), 250);
    return () => clearInterval(timer);
  }, [deadline]);
  return Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
}

// The seconds before a change goes back by itself, or before what lead
// says, shown each second; a screen reader hears them only every ten
// seconds, and the last five, not to drown what the person is doing.
export function Countdown({remaining, lead = 'Retour automatique dans', className = 'text-sm tabular-nums'}: {remaining: number; lead?: string; className?: string}) {
  const spoken = remaining > 0 && (remaining % 10 === 0 || remaining <= 5) ? `${lead} ${remaining} secondes.` : '';
  const [said, setSaid] = useState('');
  useEffect(() => { if (spoken) setSaid(spoken); }, [spoken]);
  return <>
    <p aria-hidden className={className}>{lead} {remaining} s.</p>
    <p role="status" className="sr-only">{said}</p>
  </>;
}
