import { Keyboard } from 'lucide-react';
import { Fragment, useState } from 'react';
import { asksKeyboard, type Peripheral } from '@/bridge';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

// A keyboard plugged in that waits for its answer (ARCHITECTURE.md
// 11.6.1): the same card at the top right of the screen, in the session,
// on the locked screen and on the window of the start, which never takes
// the keyboard: its code is typed on the new keyboard, whose keys
// osixia-atoll-agent reads, never the page; a click on « Utiliser », with a
// device already accepted, does as well. osixia-atoll-agent decides.

export interface WaitingKeyboard { id: string; code: string; typed: string; failures: number }

// The keyboards of the list of devices that wait for an answer, with their
// code or after too many wrong ones.
export const waitingKeyboards = (devices: Peripheral[]): WaitingKeyboard[] => devices
  .filter(d => asksKeyboard(d) && (!!d.code || !!d.failures))
  .map(d => ({id: d.id, code: d.code ?? '', typed: d.typed ?? '', failures: d.failures ?? 0}));

// The six digits of the code, the typed ones filled in violet: the person
// sees what the keyboard has typed, on the code itself.
function CodeSlots({code, typed}: {code: string; typed: number}) {
  return <div role="group" aria-label={`Code : ${code.slice(0, 3)} ${code.slice(3)}`} className="flex items-center justify-center gap-2">
    {code.split('').map((digit, i) => <Fragment key={i}>
      {i === 3 && <span aria-hidden className="mx-1 size-1.5 rounded-full bg-foreground/25"/>}
      <span aria-hidden className={cn('flex h-14 w-11 items-center justify-center rounded-xl border font-mono text-2xl font-medium transition-colors duration-200',
        i < typed ? 'border-primary bg-primary text-primary-foreground' : 'border-foreground/15 bg-foreground/[0.05]',
        i === typed && 'border-primary/70 ring-[3px] ring-primary/25')}>{digit}</span>
    </Fragment>)}
  </div>;
}

// The card of a keyboard that waits, opaque (no blur over the drifting
// waves). unlock: on the locked screen or the window of the start, where
// it serves only to open or unlock, and asks again once the session is
// open. answer gives the click to osixia-atoll-agent; its refusal shows in
// the card. Nothing takes the focus as it shows.
export function KeyboardWaiting({keyboard: k, unlock = false, answer}: {keyboard: WaitingKeyboard; unlock?: boolean; answer(accept: boolean): Promise<unknown>}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const reply = (accept: boolean) => {
    setBusy(true);
    setError('');
    answer(accept).catch(reason => setError(reason instanceof Error ? reason.message : String(reason))).finally(() => setBusy(false));
  };
  const typed = k.typed.length;
  return <div role="status" aria-label="Nouveau clavier" className="pointer-events-auto w-[400px] rounded-[24px] border border-foreground/12 bg-background/95 p-5 shadow-2xl shadow-black/60 motion-safe:animate-in motion-safe:fade-in motion-safe:slide-in-from-right-4 motion-safe:duration-300">
    <div className="flex items-start gap-3.5">
      {/* The disc of the cards of the installation (install-page.tsx, CardIcon). */}
      <span aria-hidden className="flex size-10 shrink-0 items-center justify-center rounded-full bg-linear-135 from-violet-400 via-primary to-indigo-700 text-white">
        <Keyboard className="size-5"/>
      </span>
      <div className="grid min-w-0 gap-0.5 pt-0.5">
        <h2 className="font-semibold">Nouveau clavier</h2>
        <p className="text-sm text-muted-foreground">{unlock ? 'Pour vous en servir ici, acceptez-le.' : 'Il n’écrit rien tant que vous ne l’acceptez pas.'}</p>
      </div>
    </div>
    {!k.code
      ? <p className="mt-5 rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm">Trop de codes erronés. Débranchez-le, puis rebranchez-le pour avoir un nouveau code.</p>
      : <div className="mt-5 grid gap-3">
        <CodeSlots code={k.code} typed={typed}/>
        <p className={cn('text-center text-sm', k.failures > 0 && !typed ? 'text-destructive' : 'text-muted-foreground')}>
          {k.failures > 0 && !typed ? 'Code erroné : tapez ce nouveau code.' : 'Tapez ce code sur le nouveau clavier.'}
        </p>
      </div>}
    {error && <p role="alert" className="mt-3 text-sm text-destructive">{error}</p>}
    {/* With a mouse, a click is enough. */}
    <div className="mt-4 flex items-center gap-2 border-t border-foreground/10 pt-4">
      <span className="mr-auto text-sm text-muted-foreground">Avec la souris :</span>
      <Button variant="ghost" size="sm" disabled={busy} onClick={() => reply(false)}>Refuser</Button>
      <Button size="sm" disabled={busy} onClick={() => reply(true)}>Utiliser</Button>
    </div>
  </div>;
}

// The card at the top right of the screen, under the bar's room or the
// header of the page, over whatever is there: the first keyboard that
// waits, the others after it.
export function KeyboardWaitingCorner({keyboards, unlock, answer}: {keyboards: WaitingKeyboard[] | null | undefined; unlock?: boolean; answer(id: string, accept: boolean): Promise<unknown>}) {
  const k = keyboards?.[0];
  if (!k) return null;
  return <div className="pointer-events-none fixed top-20 right-6 z-[60]"><KeyboardWaiting key={k.id} keyboard={k} unlock={unlock} answer={accept => answer(k.id, accept)}/></div>;
}
