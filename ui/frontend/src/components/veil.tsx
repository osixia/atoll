import { useEffect, useRef, useState } from 'react';
import { barApi, type BarSnapshot } from '@/bridge';
import { PageLights, PageWaves } from '@/components/waves';
import { BackgroundPicture } from '@/components/background-picture';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useRestingDecorations } from '@/hooks/use-decorations';
import { cn } from '@/lib/utils';
import { personPair } from '@/lib/colors';

// At the start, the waves of every screen wake and rest together.
const wakeOthers = () => void barApi().Wake().catch(() => {});

// Covers a screen, its environment and its bar, while the full interface is
// shown (ARCHITECTURE.md 10.7): neither can be clicked until the interface
// closes. The veil offers no action: the interface may be waiting for an
// answer in a dialog. On the screen of the interface, it only darkens what
// is around it, the interface showing the number of its screen itself;
// elsewhere, while the screens are identified, it shows the number and the
// name of its screen, still darkening it. It carries the waves of the page the
// interface shows: violet, or in the colour of the environment on its page;
// they rise as it opens, layer by layer, and leave as it closes.
// Only its contents fade in; the native window intercepts clicks from the
// start and until the closing fade ends (VeilBlank, desktop/barapp.go).
export function Veil({output, snapshot}: {output: string; snapshot: BarSnapshot}) {
  const {osixiaAtoll, start, idleWarning, identify} = snapshot.state;
  const open = snapshot.connected && ((!!osixiaAtoll && !(start && osixiaAtoll === output)) || !!idleWarning || !!identify?.some(m => m.output === output));
  const [shown, setShown] = useState(false);
  const kept = useRef<BarSnapshot | null>(null);
  const [retained, setRetained] = useState(false);
  // Keep the last visible frame only through the fade. A quick reopening
  // cancels the cleanup and uses the new state immediately.
  useEffect(() => { if (open) kept.current = snapshot; }, [open, snapshot]);
  // Nobody uses the computer while it is locked or starts: the waves rest.
  useRestingDecorations(open && (!!snapshot.state.locked || !!start), start ? wakeOthers : undefined);
  useEffect(() => {
    if (!open) {
      setShown(false);
      if (!kept.current) return;
      const timer = setTimeout(() => { kept.current = null; setRetained(false); }, 150);
      return () => clearTimeout(timer);
    }
    setRetained(true);
    let second = 0;
    const frame = requestAnimationFrame(() => {
      second = requestAnimationFrame(() => setShown(true));
    });
    return () => { cancelAnimationFrame(frame); cancelAnimationFrame(second); };
  }, [open]);
  // It comes quickly and leaves slowly, as the waves: in 100 ms, before the
  // interface shows over it (veilDelay), out in 150 ms after it hid.
  const frame = open ? snapshot : retained ? kept.current : null;
  if (!frame) return null;
  return <div className={cn('transition-opacity motion-reduce:transition-none', shown ? 'duration-100 ease-out' : 'duration-150 ease-in-out opacity-0')}><VeilContent output={output} snapshot={frame} shown={shown}/></div>;
}

function VeilContent({output, snapshot, shown}: {output: string; snapshot: BarSnapshot; shown: boolean}) {
  const page = snapshot.connected ? snapshot.state.page : undefined;
  const bar = snapshot.connected ? snapshot.state : undefined;
  // Before the lock by inactivity, the interface closed: the screen
  // darkened, what it shows still seen, and why (ARCHITECTURE.md 11.1.3).
  if (bar?.idleWarning && !bar.osixiaAtoll && !bar.identify?.length) return <IdleWarning/>;
  // On a screen without environment, keep its existing background and
  // waves, but paint over the bar: a fully transparent veil leaves it visible.
  // At the start, no background under it: it paints all its screen.
  const bare = !bar?.shown?.[output] && !bar?.start;
  // Locked or turning off, the colours of the person, as the screen of the
  // interface; otherwise that of its page.
  const pair = bar?.locked || bar?.leaving ? personPair(bar.person) : undefined;
  const waves = bare || bar?.wavesHidden ? null : <PageWaves color={page?.color || 'var(--primary)'} seed={page?.name || 'Osixia Atoll'} still={bar?.wavesStill} out={!shown}
    {...pair && {tint: `color-mix(in oklab, ${pair[0]}, ${pair[1]})`, strength: 1.7}}/>;
  // The picture, without shade, or black without one, opaque: nothing of
  // the screen shows through.
  // The bar is 28 page pixels (bar.Height); the window's zoom applies the
  // size of its screen. Keep the full picture geometry before clipping so
  // this strip lines up with ScreenBackdrop below, without restarting waves.
  const backdrop = <div aria-hidden="true" className="pointer-events-none absolute inset-0 bg-black"
    style={bare ? {clipPath: 'inset(0 0 calc(100% - 28px) 0)'} : undefined}>
    {bar?.backgroundPicture ? <BackgroundPicture version={bar.backgroundPicture} shade=""/> : !bar?.lightsHidden && <PageLights color={bare && !bar?.osixiaAtoll ? undefined : page?.color} colors={pair} output={output} places={bar?.places}/>}
  </div>;
  if (snapshot.connected && snapshot.state.osixiaAtoll === output) return <main className="relative h-dvh">
    {backdrop}{waves}
    {/* The strip above the window, darkened with it by a question, as its overlay. */}
    <div aria-hidden="true" data-asking={bar?.asking || undefined} className={cn('pointer-events-none absolute inset-x-0 top-0 h-[28px] bg-black/50 transition-opacity duration-150 motion-reduce:transition-none', !bar?.asking && 'opacity-0')}/>
  </main>;
  const mark = snapshot.connected ? snapshot.state.identify?.find(m => m.output === output) : undefined;
  if (mark) return <main className="relative h-dvh">{backdrop}{waves}<ScreenNumber number={mark.number} label={mark.label || output}/></main>;
  return <main className="relative flex h-dvh items-center justify-center p-8">
    {backdrop}{waves}
    <OtherScreenMessage locked={bar?.locked} start={bar?.start} islet={bar?.shown?.[output]?.name}/>
  </main>;
}

// Translucent over the lights and waves, as the pane of the start. Blurring
// it would redo the blur at every step of the waves.
export function OtherScreenMessage({locked, start, islet}: {locked?: boolean; start?: boolean; islet?: string}) {
  return (
    <Card className="relative w-full max-w-sm rounded-[28px] border-foreground/12 bg-foreground/[0.06] shadow-2xl shadow-black/50">
      {/* Its rows as many as its lines: without a description, the empty
          second row of the header would leave the title high. */}
      <CardHeader className="grid-rows-none">
        {locked ? <>
          <CardTitle>Cet ordinateur est verrouillé</CardTitle>
          <CardDescription>Déverrouillez-le sur l’autre écran.</CardDescription>
        </> : <>
          <CardTitle>Osixia Atoll est ouvert sur un autre écran</CardTitle>
          {!start && <CardDescription>{islet !== undefined ? `Fermez-le pour retrouver ${islet}.` : 'Fermez-le pour utiliser cet écran.'}</CardDescription>}
        </>}
      </CardHeader>
    </Card>
  );
}

// The warning before the lock by inactivity: a key or a click anywhere
// takes it away, the compositor seeing it. The screen darkened, the words in
// a pane as the message of the veil.
export function IdleWarning() {
  return <main className="flex h-dvh items-center justify-center bg-black/60 p-8">
    <p role="status" className="rounded-[28px] border border-foreground/12 bg-foreground/[0.06] px-10 py-8 text-center text-xl font-medium text-foreground shadow-2xl shadow-black/50">Cet ordinateur va se verrouiller.<span className="mt-2 block text-base font-normal text-muted-foreground">Touchez le clavier ou la souris pour continuer.</span></p>
  </main>;
}

// The number of a screen, large, with its name, in a pane as the message of
// the veil. Over the pages of the full interface (dim), the screen darkened
// under it, its content would show through the pane.
export function ScreenNumber({number, label, dim}: {number: number; label: string; dim?: boolean}) {
  return <main className={cn('fixed inset-0 z-50 flex items-center justify-center p-8', dim && 'bg-black/50')}>
    <div className="flex min-w-64 flex-col items-center gap-2 rounded-[28px] border border-foreground/12 bg-foreground/[0.06] px-12 py-8 text-foreground shadow-2xl shadow-black/50">
      <span className="text-9xl font-bold tabular-nums">{number}</span>
      <span className="text-xl text-muted-foreground">{label}</span>
    </div>
  </main>;
}
