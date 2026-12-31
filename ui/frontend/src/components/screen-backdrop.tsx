import type { BarSnapshot } from '@/bridge';
import { BackgroundPicture } from '@/components/background-picture';
import { PageLights, PageWaves } from '@/components/waves';
import { personPair } from '@/lib/colors';

// The background of a screen without environment (BarApp, ModeBackdrop):
// black, the picture of the personalization at full opacity, or without one
// the lights of the veils (PageLights), and their violet waves, drifting. Below it, until it shows, labwc leaves the
// screen black.
export function ScreenBackdrop({output, snapshot}: {output: string; snapshot: BarSnapshot}) {
  // The native window keeps its last visibility across a disconnection.
  if (snapshot.state.start || snapshot.state.shown?.[output]) return null;
  const bar = snapshot.connected ? snapshot.state : undefined;
  // While the full interface is open, its veil only paints over the bar;
  // these waves stay in place and take the colour of its page.
  const page = bar?.osixiaAtoll ? bar.page : undefined;
  // Locked or turning off, the colours of the person, as the veils.
  const pair = bar?.locked || bar?.leaving ? personPair(bar.person) : undefined;
  return <main className="relative h-dvh overflow-hidden bg-black">
    {bar?.backgroundPicture ? <BackgroundPicture version={bar.backgroundPicture} shade=""/> : !bar?.lightsHidden && <PageLights color={page?.color} colors={pair} output={output} places={bar?.places}/>}
    {!bar?.wavesHidden && <PageWaves color={page?.color || 'var(--primary)'} seed={page?.name || 'Osixia Atoll'} still={bar?.wavesStill}
      {...pair && {tint: `color-mix(in oklab, ${pair[0]}, ${pair[1]})`, strength: 1.7}}/>}
  </main>;
}
