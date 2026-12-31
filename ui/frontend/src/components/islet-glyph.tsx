import { useId } from 'react';
import { Info, Palmtree, Plus } from 'lucide-react';
import type { State } from '@/bridge';
import { cn } from '@/lib/utils';

// The palm tree that stands for an islet, with the cards of the home page
// as an atoll; sober, a plain icon of what it does: « i » for its details,
// « + » to add one. To add an islet, the first or another, the palm takes
// the gradient of the Osixia logo (GradientPalmtree).
export function IsletGlyph({state, sober, gradient = false}: {state: State; sober: 'details' | 'add'; gradient?: boolean}) {
  if (state.homeCards !== 'sober') return gradient ? <GradientPalmtree/> : <Palmtree/>;
  return sober === 'details' ? <Info/> : <Plus/>;
}

// The palm in the gradient of the Osixia logo (styles.css), once over the
// whole drawing, from the yellow of its fronds to the coral of its foot,
// not over each stroke: where home adds an islet. In a parent marked
// data-icon-motion="palm", hovering plays the cartoon of the islets.
export function GradientPalmtree({className}: {className?: string}) {
  const id = useId();
  return <Palmtree className={cn('osixia-atoll-motion-icon overflow-visible', className)} stroke={`url(#${id})`}>
    <defs><linearGradient id={id} gradientUnits="userSpaceOnUse" x1="8" y1="3" x2="14" y2="22">
      <stop offset="0" style={{stopColor: "var(--osixia-yellow)"}}/><stop offset=".55" style={{stopColor: "var(--osixia-orange)"}}/><stop offset="1" style={{stopColor: "var(--osixia-coral)"}}/>
    </linearGradient></defs>
  </Palmtree>;
}
