import type { ComponentProps, CSSProperties } from 'react';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { useShownPlace } from '@/components/tab-pill';
import { cn } from '@/lib/utils';

// One choice among a few, in a bar (ToggleGroup, variant outline): the
// ground of the one chosen slides to the next, as the pill of the tabs.
// Drawn by the bar itself, before and after its items, for them to keep
// their corners (first and last child). framed, the one chosen also has a
// violet frame, over the border it shares with its neighbours.
type SegmentsProps = Omit<Extract<ComponentProps<typeof ToggleGroup>, {type: 'single'}>, 'type' | 'variant' | 'ref'> & {value: string; framed?: boolean};

// Tailwind reads the classes as they are written: each one whole.
const ground = "relative before:pointer-events-none before:absolute before:top-(--shown-top) before:left-(--shown-left) before:h-(--shown-height) before:w-(--shown-width) before:rounded-(--shown-radius) before:bg-accent before:content-[''] has-[[data-state=on]:disabled]:before:opacity-50";
const frame = "after:pointer-events-none after:absolute after:top-(--shown-top) after:left-(--shown-left) after:z-10 after:h-(--shown-height) after:w-(--shown-width) after:rounded-(--shown-radius) after:outline after:outline-1 after:-outline-offset-1 after:outline-primary after:content-[''] has-[[data-state=on]:disabled]:after:opacity-50";
const slides = 'before:transition-[left,width,border-radius] before:duration-200 before:ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:before:transition-none after:transition-[left,width,border-radius] after:duration-200 after:ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:after:transition-none';

export function Segments({value, framed, className, ...props}: SegmentsProps) {
  const {list, place, sliding} = useShownPlace(value, '[data-state="on"]');
  const style = place ? {'--shown-left': `${place.left}px`, '--shown-top': `${place.top}px`, '--shown-width': `${place.width}px`,
    '--shown-height': `${place.height}px`, '--shown-radius': place.radius} as CSSProperties : undefined;
  // The bar sets its own style (its gap): the place goes around it, on an
  // element without a box.
  return <div className="contents" style={style}>
    <ToggleGroup ref={list} type="single" variant="outline" value={value} className={cn(place && ground, place && framed && frame, sliding && slides, className)} {...props}/>
  </div>;
}

// An item of Segments, over its ground.
export function Segment({className, ...props}: ComponentProps<typeof ToggleGroupItem>) {
  return <ToggleGroupItem className={cn('relative data-[state=on]:bg-transparent', className)} {...props}/>;
}
