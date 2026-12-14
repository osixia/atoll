import { useCallback, useEffect, useRef, useState, type CSSProperties } from 'react';
import { DndContext, KeyboardSensor, PointerSensor, useDraggable, useSensor, useSensors } from '@dnd-kit/core';
import { ArrowDown, ArrowLeft, ArrowRight, ArrowUp, Monitor, Star } from 'lucide-react';
import type { DisplayOutput } from '@/bridge';
import { displayPlacement, displaySize, dragDisplay, placeDisplay, stepDisplayHeight } from '@/lib/display-layout';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { ScreenBar, screenFrame } from '@/components/screen-illustration';

type Drag = {name: string; outputs: DisplayOutput[]; units: number};
const arrowVisibility = 'opacity-0 group-hover/arrow:opacity-100 group-focus-visible/arrow:opacity-100 [@media(hover:none)]:opacity-100';

// Same pointer threshold, keyboard controls and cancellation as HomeArrangement.
// Reordering previews move the other screens; the parent decides when to apply.
export function ScreensPreview({outputs, movable, busy, change, primary}: {
  outputs: DisplayOutput[]; movable: boolean; busy: boolean;
  change(outputs: DisplayOutput[]): void; primary?: string;
}) {
  const frame = useRef<HTMLDivElement>(null);
  const source = useRef<Drag | null>(null);
  const [draft, setDraft] = useState<DisplayOutput[] | null>(null);
  const [dragged, setDragged] = useState<string | null>(null);
  const sensors = useSensors(useSensor(PointerSensor, {activationConstraint: {distance: 5}}), useSensor(KeyboardSensor));
  const placement = displayPlacement(outputs);
  const cancel = useCallback(() => { source.current = null; setDraft(null); setDragged(null); }, []);
  useEffect(cancel, [placement, movable, busy]);
  useEffect(() => {
    if (!dragged) return;
    const keepOpen = (event: KeyboardEvent) => { if (event.key === 'Escape') event.preventDefault(); };
    window.addEventListener('keydown', keepOpen, true);
    return () => window.removeEventListener('keydown', keepOpen, true);
  }, [dragged]);
  const on = outputs.filter(o => o.enabled);
  if (!on.length) return null;
  const preview = draft ?? outputs;
  const right = Math.max(...on.map(o => o.x + displaySize(o).w));
  const gap = right * 0.04;
  let width = right;
  const off = outputs.filter(o => !o.enabled).map(o => {
    const x = width + gap; width = x + displaySize(o).w;
    return {o, x, y: 0};
  });
  // Fixed bounds throughout the gesture prevent feedback as a screen moves.
  const top = Math.min(0, ...on.map(o => o.y));
  const bottom = Math.max(...on.map(o => o.y + displaySize(o).h), ...off.map(p => displaySize(p.o).h));
  const height = bottom - top;
  const style = (o: DisplayOutput, x = o.x, y = o.y): CSSProperties => ({
    left: `${x / width * 100}%`, top: `${(y - top) / height * 100}%`,
    width: `calc(${displaySize(o).w / width * 100}% - 4px)`, height: `${displaySize(o).h / height * 100}%`,
  });
  const commit = (next: DisplayOutput[]) => { if (displayPlacement(next) !== placement) change(next); };
  const finish = (delta: {x: number; y: number}) => {
    const current = source.current;
    cancel();
    if (current && displayPlacement(current.outputs) === placement)
      commit(dragDisplay(current.outputs, current.name, delta.x * current.units, delta.y * current.units));
  };
  return <DndContext sensors={sensors} autoScroll={false}
    accessibility={{screenReaderInstructions: {draggable: 'Espace ou Entrée saisit l’écran. Les flèches le déplacent. Espace ou Entrée le dépose. Échap annule.'}, announcements: {
      onDragStart: ({active}) => `Déplacement de ${outputs.find(o => o.name === active.id)?.label ?? 'l’écran'}.`,
      onDragOver: () => undefined,
      onDragEnd: () => 'Écran déplacé dans l’aperçu. Utilisez Appliquer pour changer la disposition.',
      onDragCancel: () => 'Déplacement annulé.',
    }}}
    onDragStart={({active}) => {
      source.current = {name: String(active.id), outputs, units: width / (frame.current?.getBoundingClientRect().width || width)};
      setDragged(String(active.id));
    }}
    onDragMove={({delta}) => {
      const current = source.current;
      if (current) setDraft(dragDisplay(current.outputs, current.name, delta.x * current.units, delta.y * current.units));
    }}
    onDragCancel={cancel} onDragEnd={({delta}) => finish(delta)}>
    {/* Bound the whole layout with one scale, including portrait and disabled
        screens. The measured frame remains the reference for drag distances. */}
    <div ref={frame} className="relative mx-auto w-full" style={{aspectRatio: `${width} / ${height}`, maxWidth: `min(36rem, ${220 * width / height}px)`}}>
      {dragged && draft?.filter(o => o.enabled && o.name === dragged).map(o => <div key={`place-${o.name}`} aria-hidden="true"
        className="pointer-events-none absolute rounded-md border-2 border-dashed border-primary bg-primary/5" style={style(o)}/>)}
      {preview.filter(o => o.enabled).map(o => {
        const shared = preview.filter(n => n.enabled && n.x === o.x && n.y === o.y);
        if (shared[0] !== o) return null;
        const index = preview.filter(o => o.enabled).indexOf(o);
        const original = outputs.find(n => n.name === o.name)!;
        const higher = stepDisplayHeight(outputs, o.name, -1);
        const lower = stepDisplayHeight(outputs, o.name, 1);
        return <Screen key={o.name} output={o} names={shared.map(n => n.label).join(' + ')} index={index}
          primary={shared.some(n => n.name === primary)} movable={movable} busy={busy} last={index === on.length - 1}
          floating={dragged === o.name} style={style(dragged === o.name ? original : o)} cancel={cancel}
          canRaise={displayPlacement(higher) !== placement} canLower={displayPlacement(lower) !== placement}
          raise={() => commit(higher)} lower={() => commit(lower)}
          move={(by, y) => commit(placeDisplay(outputs, o.name, on.findIndex(n => n.name === o.name) + by, y))}/>;
      })}
      {off.map(({o, x, y}) => <div key={o.name} role="img" aria-label={`${o.label} — non utilisé`}
        className={cn(screenFrame, 'absolute flex flex-col items-center justify-center gap-0.5 border-dashed border-muted-foreground/40 bg-muted opacity-50')}
        style={style(o, x, y)}><Monitor className="size-5 shrink-0" aria-hidden="true"/><span className="max-w-full truncate px-2 leading-tight">{o.label}</span></div>)}
    </div>
  </DndContext>;
}

function Screen({output: o, names, index, primary, movable, busy, last, floating, style, move, cancel, canRaise, canLower, raise, lower}: {
  output: DisplayOutput; names: string; index: number; primary: boolean; movable: boolean; busy: boolean; last: boolean;
  floating: boolean; style: CSSProperties; move(by: number, y: number): void; cancel(): void;
  canRaise: boolean; canLower: boolean; raise(): void; lower(): void;
}) {
  const drag = useDraggable({id: o.name, disabled: busy || !movable, attributes: {roleDescription: 'écran à déplacer'}});
  // Cancellation before the first measured frame can omit onDragCancel.
  // The draggable's raw active state still changes, unlike the public context.
  useEffect(() => { if (floating && !drag.isDragging) cancel(); }, [floating, drag.isDragging, cancel]);
  const content = <><ScreenBar primary={primary}/><span className="flex w-full min-w-0 flex-col items-center justify-center gap-0.5">
    <span className="flex items-center gap-1">
      {primary && <Star className="size-3 shrink-0 fill-current" aria-label="Écran principal"/>}
      <strong className="text-lg font-bold leading-none">{index + 1}</strong>
    </span>
    <span className="max-w-full truncate leading-tight">{names}</span>
  </span></>;
  const frameClass = cn(screenFrame, 'flex h-full w-full items-center justify-center border-primary bg-primary/15 p-5 whitespace-normal');
  return <div ref={drag.setNodeRef} data-screen={o.name}
    className={cn('absolute', floating ? 'z-20' : 'motion-safe:transition-[left,top] motion-safe:duration-150')}
    style={{...style, ...(floating && drag.transform ? {transform: `translate(${drag.transform.x}px, ${drag.transform.y}px)`} : {})}}>
    {movable ? <Button ref={drag.setActivatorNodeRef} type="button" variant="ghost"
      className={cn(frameClass, 'touch-none select-none cursor-grab active:cursor-grabbing', floating && 'shadow-lg ring-2 ring-primary/50')}
      {...drag.attributes} {...drag.listeners} aria-label={`Déplacer ${o.label}`} disabled={busy}>{content}</Button>
      : <div className={frameClass}>{content}</div>}
    {movable && !floating && <>
      {canRaise && <Button type="button" variant="ghost" className="group/arrow absolute inset-x-5 top-0 h-5 w-auto rounded-none p-0 hover:bg-primary/15 dark:hover:bg-primary/20" disabled={busy}
        aria-label={`Monter ${o.label}`} onClick={raise}><ArrowUp className={arrowVisibility}/></Button>}
      {canLower && <Button type="button" variant="ghost" className="group/arrow absolute inset-x-5 bottom-0 h-5 w-auto rounded-none p-0 hover:bg-primary/15 dark:hover:bg-primary/20" disabled={busy}
        aria-label={`Baisser ${o.label}`} onClick={lower}><ArrowDown className={arrowVisibility}/></Button>}
      {index > 0 && <Button type="button" variant="ghost" className="group/arrow absolute inset-y-5 left-0 h-auto w-5 rounded-none px-0 hover:bg-primary/15 dark:hover:bg-primary/20" disabled={busy}
        aria-label={`Passer ${o.label} à gauche`} onClick={() => move(-1, o.y)}><ArrowLeft className={arrowVisibility}/></Button>}
      {!last && <Button type="button" variant="ghost" className="group/arrow absolute inset-y-5 right-0 h-auto w-5 rounded-none px-0 hover:bg-primary/15 dark:hover:bg-primary/20" disabled={busy}
        aria-label={`Passer ${o.label} à droite`} onClick={() => move(1, o.y)}><ArrowRight className={arrowVisibility}/></Button>}
    </>}
  </div>;
}
