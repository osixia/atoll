import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { closestCenter, DndContext, DragOverlay, KeyboardSensor, MeasuringStrategy, PointerSensor, pointerWithin, useDraggable, useDroppable, useSensor, useSensors, type CollisionDetection, type KeyboardCoordinateGetter } from '@dnd-kit/core';
import { GripVertical, Plus } from 'lucide-react';
import { type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { groupName, groupOf } from '@/lib/environments';
import { moved } from '@/lib/home-order';
import { cn } from '@/lib/utils';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';

type Item = {kind: 'group'; group: string} | {kind: 'environment'; id: string; group: string};
type Place = {kind: 'place'; group: string; index: number};
type GroupPlaceTarget = {kind: 'group-place'; index: number};
type Target = Item | Place | GroupPlaceTarget | {kind: 'new'};
const keyOf = (target: Target) => target.kind === 'new' ? 'new' : target.kind === 'group' ? `group:${target.group}` : target.kind === 'group-place' ? `group-place:${target.index}` : target.kind === 'place' ? `place:${target.group}:${target.index}` : `environment:${target.id}`;
const collision: CollisionDetection = args => {
  const kind = args.active.data.current?.kind;
  const candidates = args.droppableContainers.filter(c => kind === 'group' ? c.data.current?.kind === 'group-place' : c.data.current?.kind !== 'group-place');
  const filtered = {...args, droppableContainers: candidates};
  if (!args.pointerCoordinates) return closestCenter({...filtered, droppableContainers: candidates.filter(c => kind === 'group' || c.data.current?.kind !== 'group')});
  const hits = pointerWithin(filtered);
  const place = hits.find(hit => candidates.find(c => c.id === hit.id)?.data.current?.kind !== 'group');
  if (kind === 'group') {
    if (hits.length) return hits;
    const rects = candidates.map(c => args.droppableRects.get(c.id)).filter(rect => rect !== undefined);
    const {x, y} = args.pointerCoordinates;
    const inside = rects.some(rect => x >= rect.left && x <= rect.right) && y >= Math.min(...rects.map(rect => rect.top)) && y <= Math.max(...rects.map(rect => rect.bottom));
    return inside ? closestCenter(filtered) : [];
  }
  if (place) return [place];
  // Gaps between cards belong to the nearest place in that archipelago.
  const group = candidates.find(c => c.id === hits[0]?.id)?.data.current?.group;
  return group === undefined ? [] : closestCenter({...filtered, droppableContainers: candidates.filter(c => c.data.current?.kind === 'place' && c.data.current.group === group)});
};
const keyboardCoordinates: KeyboardCoordinateGetter = (event, {context, currentCoordinates}) => {
  const direction = {ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1]}[event.code];
  const origin = context.over ? context.droppableRects.get(context.over.id) : context.draggingNodeRect;
  if (!direction || !origin) return;
  const kind = context.active?.data.current?.kind;
  const x = origin.left + origin.width / 2, y = origin.top + origin.height / 2;
  const targets = context.droppableContainers.getEnabled().filter(c => kind === 'group' ? c.data.current?.kind === 'group-place' : c.data.current?.kind !== 'group' && c.data.current?.kind !== 'group-place').map(container => {
    const rect = context.droppableRects.get(container.id);
    if (!rect) return null;
    const dx = rect.left + rect.width / 2 - x, dy = rect.top + rect.height / 2 - y;
    const along = direction[0] ? dx * direction[0] : dy * direction[1];
    return along > 1 ? {dx, dy, distance: along + Math.abs(direction[0] ? dy : dx) * 5} : null;
  }).filter(target => target !== null).sort((a, b) => a.distance - b.distance);
  if (targets[0]) return {x: currentCoordinates.x + targets[0].dx, y: currentCoordinates.y + targets[0].dy};
};

// Drop targets are fixed grid places, independent of the cards sliding
// between them. Moving a card therefore never moves the target under it.
export function HomeArrangement({state, groups, ids, busy, header, tile, add, reorderGroups, reorderEnvironments, moveEnvironment, createGroup}: {
  state: State; groups: string[]; ids: string[]; busy: boolean;
  header(group: string, handle: ReactNode): ReactNode; tile(id: string, handle: ReactNode): ReactNode;
  // The last card of an archipelago, to add an islet to it; none when false.
  add(group: string): ReactNode;
  reorderGroups(groups: string[]): void; reorderEnvironments(group: string, ids: string[]): void;
  moveEnvironment(id: string, group: string, members: string[]): void; createGroup(id: string): void;
}) {
  const [dragged, setDragged] = useState<Item | null>(null);
  const [place, setPlace] = useState<Place | null>(null);
  const [height, setHeight] = useState(0);
  const [groupIndex, setGroupIndex] = useState<number | null>(null);
  const [groupPlaces, setGroupPlaces] = useState<{top: number; height: number}[]>([]);
  const container = useRef<HTMLDivElement>(null);
  const nodes = useRef(new Map<string, HTMLDivElement>());
  const previous = useRef(new Map<string, DOMRect>());
  const imposed = state.homeOrderImposed ?? {groups: false, environments: false};
  const sensors = useSensors(useSensor(PointerSensor, {activationConstraint: {distance: 5}}), useSensor(KeyboardSensor, {coordinateGetter: keyboardCoordinates}));
  const name = (target: Target) => target.kind === 'new' ? 'Nouvel archipel' : target.kind === 'group-place' ? `Place ${target.index + 1}` : target.kind === 'group' || target.kind === 'place' ? groupName(state, target.group) : state.environments.find(e => e.id === target.id)?.name ?? '';
  const originalMembers = (group: string) => ids.filter(id => groupOf(state, id) === group);
  const membersAt = (group: string, destination = place) => {
    const members = originalMembers(group);
    if (dragged?.kind !== 'environment' || !destination) return members;
    const remaining = members.filter(id => id !== dragged.id);
    if (destination.group === group) remaining.splice(Math.min(destination.index, remaining.length), 0, dragged.id);
    return remaining;
  };
  // The policy may fix the archipelago of an islet, or keep others out of
  // one it fixes.
  const movable = (id: string) => !state.groupImposed?.includes(id);
  const canCreate = dragged?.kind === 'environment' && movable(dragged.id) && originalMembers(dragged.group).length > 1;
  // Where the islet being dragged may go: its own archipelago, or another
  // when it may leave its own and that one is not fixed.
  const accepts = (group: string) => dragged?.kind === 'environment' && (dragged.group === group || movable(dragged.id) && !state.groupPolicies?.[group]?.fixed);
  const rememberPositions = () => {
    previous.current = new Map([...nodes.current].filter(([id]) => !dragged || (dragged.kind === 'group') === id.startsWith('group:')).map(([id, node]) => [id, node.getBoundingClientRect()]));
  };
  const preview = (next: Place | null) => {
    if (next?.group === place?.group && next?.index === place?.index) return;
    rememberPositions();
    setPlace(next);
  };
  const finish = () => { rememberPositions(); setDragged(null); setPlace(null); setGroupIndex(null); };
  useLayoutEffect(() => {
    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    for (const [id, node] of nodes.current) {
      node.getAnimations().forEach(animation => animation.cancel());
      const before = previous.current.get(id), after = node.getBoundingClientRect();
      const activeID = dragged ? dragged.kind === 'group' ? `group:${dragged.group}` : dragged.id : null;
      if (!before || reduceMotion || id === activeID || (dragged && (dragged.kind === 'group') !== id.startsWith('group:'))) continue;
      const x = before.left - after.left, y = before.top - after.top;
      if (Math.abs(x) > 1 || Math.abs(y) > 1) node.animate([{transform: `translate(${x}px, ${y}px)`}, {transform: 'translate(0, 0)'}], {duration: 180, easing: 'ease-out'});
    }
    previous.current.clear();
  }, [dragged, place, groupIndex]);
  useEffect(() => {
    if (!dragged) return;
    const keepOpen = (event: KeyboardEvent) => { if (event.key === 'Escape') event.preventDefault(); };
    window.addEventListener('keydown', keepOpen, true);
    return () => window.removeEventListener('keydown', keepOpen, true);
  }, [dragged]);
  const destinationText = (target: Target) => target.kind === 'group-place' ? `Place ${target.index + 1} parmi les archipels.` : target.kind === 'place' ? `Place ${target.index + 1} dans ${name(target)}.` : `Vers ${name(target)}.`;
  const draggingCard = dragged?.kind === 'environment';
  const draggingGroup = dragged?.kind === 'group';
  const shownGroups = draggingGroup && groupIndex !== null ? moved(groups, groups.indexOf(dragged.group), groupIndex) : groups;
  return <DndContext sensors={sensors} collisionDetection={collision} measuring={{droppable: {strategy: MeasuringStrategy.Always}}}
    accessibility={{screenReaderInstructions: {draggable: 'Espace ou Entrée saisit l’élément. Les flèches choisissent sa nouvelle place. Espace ou Entrée le dépose. Échap annule.'}, announcements: {
      onDragStart: ({active}) => `Déplacement de ${name(active.data.current as Target)}.`,
      onDragOver: ({over}) => over ? destinationText(over.data.current as Target) : 'Déplacement hors des archipels.',
      onDragEnd: ({over}) => over ? destinationText(over.data.current as Target) : 'Déplacement annulé.',
      onDragCancel: () => 'Déplacement annulé.',
    }}}
    onDragStart={({active}) => {
      rememberPositions();
      const item = active.data.current as Item;
      setHeight(Math.max(0, ...[...nodes.current].filter(([id]) => !id.startsWith('group:')).map(([, node]) => node.getBoundingClientRect().height)));
      if (item.kind === 'group') {
        const top = container.current!.getBoundingClientRect().top;
        setGroupPlaces(groups.map(group => {
          const rect = nodes.current.get(`group:${group}`)!.getBoundingClientRect();
          return {top: rect.top - top, height: rect.height};
        }));
        setGroupIndex(groups.indexOf(item.group));
      }
      setDragged(item);
      setPlace(item.kind === 'environment' ? {kind: 'place', group: item.group, index: originalMembers(item.group).indexOf(item.id)} : null);
    }}
    onDragOver={({over}) => {
      const target = over?.data.current as Target | undefined;
      if (draggingGroup) {
        const next = target?.kind === 'group-place' ? target.index : groups.indexOf(dragged.group);
        if (next !== groupIndex) { rememberPositions(); setGroupIndex(next); }
        return;
      }
      if (!draggingCard) return;
      if (target?.kind === 'place' && accepts(target.group)) preview(target);
      else if (target?.kind === 'place') preview({kind: 'place', group: dragged.group, index: originalMembers(dragged.group).indexOf(dragged.id)});
      else if (!target && dragged.kind === 'environment') preview({kind: 'place', group: dragged.group, index: originalMembers(dragged.group).indexOf(dragged.id)});
    }}
    onDragCancel={finish}
    onDragEnd={({active, over}) => {
      const source = dragged, target = over?.data.current as Target | undefined;
      const destination = target?.kind === 'place' ? membersAt(target.group, target) : [];
      const released = active.rect.current.translated;
      finish();
      // The item slides from where it was released to its place.
      if (source && released) previous.current.set(source.kind === 'group' ? `group:${source.group}` : source.id, new DOMRect(released.left, released.top, released.width, released.height));
      if (!source || !target || busy) return;
      if (source.kind === 'group' && target.kind === 'group-place' && !imposed.groups && target.index !== groups.indexOf(source.group)) {
        reorderGroups(moved(groups, groups.indexOf(source.group), target.index));
      } else if (source.kind === 'environment' && !imposed.environments) {
        if (target.kind === 'new' && canCreate) createGroup(source.id);
        else if (target.kind === 'place' && target.group !== source.group) {
          if (movable(source.id) && !state.groupPolicies?.[target.group]?.fixed) moveEnvironment(source.id, target.group, destination);
        }
        else if (target.kind === 'place' && destination.some((id, index) => id !== originalMembers(source.group)[index])) reorderEnvironments(source.group, destination);
      }
    }}>
    <div ref={container} className="relative grid content-start gap-6">
      {draggingGroup && <div aria-hidden="true" className="pointer-events-none absolute inset-0">
        {groupPlaces.map((position, index) => <GroupPlace key={index} index={index} {...position}/>)}
      </div>}
      {shownGroups.map(group => {
        const members = membersAt(group);
        // The extra place only in the archipelago under the card: added to all
        // when the card is picked up, it could open a row and push the card
        // away from the pointer.
        const original = originalMembers(group).length;
        const adding = add(group);
        const count = original + (draggingCard && dragged.group !== group && place?.group === group ? 1 : 0);
        // No place shown where the islet may not go.
        const open = draggingCard && accepts(group);
        const gridStyle = draggingCard ? {gridAutoRows: `${height}px`} : undefined;
        return <ArrangementItem key={group} target={{kind: 'group', group}} name={groupName(state, group)}
          setNode={node => { if (node) nodes.current.set(`group:${group}`, node); else nodes.current.delete(`group:${group}`); }} hidden={draggingGroup && group === dragged.group}
          imposed={imposed.groups} setter={setBy(state, 'homeGroupOrder')} disabled={busy || groups.length < 2} showHandle={groups.length > 1 || imposed.groups} render={handle => <section id={`archipelago-${group}`} aria-label={groupName(state, group)} className="grid scroll-mt-4 content-start gap-3">
            {groups.length > 1 && header(group, handle)}
            <div className="grid">
              {open && <div aria-hidden="true" className="pointer-events-none col-start-1 row-start-1 grid gap-4 sm:grid-cols-2 lg:grid-cols-3" style={gridStyle}>
                {Array.from({length: count}, (_, index) => <CardPlace key={index} group={group} index={index} selected={members[index] === dragged.id} color={state.environments.find(e => e.id === dragged.id)?.color}/>)}
              </div>}
              <div className="col-start-1 row-start-1 grid gap-4 sm:grid-cols-2 lg:grid-cols-3" style={gridStyle}>
                {members.map(id => <ArrangementItem key={id} target={{kind: 'environment', id, group: groupOf(state, id)}}
                  name={state.environments.find(e => e.id === id)!.name} imposed={imposed.environments || !!state.groupPolicies?.[group]?.fixed} setter={setBy(state, state.groupPolicies?.[group]?.fixed ? 'archipelagos' : 'homeEnvironmentOrder')} disabled={busy || ids.length < 2}
                  showHandle={!state.groupPolicies?.[group]?.fixed}
                  setNode={node => { if (node) nodes.current.set(id, node); else nodes.current.delete(id); }} hidden={draggingCard && id === dragged.id} render={handle => tile(id, handle)}/>)}
                {/* The card « Ajouter un îlot », hidden while a card moves,
                    keeps its cell: a gap for one gone, and its own cell given to one
                    coming in, so that no row opens or closes. */}
                {Array.from({length: Math.max(0, original - members.length)}, (_, index) => <div key={`gap-${index}`} aria-hidden="true"/>)}
                {members.length <= original && adding && <div className={cn('grid', draggingCard && 'invisible')}>{adding}</div>}
              </div>
            </div>
          </section>}/>;
      })}
      {canCreate && <NewGroupTarget/>}
    </div>
    {/* See-through as at rest, to keep its colour over the lights of the
        page; what it passes over is blurred, its words staying readable. */}
    <DragOverlay dropAnimation={null}>{dragged && (dragged.kind === 'environment'
      ? <div inert aria-hidden="true" className="pointer-events-none grid h-full cursor-grabbing rounded-3xl shadow-xl backdrop-blur-xl">{tile(dragged.id, null)}</div>
      : <div inert aria-hidden="true" className="pointer-events-none grid gap-3 rounded-2xl p-3 shadow-xl ring-1 backdrop-blur-xl ring-border">
        {header(dragged.group, null)}
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">{originalMembers(dragged.group).map(id => <div key={id}>{tile(id, null)}</div>)}{add(dragged.group)}</div>
      </div>)}</DragOverlay>
  </DndContext>;
}

function ArrangementItem({target, name, imposed, setter, disabled, showHandle, render, hidden, setNode}: {target: Item; name: string; imposed: boolean; setter: string; disabled: boolean; showHandle: boolean; render(handle: ReactNode): ReactNode; hidden?: boolean; setNode?(node: HTMLDivElement | null): void}) {
  const drag = useDraggable({id: keyOf(target), data: target, disabled: disabled || imposed, attributes: {roleDescription: 'élément à déplacer'}});
  const drop = useDroppable({id: keyOf(target), data: target, disabled: target.kind !== 'group'});
  const band = target.kind === 'environment';
  // The handle shows where the pointer is, on a card as a small bar in the
  // middle of its top edge, clear of the sky of its islet, on an archipelago
  // in the margin before its name, which stays aligned on the cards, and to
  // the keyboard; a lock, always shown, when the
  // order is fixed.
  // On the card of an islet, no tooltip: the lock of the archipelago says it.
  const handle = <Hint label={imposed && target.kind === 'group' ? `Ordre fixé ${setter}` : undefined}>
    <span className={band ? 'absolute top-0 left-1/2 z-20 -translate-x-1/2' : 'absolute top-1/2 -left-8 inline-flex -translate-y-1/2'} tabIndex={imposed ? 0 : undefined}>
      <Button ref={drag.setActivatorNodeRef} variant="ghost" size={band ? undefined : 'icon-sm'} data-reorder-handle={band ? 'bar' : 'grip'}
        className={cn('group/handle touch-none cursor-grab text-muted-foreground active:cursor-grabbing',
          band && 'h-4 w-10 rounded-t-none rounded-b-md p-0 hover:bg-transparent dark:hover:bg-transparent [&_svg]:size-3',
          // Hidden while the home page waits for an operation: the disabled
          // style of the button would otherwise show it at half opacity.
          !imposed && 'opacity-0 transition-opacity focus-visible:opacity-100 disabled:opacity-0',
          !imposed && !disabled && (band ? 'group-hover/tile:opacity-100' : 'group-hover/archipelago:opacity-100'))}
        {...drag.attributes} {...drag.listeners} aria-label={`Déplacer ${name}`} disabled={disabled || imposed}>
        {/* Fixed, its usual icon, greyed with the button. */}
        {band
          ? <span className="h-1 w-7 rounded-full bg-foreground/30 transition-colors group-hover/handle:bg-foreground/55"/>
          : <GripVertical/>}
      </Button>
    </span>
  </Hint>;
  return <div ref={node => { drag.setNodeRef(node); drop.setNodeRef(node); setNode?.(node); }} data-reorder-item={target.kind === 'group' ? target.group : target.id}
    className={cn('relative grid min-w-0 rounded-3xl', band && 'group/tile', hidden && band && 'pointer-events-none opacity-0')}>
    {/* A grid, not a height of 100 %: the card is stretched to the height of
        its row. WebKit kept a percentage height after the content of a card
        had shrunk, leaving one card taller than the others. */}
    {band ? render(showHandle ? handle : null) : <div className={cn('grid', hidden && 'pointer-events-none opacity-0')}>{render(showHandle ? handle : null)}</div>}
    {!band && hidden && <div aria-hidden="true" data-group-placeholder className="pointer-events-none absolute inset-0 flex items-center justify-center rounded-2xl border-2 border-dashed border-primary bg-primary/5 text-sm text-muted-foreground">Déposer ici</div>}
  </div>;
}

function GroupPlace({index, top, height}: {index: number; top: number; height: number}) {
  const {setNodeRef} = useDroppable({id: keyOf({kind: 'group-place', index}), data: {kind: 'group-place', index} satisfies GroupPlaceTarget});
  return <div ref={setNodeRef} data-group-place={index} className="absolute inset-x-0" style={{top, height}}/>;
}

function CardPlace({group, index, selected, color}: {group: string; index: number; selected: boolean; color?: string}) {
  const {setNodeRef} = useDroppable({id: keyOf({kind: 'place', group, index}), data: {kind: 'place', group, index} satisfies Place});
  return <div ref={setNodeRef} data-card-place={`${group}:${index}`} data-selected={selected || undefined}
    className={cn('flex h-full min-w-0 items-center justify-center rounded-3xl', selected && 'border-2 border-dashed bg-primary/5 text-sm text-muted-foreground')} style={selected ? {borderColor: color} : undefined}>
    {selected && 'Déposer ici'}
  </div>;
}

function NewGroupTarget() {
  const {setNodeRef, isOver} = useDroppable({id: 'new', data: {kind: 'new'} satisfies Target});
  return <div ref={setNodeRef} data-new-group className={cn('flex min-h-24 items-center justify-center gap-2 rounded-2xl border-2 border-dashed text-sm text-muted-foreground', isOver && 'border-primary bg-primary/5 text-foreground')}><Plus className="size-4"/>Nouvel archipel</div>;
}
