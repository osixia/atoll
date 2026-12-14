import type { DisplayLayout, DisplayMode, DisplayOutput, DisplaySetting } from '@/bridge';
import { moved } from '@/lib/home-order';

export const displaySetting = (o: DisplayOutput): DisplaySetting => ({name: o.name, enabled: o.enabled, mode: o.mode, scale: o.scale, autoScale: o.autoScale, rotation: o.rotation, y: o.y});

export function commonDisplayMode(outputs: DisplayOutput[]): DisplayMode | undefined {
  const [first, ...others] = outputs.filter(o => o.enabled);
  return first?.modes.filter(m => others.every(o => o.modes.some(n => n.width === m.width && n.height === m.height)))
    .sort((a, b) => b.width * b.height - a.width * a.height)[0];
}

// Shared by the immediate mirror controls in the full and compact views.
export function mirrorDisplayLayout(outputs: DisplayOutput[], enabled: boolean, requested = outputs.map(displaySetting)): DisplayLayout | undefined {
  const common = commonDisplayMode(outputs);
  if (enabled && (outputs.filter(o => o.enabled).length < 2 || !common)) return undefined;
  return {mirror: enabled, outputs: requested.map(setting => {
    const output = outputs.find(o => o.name === setting.name)!;
    return !enabled || !output.enabled || !common ? setting : {...setting,
      mode: output.modes.find(m => m.width === common.width && m.height === common.height) ?? output.mode, scale: 1, autoScale: false, rotation: 0};
  })};
}

// The room of a screen in the layout, in its pixels: the compositor keeps
// every screen at scale 1, the size of the display being the interface's.
export function displaySize(o: DisplayOutput) {
  const mode = o.mode.width ? o.mode : o.modes[0] ?? {width: 1920, height: 1080};
  const turned = o.rotation % 180 !== 0;
  return {w: turned ? mode.height : mode.width, h: turned ? mode.width : mode.height};
}


export const displayPlacement = (outputs: DisplayOutput[]) => outputs.map(o =>
  `${o.name}:${o.enabled}:${o.mode.width}:${o.mode.height}:${o.scale}:${o.rotation}:${o.x}:${o.y}`).join(';');

// The UI projects a proposal without touching the compositor. Keep the raw
// request separate: an empty mode still lets the backend choose a compatible
// mode when an output is enabled. The backend remains authoritative for scale.
export function previewDisplayLayout(current: DisplayOutput[], layout: DisplayLayout): DisplayOutput[] {
  const byName = new Map(current.map(o => [o.name, o]));
  let x = 0;
  const projected = layout.outputs.flatMap(setting => {
    const original = byName.get(setting.name);
    if (!original) return [];
    const mode = setting.mode.width ? setting.mode : original.mode.width ? original.mode : original.modes[0] ?? original.mode;
    const next = {...original, ...setting, mode, scale: setting.autoScale ? original.recommendedScale : setting.scale, x: 0, y: layout.mirror ? 0 : setting.y};
    if (next.enabled && !layout.mirror) { next.x = x; x += displaySize(next).w; }
    return [next];
  });
  const on = projected.filter(o => o.enabled);
  const top = Math.min(0, ...on.map(o => o.y));
  for (const o of on) o.y -= top;
  return projected;
}

// Reuse the home page's reorder operation, keep the screens touching and leave
// the disabled outputs at the end. Nothing here changes the real outputs.
export function placeDisplay(outputs: DisplayOutput[], name: string, index: number, y: number): DisplayOutput[] {
  const on = outputs.filter(o => o.enabled);
  const from = on.findIndex(o => o.name === name);
  if (from < 0 || !Number.isFinite(y)) return outputs;
  const ordered = moved(on, from, Math.max(0, Math.min(on.length - 1, index))).map(o => ({...o}));
  const target = ordered.find(o => o.name === name)!;
  const at = ordered.indexOf(target);
  const neighbors = [ordered[at - 1], ordered[at + 1]].filter((o): o is DisplayOutput => !!o);
  const low = Math.max(-32768, ...neighbors.map(o => o.y - displaySize(target).h + 1));
  const high = Math.min(32768, ...neighbors.map(o => o.y + displaySize(o).h - 1));
  if (low > high) return outputs;
  target.y = Math.round(Math.max(low, Math.min(high, y)));
  const top = Math.min(...ordered.map(o => o.y));
  let x = 0;
  for (const o of ordered) { o.x = x; o.y -= top; x += displaySize(o).w; }
  if (ordered.some((o, i) => i > 0 && Math.min(o.y + displaySize(o).h, ordered[i - 1].y + displaySize(ordered[i - 1]).h) <= Math.max(o.y, ordered[i - 1].y))) return outputs;
  return [...ordered, ...outputs.filter(o => !o.enabled)];
}

export function dragDisplay(outputs: DisplayOutput[], name: string, dx: number, dy: number): DisplayOutput[] {
  const on = outputs.filter(o => o.enabled);
  const active = on.find(o => o.name === name);
  if (!active) return outputs;
  const center = active.x + displaySize(active).w / 2 + dx;
  const index = on.filter(o => o !== active && o.x + displaySize(o).w / 2 < center).length;
  return placeDisplay(outputs, name, index, active.y + dy);
}

// Arrow buttons jump between aligned edges and centers, including when the
// selected screen is taller than the others. Dragging remains unrestricted.
export function stepDisplayHeight(outputs: DisplayOutput[], name: string, direction: -1 | 1): DisplayOutput[] {
  const on = outputs.filter(o => o.enabled);
  const index = on.findIndex(o => o.name === name);
  if (index < 0 || on.length < 2) return outputs;
  const active = on[index];
  const others = on.filter(o => o !== active);
  const top = Math.min(...others.map(o => o.y));
  const bottom = Math.max(...others.map(o => o.y + displaySize(o).h));
  const height = displaySize(active).h;
  const stops = [...new Set([top, Math.round((top + bottom - height) / 2), bottom - height])].sort((a, b) => a - b);
  const y = direction < 0 ? stops.filter(y => y < active.y).pop() : stops.find(y => y > active.y);
  if (y === undefined) return outputs;
  const next = placeDisplay(outputs, name, index, y);
  // A disconnected alignment must not turn into a partial pixel adjustment.
  const placed = next.find(o => o.name === name)!;
  const offset = Math.min(y, top);
  const reference = next.find(o => o.name === others[0].name)!;
  return placed.y === y - offset && reference.y === others[0].y - offset ? next : outputs;
}
