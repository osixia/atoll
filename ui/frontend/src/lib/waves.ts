// The waves drawn behind the interface: the bar, the pages, the background of
// the screens and the banner of the captive portal (banner.ts) share this
// drawing.
import { themeViolet } from '@/lib/colors';

// A pseudo-random sequence from a seed, the name and the colour of an
// environment: the same seed always draws the same waves, another colour
// other waves.
function random(seed: string) {
  let state = 2166136261;
  for (const c of seed) state = Math.imul(state ^ c.charCodeAt(0), 16777619) >>> 0;
  // mulberry32
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ state >>> 15, state | 1);
    t ^= t + Math.imul(t ^ t >>> 7, t | 61);
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };
}

type Range = [number, number];
interface Shape { base: Range; amplitude: Range }

// Broad, uneven folds like the overlapping curves of an abstract wallpaper.
// Three spaced anchors give each fold a crest, a hollow and a shoulder,
// without small ripples. Periodic tangents join the two copies smoothly:
// the shape and its slope match when the drift loops (styles.css).
function wavePath(next: () => number, shape: Shape, width: number, bottom: number) {
  const between = ([min, max]: Range) => min + next() * (max - min);
  const base = between(shape.base);
  const amplitude = between(shape.amplitude);
  const heights = [-between([0.75, 1]), between([0.75, 1]), between([-0.35, 0.35])];
  const phase = Math.floor(next() * heights.length);
  const anchors = [0, between([0.28, 0.4]), between([0.66, 0.8])]
    .map((x, i) => ({x: x * width, y: base + amplitude * heights[(i + phase) % heights.length]}));
  const at = (index: number) => {
    const point = anchors[(index % anchors.length + anchors.length) % anchors.length];
    return {x: point.x + Math.floor(index / anchors.length) * width, y: point.y};
  };
  const slope = (index: number) => {
    const previous = at(index - 1), following = at(index + 1);
    return (following.y - previous.y) / (following.x - previous.x);
  };
  const point = (x: number, y: number) => `${x.toFixed(2)} ${y.toFixed(2)}`;
  let d = `M${point(0, anchors[0].y)}`;
  for (let i = 0; i < 2 * anchors.length; i++) {
    const from = at(i), to = at(i + 1), third = (to.x - from.x) / 3;
    d += ` C${point(from.x + third, from.y + slope(i) * third)} ${point(to.x - third, to.y - slope(i + 1) * third)} ${point(to.x, to.y)}`;
  }
  return `${d} L${2 * width} ${bottom} L0 ${bottom} Z`;
}

// A layer of waves, from the back: its opacity, its path across two widths,
// and the seconds it takes to drift by one width, slower at the back.
export interface WaveLayer { opacity: number; d: string; seconds: number }
// Shared by WebKit pages and the GTK captive portal banner.
export const wavePositionsPerSecond = 20;
// Decorations keep the same saturated violet in both themes and in the
// generated SVGs (GTK cannot resolve the interface's CSS variables).
export const waveViolet = themeViolet;
export const pageWaveTopOpacity = 0.2;
export function waveColor(color: string): string {
  return color === 'var(--primary)' ? waveViolet : color;
}
const drift = [120, 90, 60];

// The waves behind the bar fade towards the right, under the indicators: the
// opacity they keep across its width, from 0 to 1.
export const barFade: [number, number][] = [[0, 1], [0.6, 0.6], [1, 0.25]];

// The waves behind the bar, in a box of barWidth by barHeight.
export const barWidth = 1200;
export const barHeight = 28;
export function barWaves(color: string, seed: string): WaveLayer[] {
  const next = random(seed + color);
  return [0.19, 0.3, 0.42].map((opacity, layer) => ({opacity, seconds: drift[layer],
    d: wavePath(next, {base: [7 + layer * 5, 11 + layer * 5], amplitude: [5 + layer, 8 + layer * 1.5]}, barWidth, barHeight)}));
}

// The waves at the bottom of the pages, in a box of pageWidth by pageHeight.
export const pageWidth = 1200;
export const pageHeight = 400;
export function pageWaves(color: string, seed: string): WaveLayer[] {
  const next = random(seed + color);
  return [0.18, 0.27, 0.39].map((opacity, layer) => ({opacity, seconds: drift[layer],
    d: wavePath(next, {base: [125 + layer * 70, 165 + layer * 70], amplitude: [65 + layer * 12, 100 + layer * 15]}, pageWidth, pageHeight)}));
}
