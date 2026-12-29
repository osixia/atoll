import { createLucideIcon } from 'lucide-react';

// The gear of Lucide (Settings), as is, and a third shape of the same
// gear with its centre cut out, stroke-less and transparent: the page
// Réglages fills it as the gear turns (styles.css), the little round in the
// middle staying empty, which a fill of the gear itself would cover.
const gear = 'M9.671 4.136a2.34 2.34 0 0 1 4.659 0 2.34 2.34 0 0 0 3.319 1.915 2.34 2.34 0 0 1 2.33 4.033 2.34 2.34 0 0 0 0 3.831 2.34 2.34 0 0 1-2.33 4.033 2.34 2.34 0 0 0-3.319 1.915 2.34 2.34 0 0 1-4.659 0 2.34 2.34 0 0 0-3.32-1.915 2.34 2.34 0 0 1-2.33-4.033 2.34 2.34 0 0 0 0-3.831A2.34 2.34 0 0 1 6.35 6.051a2.34 2.34 0 0 0 3.319-1.915';
export const SettingsGear = createLucideIcon('settings', [
  ['path', {d: gear, key: 'gear'}],
  ['circle', {cx: '12', cy: '12', r: '3', key: 'centre'}],
  ['path', {d: `${gear}M15 12a3 3 0 1 0-6 0 3 3 0 1 0 6 0Z`, fillRule: 'evenodd', stroke: 'none', fill: 'transparent', key: 'fill'}],
]);

// The sliders of Lucide (SlidersHorizontal), the same strokes in another
// order: the tracks first, then the three knobs, from top to bottom, which
// slide over them (styles.css) instead of passing behind.
export const SettingsSliders = createLucideIcon('sliders-horizontal', [
  ['path', {d: 'M10 5H3', key: 'top-left'}],
  ['path', {d: 'M21 5h-7', key: 'top-right'}],
  ['path', {d: 'M8 12H3', key: 'middle-left'}],
  ['path', {d: 'M21 12h-9', key: 'middle-right'}],
  ['path', {d: 'M12 19H3', key: 'bottom-left'}],
  ['path', {d: 'M21 19h-5', key: 'bottom-right'}],
  ['path', {d: 'M14 3v4', key: 'top'}],
  ['path', {d: 'M8 10v4', key: 'middle'}],
  ['path', {d: 'M16 17v4', key: 'bottom'}],
]);

// Two keys and the « + » between them, as a shortcut is written, on the
// strokes of Lucide: its own « Command » is a key of another keyboard.
export const ShortcutKeys = createLucideIcon('shortcut-keys', [
  ['rect', {x: '2', y: '3', width: '8.5', height: '8.5', rx: '2.2', key: 'first'}],
  ['path', {d: 'M16 4.75v5M13.5 7.25h5', key: 'plus'}],
  ['rect', {x: '11', y: '12', width: '8.5', height: '8.5', rx: '2.2', key: 'second'}],
]);
