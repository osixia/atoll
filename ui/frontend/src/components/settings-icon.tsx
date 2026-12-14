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
