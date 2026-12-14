import type { CSSProperties } from 'react';

// Colours offered for an environment, saturated enough for its bar and its
// controls in both themes.
export const palette = ['#d70751', '#e95420', '#dc2626', '#ea580c', '#ca8a04', '#65a30d', '#059669', '#0891b2', '#2563eb', '#4f46e5', '#db2777', '#475569'];

// The violet of the theme (--primary of the light theme), in hex: the
// colour of an islet without one of its own, and of Osixia Atoll. onColor
// and the alpha suffixes of its users need hex, not a CSS variable.
export const themeViolet = '#7f22fe';

// Dark text on a light environment colour, light text on a dark one.
export function onColor(color: string) {
  const [r, g, b] = [1, 3, 5].map(i => parseInt(color.slice(i, i + 2), 16) / 255)
    .map(c => c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b > 0.4 ? '#0a0a0a' : '#ffffff';
}

// The interface accent in an environment colour, for a page or a dialog of
// that environment; none without colour. --environment also colours the
// icons of the outline and ghost buttons (styles.css).
export function accent(color?: string): CSSProperties | undefined {
  return color ? {'--primary': color, '--ring': color, '--primary-foreground': onColor(color), '--environment': color} as CSSProperties : undefined;
}

// The colour of a person, from their identifier, the same at each start
// and when others come or go: their name is a label only, and two people
// may share one. Gradients from those of the Osixia logo to the colours of
// Atoll.
const personGradients = [
  ['var(--osixia-yellow)', 'var(--osixia-red)'],
  ['var(--osixia-orange)', '#db2777'],
  ['var(--osixia-red)', themeViolet],
  ['#db2777', themeViolet],
  [themeViolet, '#4f46e5'],
  ['#4f46e5', '#2563eb'],
];
const personIndex = (id: string) => [...id].reduce((h, c) => Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0, 2166136261) % personGradients.length;
export const personColors = (id: string) => personGradients[personIndex(id)] as [string, string];
export const personGradient = (id: string) => `linear-gradient(135deg, ${personColors(id).join(', ')})`;
// The two colours of the screens of a person, those of the interface
// without one: the start, the locked screen, the shutdown, their veils.
export const personPair = (person?: string): [string, string] => person ? personColors(person) : [themeViolet, '#4f46e5'];
