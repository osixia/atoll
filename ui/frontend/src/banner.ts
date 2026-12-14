import { barFade, barHeight, barWaves, barWidth, wavePositionsPerSecond, waveViolet } from '@/lib/waves';

// The width the layers are drawn at, a large screen, before GTK stretches them.
const bannerWidth = 2560;

// The banner of the captive portal window (cmd/osixia-atoll-viewer): the waves of
// the Osixia Atoll bar, in the violet of the interface, one transparent image per
// layer, from the back, each twice as wide as a large screen so that GTK makes
// it drift in a loop over the dark background of the bar. build.mjs writes
// them in dist/banner-0.svg, banner-1.svg and banner-2.svg, beside the GTK
// stylesheet that draws them, dist/banner.css.
const bannerWaves = barWaves('var(--primary)', 'Osixia Atoll');

export function bannerLayers(): string[] {
  return bannerWaves.map(({opacity, d}) =>
    `<svg xmlns="http://www.w3.org/2000/svg" width="${bannerWidth * 2}" height="${barHeight * 2}" viewBox="0 0 ${barWidth * 2} ${barHeight}" preserveAspectRatio="none">`
    + `<path fill="${waveViolet}" fill-opacity="${opacity}" d="${d}"/></svg>\n`);
}

// The dark background of the bar, as rgb (desktop.Background in osixia-atoll-ui).
const barBackground = '10, 10, 10';

// The GTK stylesheet of the banner: the layers drift at the pace of the bar,
// under its fade, drawn as a fixed gradient of its background colour above
// them. One loop moves each layer by a whole number of widths: its length is
// the least common multiple of their times. GTK stops the animation when the
// system asks for less motion. Use the same reduced cadence as WebKit. Still,
// the waves do not drift (banner-still.css), as chosen in the personalization.
export function bannerStyle(still = false): string {
  const gcd = (a: number, b: number): number => b ? gcd(b, a % b) : a;
  const loop = bannerWaves.reduce((l, {seconds}) => l * seconds / gcd(l, seconds), 1);
  const fade = barFade.map(([at, opacity]) => `rgba(${barBackground}, ${1 - opacity}) ${at * 100}%`).join(', ');
  // CSS lists the top layer first: the fade, then the waves from the front.
  const front = [...bannerWaves.keys()].reverse();
  const each = (fade: string, layer: (i: number) => string) => [fade, ...front.map(layer)].join(', ');
  return `.osixia-atoll-banner {
  background-image: ${each(`linear-gradient(to right, ${fade})`, i => `url("banner-${i}.svg")`)};
  background-size: ${each('100% 100%', () => '200% 100%')};
  background-repeat: ${each('no-repeat', () => 'repeat-x')};
  background-position: ${each('0 0', () => '0 0')};
${still ? '' : `  animation: osixia-atoll-drift ${loop}s steps(${loop * wavePositionsPerSecond}, end) infinite;\n`}}
@keyframes osixia-atoll-drift {
  to { background-position: ${each('0 0', i => `${loop / bannerWaves[i].seconds * 100}% 0`)}; }
}
`;
}
