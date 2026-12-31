import { useId, useState, type CSSProperties } from 'react';
import { useDecorations } from '@/hooks/use-decorations';

// The palm of the islet (Lucide TreePalm, once the icon of Osixia Atoll), its fronds then its
// trunk, scaled from its 24 units onto the islet with its crown at 83.5 36.
const palm = 'translate(38 8) scale(3.5)';
const fronds = [
  {d: 'M13 8c0-2.76-2.46-5-5.5-5S2 5.24 2 8h2l1-1 1 1h4', left: true},
  {d: 'M13 7.14A5.82 5.82 0 0 1 16.5 6c3.04 0 5.5 2.24 5.5 5h-3l-1-1-1 1h-3', left: false},
  {d: 'M5.89 9.71c-2.15 2.15-2.3 5.47-.35 7.43l4.24-4.25.7-.7.71-.71 2.12-2.12c-1.95-1.96-5.27-1.8-7.42.35', left: true},
];
const trunk = 'M11 15.5c.5 2.5-.17 4.5-1 6.5h4c2-5.5-.5-12-1-14';

// A short wavelet in the style of the Lucide Waves icon: three halves from
// x y, up, down, then up again.
function wavelet(x: number, y: number, half: number, height: number) {
  return `M${x} ${y}` + [0, 1, 2].map(i => {
    const h = i % 2 ? height : -height;
    return `c${half / 2} 0 ${half / 2} ${h} ${half} ${h}`;
  }).join('');
}

// The wavelets scattered around the islet, from the back: one behind it on
// the left, two before it; each rocks in place at its own pace (styles.css).
const rows = [
  {d: wavelet(16, 91, 8, 2.5), opacity: 0.6, seconds: 2.8, delay: 0},
  {d: wavelet(112, 102, 9, 3), opacity: 0.8, seconds: 2.3, delay: -0.9},
  {d: wavelet(50, 111, 10, 3), opacity: 1, seconds: 2, delay: -1.6},
];

// The sea under the islet, one swell to the bottom right corner of the card.
const sea = 'M-78 122C-15 119 -22 91 40 95S126 89 180 94V122Z';

// The birds of a passing flock, wings in V, at their places in the flock.
const birds = [{x: 0, y: 0, scale: 1}, {x: 11, y: 5, scale: 0.8}, {x: 20, y: -2, scale: 0.7}];

// Like the ship, move small HTML layers containing fixed SVGs so the flock
// and its wings stay smooth without speeding up the other decorations.
function Flock() {
  return <div data-native-decoration="" className="islet-light">
    <div className="islet-flock absolute top-0 left-0 h-4 w-8 will-change-transform">
      {birds.map(({x, y, scale}, i) => <div key={i} className="absolute origin-top-left"
        style={{left: x, top: y, transform: `scale(${scale})`}}>
        <div className="islet-wing absolute -top-1 -left-1.5 h-1.5 w-3 will-change-transform"
          style={{animationDelay: `${-i * 0.15}s`}}>
          <svg viewBox="-6 -4 12 6" className="size-full overflow-visible" fill="none"
            stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M-5 -2.5q2.5 0 5 2.5q2.5-2.5 5-2.5"/>
          </svg>
        </div>
      </div>)}
    </div>
  </div>;
}

// The sky of an islet, from the state of its environment (styles.css): the
// sun by day, setting at dusk, the moon at night, or none.
export type Sky = 'day' | 'dusk' | 'night' | 'none';

// The sun at 132 24, its rays turning slowly; the crescent of the Lucide Moon
// icon beside it, and a few stars. The sun goes round 113 111 to set behind
// the sea at 26 92, in the west on the left.
const rays = Array.from({length: 8}, (_, i) => {
  const angle = i * Math.PI / 4, x = Math.cos(angle), y = Math.sin(angle);
  return `M${132 + x * 10} ${24 + y * 10}L${132 + x * 13} ${24 + y * 13}`;
});
const stars = [{x: 104, y: 14}, {x: 150, y: 44}, {x: 112, y: 36}];

function SkyOf({clip}: {clip: string}) {
  return <>
    <clipPath id={clip}><rect x="0" y="-60" width="200" height="152"/></clipPath>
    <g clipPath={`url(#${clip})`}><g className="islet-sun"><g className="islet-sun-arc"><g className="islet-sun-body">
      <circle cx="132" cy="24" r="7" fillOpacity="0.4"/>
      <g className="islet-rays" fill="none">{rays.map(d => <path key={d} d={d}/>)}</g>
    </g></g></g></g>
    <g className="islet-moon"><g className="islet-moon-swing"><path transform="translate(120 12)" fillOpacity="0.4" strokeWidth="1.5" d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></g></g>
    <g className="islet-stars" stroke="none">{stars.map(({x, y}, i) =>
      <path key={i} className="islet-star" style={{animationDelay: `${-i * 0.8}s`}} d={`M${x} ${y - 3}l1 2 2 1-2 1-1 2-1-2-2-1 2-1z`}/>)}</g>
  </>;
}

// The old pirate ship that sails by, across the whole card, on its
// waterline at 0 0, facing right (styles.css).
function Ship() {
  // Translate and rock small HTML layers: WebKit can composite the fixed SVG
  // smoothly, instead of resampling a moving SVG at the shared clock's rate.
  // Draw at the displayed size (1.7 times the viewBox), rather than enlarging
  // the composited bitmap in the drift. Both layers turn on the waterline
  // and contain the whole ship, since WebKit cuts a smaller layer's overflow.
  return <div data-native-decoration="" className="islet-sea">
    <div className="islet-ship absolute top-[-40.8px] left-[-27.2px] h-[47.6px] w-[54.4px] origin-[27.2px_40.8px] will-change-transform">
      <div className="islet-bob size-full origin-[27.2px_40.8px] will-change-transform">
        <ShipDrawing/>
      </div>
    </div>
  </div>;
}

// The drawing of the ship, on its waterline at 0 0 of its viewBox, facing
// right; also the ship of the sends between islets (files-crossing).
export function ShipDrawing() {
  return <svg viewBox="-16 -24 32 28" className="size-full overflow-visible" focusable="false"
    fill="currentColor" stroke="currentColor" strokeWidth="1" strokeLinecap="round" strokeLinejoin="round">
    <path fillOpacity="0.4" d="M-12 -4h24l-3 4h-18zM-12 -4v-3h5v3"/>
    <path fill="none" d="M-3 -4v-15M6 -4v-12"/>
    <path fillOpacity="0.4" d="M-7 -17q4 1 8 0v5q-4 1-8 0zM-7 -10.5q4 1 8 0v4q-4 1-8 0zM2.5 -14q3.5 1 7 0v4.5q-3.5 1-7 0z"/>
    <path d="M-3 -19h-5l1.5 1.5-1.5 1.5h5z"/>
  </svg>;
}

// An islet without its sky, its flock or its ship: the palm of the icon on
// its mound, in the drawing of the home cards. Lively, its palm sways as on
// the cards (styles.css); otherwise it stays still. The monkey of a send
// (files-crossing), given its class and its colour, hides in the fronds
// until it plays;
// turned, it faces left.
export function PalmIslet({lively = false, monkey, monkeyColor, turned = false, reach = 'right'}: {lively?: boolean; monkey?: string; monkeyColor?: string; turned?: boolean; reach?: 'left' | 'right'}) {
  const crown = <g className={lively ? 'islet-crown' : undefined}>
    {fronds.map(({d, left}) => <g key={d} className={lively ? (left ? 'islet-frond islet-frond-left' : 'islet-frond') : undefined}>
      <path transform={palm} fillOpacity="0.4" strokeWidth="0.75" d={d}/>
    </g>)}
  </g>;
  const drawing = {viewBox: '40 6 84 96', focusable: 'false' as const, fill: 'currentColor', stroke: 'currentColor', strokeWidth: '2.5', strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const};
  const traveller = monkey && <g className={`crossing-monkey ${monkey}`} style={monkeyColor ? {color: monkeyColor} : undefined}><g transform={turned ? 'scale(-1 1)' : undefined}><Monkey/></g></g>;
  // WebKit cuts what overflows the layer of an islet, lively or laid over
  // the layer of the ship, and the monkey jumps far outside it: it goes in a
  // still drawing of its own, over the islet rather than behind the fronds,
  // twice as wide, reaching towards the ship (reach), at the same scale:
  // the islet maps 84 by 96 units, from 40 6, centred on its square, so that
  // its left edge is at 34; 192 units on twice its width.
  const wide = reach === 'right' ? {viewBox: '34 6 192 96', className: 'left-0'} : {viewBox: '-62 6 192 96', className: '-left-full'};
  return <div className="relative size-full">
    <div className={lively ? 'osixia-atoll-islet size-full' : 'size-full'} data-sky={lively ? 'day' : undefined}>
      <svg {...drawing} className="svg-unzoomed size-full overflow-visible">
        <path fillOpacity="0.4" d="M44 99c6-10 21-15 38-15s32 5 38 15"/>
        <g className={lively ? 'islet-palm' : undefined}>
          <path transform={palm} fillOpacity="0.5" strokeWidth="0.75" d={trunk}/>
          {crown}
        </g>
      </svg>
    </div>
    {traveller && <svg {...drawing} viewBox={wide.viewBox} className={`svg-unzoomed pointer-events-none absolute top-0 h-full w-[200%] overflow-visible ${wide.className}`}>{traveller}</svg>}
  </div>;
}

// A small cartoon monkey standing on 0 0, facing right: its tail, its body,
// its ears and its head; also the monkey of a send (files-crossing).
export function Monkey() {
  return <g transform="scale(1.3)" strokeWidth="1" fillOpacity="0.9">
    <path fill="none" d="M-2 -3c-4 0-5.5-3-4.5-6s3-2 2.5 0"/>
    <ellipse cx="0" cy="-4" rx="3" ry="3.6"/>
    <circle cx="3.2" cy="-11.5" r="1.3"/>
    <circle cx="-2.4" cy="-11.5" r="1.3"/>
    <circle cx="0.4" cy="-10" r="3.2"/>
  </g>;
}

// A flock flies by every 50 s, the monkey comes out every 120 s, in the
// middle of its cycle, and a pirate ship sails by every 80 s (styles.css).
// The phase of the islet, from 0 to 1, shifts them so that the cards take
// turns; the first flock comes after a few seconds, the first ship after
// twelve, the first monkey after twenty.
const flockDelay = (phase: number) => `${4 - phase * 50}s`;
const monkeyDelay = (phase: number) => `${-40 - phase * 120}s`;
const shipDelay = (phase: number) => `${12 - phase * 80}s`;

// The islet of an environment on its home card, in its colour: the palm of
// the icon on a mound, among a few wavelets, under its sky. The wavelets rock and the palm
// sways; now and then a flock flies by, and a monkey
// hidden in the fronds climbs down, wanders on the islet and hurries back up. Hovering
// the card shakes the palm and splashes (styles.css).
// place sets it in its box, at the bottom right by default.
export function Islet({color, phase, sky, still, place = 'right-2 bottom-2'}: {color: string; phase: number; sky: Sky; still?: boolean; place?: string}) {
  const clip = useId();
  // The sky it comes from, for the way of the sun and the moon when it
  // changes; none when the card shows.
  const [skies, setSkies] = useState<{from?: Sky; to: Sky}>({to: sky});
  if (sky !== skies.to) setSkies({from: skies.to, to: sky});
  const waves = (from: number, to: number) => rows.slice(from, to).map(({d, opacity, seconds, delay}) =>
    <path key={d} className="islet-wave" strokeOpacity={opacity} d={d}
      style={{animationDuration: `${seconds}s`, animationDelay: `${delay}s`}}/>);
  const ref = useDecorations<HTMLDivElement>();
  return <div ref={ref} aria-hidden="true" data-decor-still={still || undefined}
    className={`osixia-atoll-islet pointer-events-none absolute ${place} z-0 h-30 w-40 select-none opacity-50 dark:opacity-65`} data-sky={sky} data-sky-from={skies.from}
    style={{color, '--islet-flock-delay': flockDelay(phase), '--islet-monkey-delay': monkeyDelay(phase), '--islet-ship-delay': shipDelay(phase)} as CSSProperties}>
    {sky !== 'night' && <Ship/>}
    <Flock/>
    {/* Leave the menu clear while keeping the full track of the ship and birds. */}
    <svg className="svg-unzoomed relative size-full origin-bottom-right scale-70" focusable="false" viewBox="0 0 160 120" overflow="visible">
      <g fill="currentColor" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
        <SkyOf clip={clip}/>
        <path stroke="none" fillOpacity=".18" d={sea}/>
        <g fill="none">{waves(0, 1)}</g>
        <path fillOpacity="0.4" d="M44 99c6-10 21-15 38-15s32 5 38 15"/>
        <g className="islet-palm"><g className="islet-boing">
          <path transform={palm} fillOpacity="0.5" strokeWidth="0.75" d={trunk}/>
          <g className="islet-day"><g className="islet-monkey"><g className="islet-monkey-face"><Monkey/></g></g></g>
          <g className="islet-crown">
            {fronds.map(({d, left}) => <g key={d} className={left ? 'islet-frond islet-frond-left' : 'islet-frond'}>
              <path transform={palm} fillOpacity="0.4" strokeWidth="0.75" d={d}/>
            </g>)}
          </g>
        </g></g>
        <g fill="none"><g className="islet-splash">{waves(1, 3)}</g></g>
      </g>
    </svg>
  </div>;
}

// The sea alone, where Islet has it, without islet nor wavelets, still: on the
// card that adds an islet.
export function IsletSea({color}: {color: string}) {
  return <div aria-hidden="true" className="osixia-atoll-decor pointer-events-none absolute right-2 bottom-0 z-0 h-30 w-40 opacity-50 select-none dark:opacity-65" style={{color}}>
    <svg className="svg-unzoomed size-full origin-bottom-right scale-70" focusable="false" viewBox="0 0 160 120" overflow="visible">
      <path fill="currentColor" fillOpacity=".18" d={sea}/>
    </svg>
  </div>;
}
