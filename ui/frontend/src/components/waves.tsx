import { memo, type CSSProperties, type ReactNode } from 'react';
import type { ScreenPlace } from '@/bridge';
import { useDecorations } from '@/hooks/use-decorations';
import { cn } from '@/lib/utils';
import { themeViolet } from '@/lib/colors';
import { pageHeight, pageWaves, pageWaveTopOpacity, pageWidth, waveColor, wavePositionsPerSecond, type WaveLayer } from '@/lib/waves';

// A layer of waves, twice as wide as its box, drifting to the left at its
// pace. CSS steps bound the native cadence; useDecorations also advances it
// on the same clock as the other drawings in this window. Still when less
// motion is requested, or when the personalization asks for still waves.
// Its depth, from 0 at the back, paces how it comes and leaves (styles.css).
function Drifting({layer, depth, width, height, still, children}: {layer: WaveLayer; depth: number; width: number; height: number; still?: boolean; children: ReactNode}) {
  return <svg className={cn('wave-layer absolute inset-y-0 left-0 h-full w-[200%]', !still && 'will-change-transform motion-safe:animate-wave-drift')}
    style={{'--wave-depth': depth, animationDuration: `${layer.seconds}s`, animationTimingFunction: `steps(${layer.seconds * wavePositionsPerSecond}, end)`} as CSSProperties} viewBox={`0 0 ${2 * width} ${height}`} preserveAspectRatio="none">
    {children}
  </svg>;
}

// The waves and the lights (page-decor) go in high contrast (styles.css).

// Waves at the bottom of the pages: in the colour of the
// interface, or of the environment on its page. They fade upwards, under the
// content. Out, they leave, as the veil closes, and come back when it opens.
// Tint draws them in another colour, the same waves still: those of the
// menu, the violet of Atoll over its deep violet, continue those of the window.
// Strength multiplies their opacity: the screens of the start, nothing over
// them, have them brighter.
export const PageWaves = memo(function PageWaves({color, seed, still, out, tint, strength = 1}: {color: string; seed: string; still?: boolean; out?: boolean; tint?: string; strength?: number}) {
  const ref = useDecorations<HTMLDivElement>();
  const id = `page-waves-${seed.replace(/\W/g, '')}`;
  return <div ref={ref} aria-hidden data-rest-wave={still ? undefined : ''} data-wave-out={out ? '' : undefined} className="page-decor pointer-events-none absolute inset-x-0 bottom-0 h-1/2 w-full overflow-hidden transition-[color] duration-500 ease-in-out motion-reduce:transition-none"
    style={{color: tint ?? waveColor(color)}}>
    {pageWaves(color, seed).map((layer, i) => <Drifting key={i} layer={layer} depth={i} width={pageWidth} height={pageHeight} still={still}>
      <defs>
        <linearGradient id={`${id}-${i}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="currentColor" stopOpacity={pageWaveTopOpacity}/>
          <stop offset="1" stopColor="currentColor"/>
        </linearGradient>
      </defs>
      <path fill={`url(#${id}-${i})`} fillOpacity={Math.min(1, layer.opacity * strength)} d={layer.d}/>
    </Drifting>)}
  </div>;
});

// Two lights from the corners of a veil, over its black, under its waves: in
// the colours given, else in that of a page (the violet of Atoll and an
// indigo, for the interface). Gradients, not blurs: drawn once, nothing to
// compute again. Given the places of the screens, the lights span them all,
// as one background, each screen showing its part, the waves continuing
// likewise from one screen to the next: a garland along the whole, one light
// about every screen, at the top then at the bottom, violet then indigo, so
// that a screen in the middle has as many as the others. Along the height
// for screens stacked one above the other. Sized in pixels of the screens,
// from the tallest, they join between screens of different sizes; alone, a
// screen keeps the two lights it had, top left and bottom right.
export function PageLights({color, colors, output, places}: {color?: string; colors?: [string, string]; output?: string; places?: Record<string, ScreenPlace> | null}) {
  const [from, to] = colors ?? (!color || color === 'var(--primary)' ? [themeViolet, '#4f46e5'] : [color, color]);
  const here = output ? places?.[output] : undefined;
  const all = places ? Object.values(places) : [];
  if (!here || all.length < 2 || here.width <= 0 || here.height <= 0) {
    const light = (c: string, at: string) => `radial-gradient(70rem 60rem at ${at}, color-mix(in oklab, ${c} 55%, transparent), transparent 70%)`;
    return <div aria-hidden className="page-decor pointer-events-none absolute inset-0" style={{backgroundImage: `${light(from, '5% 0%')}, ${light(to, '95% 100%')}`}}/>;
  }
  const left = Math.min(...all.map(p => p.x)), top = Math.min(...all.map(p => p.y));
  const width = Math.max(...all.map(p => p.x + p.width)) - left, height = Math.max(...all.map(p => p.y + p.height)) - top;
  const tallest = Math.max(...all.map(p => p.height));
  // 70rem by 60rem on a screen of 1080 pixels at 100 %, as alone.
  const size = `${(tallest * 1.04 / width * 100).toFixed(3)}% ${(tallest * 0.89 / height * 100).toFixed(3)}%`;
  const light = (c: string, at: string) => `radial-gradient(${size} at ${at}, color-mix(in oklab, ${c} 55%, transparent), transparent 70%)`;
  const mean = (values: number[]) => values.reduce((sum, v) => sum + v, 0) / values.length;
  const across = Math.max(1, Math.round(width / mean(all.map(p => p.width))));
  const down = Math.max(1, Math.round(height / mean(all.map(p => p.height))));
  const steps = Math.max(across, down);
  const lights = Array.from({length: steps + 1}, (_, i) => {
    const along = `${(5 + 90 * i / steps).toFixed(3)}%`, side = i % 2 ? '100%' : '0%';
    return light(i % 2 ? to : from, across >= down ? `${along} ${side}` : `${side} ${along}`);
  });
  const percent = (n: number, of: number) => `${(n / of * 100).toFixed(4)}%`;
  return <div aria-hidden className="page-decor pointer-events-none absolute inset-0 overflow-hidden">
    <div className="absolute" style={{left: percent(left - here.x, here.width), top: percent(top - here.y, here.height),
      width: percent(width, here.width), height: percent(height, here.height),
      backgroundImage: lights.join(', ')}}/>
  </div>;
}
