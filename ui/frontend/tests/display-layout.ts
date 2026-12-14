import type { DisplayOutput } from '../src/bridge';
import { commonDisplayMode, displayPlacement, displaySize, dragDisplay, mirrorDisplayLayout, placeDisplay, previewDisplayLayout, stepDisplayHeight } from '../src/lib/display-layout';

const screen = (name: string, w: number, h: number, x: number, y = 0, enabled = true): DisplayOutput => ({
  name, label: name, builtin: name === 'laptop', enabled, mode: {width: w, height: h, refresh: 60}, modes: [],
  scale: 1, scales: [1, 2], autoScale: false, recommendedScale: 1, rotation: 0, x, y,
});
const check = (condition: boolean, description: string) => { if (!condition) throw new Error(description); };
const outputs = [screen('laptop', 1366, 768, 0), screen('desk', 2560, 1440, 1366), screen('off', 1920, 1080, 0, 0, false)];
const original = displayPlacement(outputs);

const right = dragDisplay(outputs, 'laptop', 3500, 100);
check(right[0].name === 'desk' && right[1].name === 'laptop' && right[1].x === 2560 && right[1].y === 100, 'combined horizontal and vertical drop');
check(!right[2].enabled && right[2].name === 'off', 'disabled screen stays disabled');
check(displayPlacement(outputs) === original, 'preview must not mutate the current layout');
const up = dragDisplay(outputs, 'laptop', 0, -50000);
check(up[0].y === 0 && up[1].y === 767, 'vertical movement must retain a shared edge');
const down = placeDisplay(outputs, 'laptop', 0, 50000);
check(down[0].y === 1439 && down[1].y === 0, 'lower vertical bound');
check(displayPlacement(dragDisplay(outputs, 'laptop', 0, 0)) === original, 'simple click changes nothing');
check(displayPlacement(placeDisplay(outputs, 'laptop', -1, 0)) === original, 'left edge stays in place');
check(displayPlacement(placeDisplay(outputs, 'desk', 20, 0)) === original, 'right edge stays in place');
check(placeDisplay(outputs, 'missing', 1, 0) === outputs && placeDisplay(outputs, 'off', 0, 0) === outputs, 'missing and disabled screens cannot move');
check(placeDisplay(outputs, 'laptop', 0, NaN) === outputs, 'invalid drag is ignored');

const turned = {...outputs[1], scale: 2, rotation: 90};
// The compositor stays at scale 1 (ARCHITECTURE.md 10.2): the size of a
// screen in the layout is its mode, turned, never divided by a scale.
check(displaySize(turned).w === 1440 && displaySize(turned).h === 2560, 'size includes the rotation, not the scale');
const three = [screen('first', 1366, 768, 0), screen('second', 2560, 1440, 1366), screen('third', 1920, 1080, 3926)];
const across = dragDisplay(three, 'third', -6000, 100);
check(across.map(o => o.name).join(',') === 'third,first,second' && across[1].x === 1920 && across[2].x === 3286, 'three screens reorder and reflow');

const center = stepDisplayHeight(outputs, 'laptop', 1);
check(center[0].y === 336 && center[1].y === 0, 'down arrow centers the shorter screen');
const bottom = stepDisplayHeight(center, 'laptop', 1);
check(bottom[0].y === 672 && bottom[1].y === 0, 'next down arrow aligns the bottom edges');
check(stepDisplayHeight(bottom, 'laptop', 1) === bottom, 'bottom arrow stops at the final alignment');
check(stepDisplayHeight(bottom, 'laptop', -1)[0].y === 336, 'up arrow returns to the center');
check(stepDisplayHeight(center, 'laptop', -1)[0].y === 0, 'next up arrow aligns the top edges');
check(stepDisplayHeight(outputs, 'laptop', -1) === outputs, 'top arrow stops at the first alignment');
const tallUp = stepDisplayHeight(outputs, 'desk', -1);
check(tallUp[0].y === 336 && tallUp[1].y === 0, 'taller screen can also center against the shorter one');
check(stepDisplayHeight(tallUp, 'desk', -1)[0].y === 672, 'taller screen can also align bottom edges');
const free = placeDisplay(outputs, 'laptop', 0, 200);
check(stepDisplayHeight(free, 'laptop', 1)[0].y === 336 && stepDisplayHeight(free, 'laptop', -1)[0].y === 0, 'free placement moves to the next alignment in either direction');
check(stepDisplayHeight([outputs[0], turned], 'laptop', 1)[0].y === 896, 'alignment uses rotated heights, not scaled');
check(stepDisplayHeight(three, 'first', 1)[0].y === 336, 'three-screen alignment uses the other enabled screens');
check(stepDisplayHeight(outputs, 'off', 1) === outputs, 'disabled screen does not participate in alignment');
const staggered = [screen('left', 1000, 1000, 0), screen('middle', 1000, 1000, 1000, 500), screen('right', 1000, 1000, 2000, 1000)];
check(stepDisplayHeight(staggered, 'middle', -1) === staggered && stepDisplayHeight(staggered, 'middle', 1) === staggered, 'disconnected presets never become partial adjustments');
console.log('Display arrangement tests passed.');

const disabled = {...outputs[2], mode: {width: 0, height: 0, refresh: 0}, modes: [{width: 1920, height: 1080, refresh: 60}]};
const proposal = {mirror: false, outputs: [disabled, outputs[1], outputs[0]].map(o => ({
  name: o.name, enabled: true, mode: o.mode, scale: o.scale, autoScale: o.autoScale, rotation: o.rotation, y: o.y,
}))};
const proposed = previewDisplayLayout([outputs[0], outputs[1], disabled], proposal);
check(proposed[0].name === 'off' && proposed[0].mode.width === 1920 && proposed[1].x === 1920, 'enabling a screen previews its preferred mode and reflows the layout');
check(proposal.outputs[0].mode.width === 0, 'preview retains the automatic-mode request for backend fallback');
check(displayPlacement(outputs) === original && !disabled.enabled, 'proposal must not mutate the actual screens');
const mirrored = previewDisplayLayout(outputs, {...proposal, mirror: true});
check(mirrored.every(o => o.x === 0 && o.y === 0), 'mirror preview overlaps without applying');
const compatible = outputs.slice(0, 2).map(o => ({...o, modes: [o.mode, {width: 1280, height: 720, refresh: 60}]}));
check(commonDisplayMode(compatible)?.width === 1280, 'common resolution shared by the full page and compact controls');
const mirrorRequest = mirrorDisplayLayout(compatible, true)!;
check(mirrorRequest.mirror && mirrorRequest.outputs.every(o => o.mode.width === 1280 && o.scale === 1 && !o.autoScale && o.rotation === 0), 'compact mirror request uses the same compatible resolution and scale');
check(!mirrorDisplayLayout([compatible[0]], true) && !mirrorDisplayLayout(outputs, true), 'single screen and incompatible screens cannot mirror');
