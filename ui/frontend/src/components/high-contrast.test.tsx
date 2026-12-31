import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { cardSurface } from '@/components/card-decor';
import { IsletSea } from '@/components/islet';
import { PageLights, PageWaves } from '@/components/waves';

// High contrast hides them by their class (styles.css).
test('all that is drawn behind the texts can go in high contrast', () => {
  const places = {left: {x: 0, y: 0, width: 1920, height: 1080}, right: {x: 1920, y: 0, width: 1920, height: 1080}};
  const view = render(<><PageLights/><PageLights output="left" places={places}/><PageWaves color="var(--primary)" seed="Osixia Atoll"/><IsletSea color="var(--primary)"/></>);
  try {
    assert.equal(view.container.childElementCount, 4);
    for (const drawn of view.container.children) assert.ok(drawn.matches('.page-decor, .osixia-atoll-decor'));
    assert.match(cardSurface('atoll', '#2563eb', false).backgroundImage, /^var\(--tile-glow,/);
  } finally { view.unmount(); }
});
