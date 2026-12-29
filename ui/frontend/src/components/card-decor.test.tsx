import { render } from '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CardDecor, cardSurface, skyOf } from '@/components/card-decor';
import type { EnvironmentStatus, HomeCards } from '@/bridge';

const color = '#2563eb';

test('only Atoll draws a scene, both looks keep the islet colour when open', () => {
  const tile = (look?: HomeCards) => <CardDecor look={look} color={color} phase={0} sky="day" still/>;
  const view = render(tile());
  try {
    for (const look of [undefined, 'atoll'] as const) {
      view.rerender(tile(look));
      assert.ok(view.container.querySelector('[aria-hidden="true"][data-sky="day"][data-decor-still]'));
      assert.equal(cardSurface(look, color, true).borderColor, color);
    }
    view.rerender(tile('sober'));
    assert.equal(view.container.childElementCount, 0);
    assert.equal(cardSurface('sober', color, false).backgroundColor, 'var(--card)');
    assert.equal(cardSurface('atoll', color, false).backgroundColor, 'var(--home-card)');
    assert.equal(cardSurface('atoll', color, false).borderColor, 'var(--home-card-border)');
    assert.equal(cardSurface('sober', color, true).borderColor, color);
  } finally { view.unmount(); }
});

test('the sky follows opening, pausing and closing before the state catches up', () => {
  const sky = (state: EnvironmentStatus['state'], operation: EnvironmentStatus['operation'] = '') =>
    skyOf({state, operation} as EnvironmentStatus);
  assert.equal(sky('off'), 'night');
  assert.equal(sky('off', 'opening'), 'day');
  assert.equal(sky('running', 'releasing'), 'dusk');
  assert.equal(sky('paused'), 'dusk');
  assert.equal(sky('running', 'closing'), 'night');
});
