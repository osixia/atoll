import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import type { BarSnapshot, BarState } from '@/bridge';
import { Veil } from './veil';
import { ScreenBackdrop } from './screen-backdrop';

function snapshot(state: Partial<BarState>): BarSnapshot {
  return {connected: true, state: {wavesHidden: true, lightsHidden: true, ...state} as BarState};
}

const fade = () => act(async () => { await new Promise(resolve => setTimeout(resolve, 200)); });

test('a veil releases its contents after the fade and keeps a reopened warning', async () => {
  const veil = (state: Partial<BarState>) => <Veil output="screen" snapshot={snapshot(state)}/>;
  const page = render(veil({start: true, osixiaAtoll: 'screen'}));
  try {
    assert.equal(page.container.childElementCount, 0);
    page.rerender(veil({osixiaAtoll: 'other', locked: true}));
    assert.ok(page.container.querySelector('main'));
    page.rerender(veil({}));
    assert.ok(page.container.querySelector('main'));
    page.rerender(veil({idleWarning: true}));
    await fade();
    assert.ok(page.container.querySelector('[role=status]'));
    page.rerender(veil({}));
    await fade();
    assert.equal(page.container.childElementCount, 0);
    page.rerender(veil({identify: [{output: 'screen', number: 2, label: 'Second'}]}));
    assert.match(page.container.textContent ?? '', /Second/);
  } finally { page.unmount(); }
});

test('a covered backdrop releases its picture until the screen is free again', () => {
  const backdrop = (s: BarSnapshot) => <ScreenBackdrop output="screen" snapshot={s}/>;
  const free = snapshot({backgroundPicture: 1});
  const covered = snapshot({shown: {screen: {id: '1', icon: '', name: 'Internet', color: '#123456'}}});
  const page = render(backdrop(free));
  try {
    assert.ok(page.container.querySelector('[style*="background.jpg"]'));
    page.rerender(backdrop(covered));
    assert.equal(page.container.childElementCount, 0);
    page.rerender(backdrop({...covered, connected: false}));
    assert.equal(page.container.childElementCount, 0);
    page.rerender(backdrop(free));
    assert.ok(page.container.querySelector('[style*="background.jpg"]'));
  } finally { page.unmount(); }
});

test('a question darkens the strip above the full window, on its screen only', async () => {
  const page = render(<Veil output="screen" snapshot={snapshot({osixiaAtoll: 'screen', asking: true})}/>);
  try {
    assert.ok(page.container.querySelector('[data-asking]'));
    page.rerender(<Veil output="screen" snapshot={snapshot({osixiaAtoll: 'screen'})}/>);
    assert.equal(page.container.querySelector('[data-asking]'), null);
    page.rerender(<Veil output="screen" snapshot={snapshot({osixiaAtoll: 'other', asking: true})}/>);
    assert.equal(page.container.querySelector('[data-asking]'), null);
  } finally { page.unmount(); }
});
