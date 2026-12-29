import { render } from '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Steps } from '@/components/steps';

const names = ['Langue', 'Heure et clavier', 'Disque', 'Installer'];

test('only the steps reached are gone back to', () => {
  const asked: number[] = [];
  const view = render(<Steps names={names} at={1} reached={2} go={to => asked.push(to)}/>);
  try {
    const buttons = [...view.container.querySelectorAll('button')];
    assert.deepEqual(buttons.map(b => b.disabled), [false, false, false, true]);
    assert.equal(buttons[0].getAttribute('aria-label'), 'Étape 1 sur 4 : Langue, faite');
    assert.equal(buttons[1].getAttribute('aria-current'), 'step');
    for (const button of buttons) button.click();
    assert.deepEqual(asked, [0, 1, 2]);
    view.rerender(<Steps names={names} at={1} reached={2} busy go={to => asked.push(to)}/>);
    assert.ok(([...view.container.querySelectorAll('button')]).every(b => b.disabled));
  } finally { view.unmount(); }
});

test('without a way back, the steps only say where the person is', () => {
  const view = render(<Steps names={names} at={1}/>);
  try {
    assert.equal(view.container.querySelectorAll('button').length, 0);
    assert.ok(view.container.querySelector('[aria-current="step"]')?.textContent?.includes('Étape 2 sur 4 : Heure et clavier'));
  } finally { view.unmount(); }
});
