import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { Countdown } from '@/components/countdown';

// What a screen reader hears of the countdown: every ten seconds and each of
// the last five, the same words kept in between.
test('the countdown is spoken every ten seconds and each of the last five', () => {
  const view = render(<Countdown remaining={30}/>);
  const status = () => view.container.querySelector('[role="status"]')?.textContent;
  assert.equal(status(), 'Retour automatique dans 30 secondes.');
  view.rerender(<Countdown remaining={27}/>);
  assert.equal(status(), 'Retour automatique dans 30 secondes.');
  view.rerender(<Countdown remaining={20}/>);
  assert.equal(status(), 'Retour automatique dans 20 secondes.');
  view.rerender(<Countdown remaining={4}/>);
  assert.equal(status(), 'Retour automatique dans 4 secondes.');
  assert.match(view.container.textContent ?? '', /Retour automatique dans 4 s\./);
  view.unmount();
});
