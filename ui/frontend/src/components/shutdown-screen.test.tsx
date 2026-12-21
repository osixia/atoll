import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import type { api, State } from '@/bridge';
import { ShutdownOverlay, shutdownStep } from './shutdown-screen';

test('a refused shutdown remains visible until dismissed, without forcing a restart', async () => {
  const state = {
    lock: {phase: ''}, environments: [], leaving: {how: 'off', failure: 'Cet ordinateur reste allumé.'},
  } as unknown as State;
  let closed = 0;
  window.go = {desktop: {API: {CancelShutdown: async () => { closed++; }} as unknown as ReturnType<typeof api>}};
  const page = render(<ShutdownOverlay state={state} busy={false} run={async () => assert.fail('unexpected retry')}/>);
  try {
    assert.match(page.container.textContent ?? '', /Extinction impossible/);
    assert.match(page.container.textContent ?? '', /Cet ordinateur reste allumé/);
    const buttons = page.container.querySelectorAll('button');
    assert.equal(buttons.length, 1);
    assert.equal(buttons[0].textContent, 'Fermer');
    await act(async () => buttons[0].click());
    assert.equal(closed, 1);
    state.leaving!.how = 'restart';
    assert.equal(shutdownStep(state)?.how, 'restart');
    assert.equal(shutdownStep({...state, lock: {...state.lock, phase: 'locked'}}), null);
    assert.deepEqual(shutdownStep({...state, lock: {...state.lock, phase: 'off'}}), {how: 'off', step: {kind: 'ending'}});
  } finally { page.unmount(); delete window.go; }
});
