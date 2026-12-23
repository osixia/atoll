import '@/test/dom';
import { mock, test } from 'node:test';
import assert from 'node:assert/strict';
import { act, type ReactNode } from 'react';
import { render } from '@/test/dom';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, State } from '@/bridge';
import { ShutdownDialog, unansweredOffSeconds } from '@/components/shutdown-dialog';

const run = (action: () => Promise<void>) => action();
const choice = (title: string) => [...document.querySelectorAll('button')].find(b => b.textContent?.startsWith(title));
const state = {devices: [], environments: [], lock: {}} as unknown as State;

// The question of the power key, unanswered, turns the computer off at the
// end of its delay, the seconds shown meanwhile (ARCHITECTURE.md 11.1.2).
function withQuestion(body: (calls: unknown[][], page: (change?: Partial<State>, countdown?: boolean) => ReactNode) => Promise<void> | void) {
  return async () => {
    const calls: unknown[][] = [];
    window.go = {desktop: {API: {
      Shutdown: async (...args: unknown[]) => { calls.push(['off', ...args]); },
      TurnOffUnanswered: async () => { calls.push(['unanswered']); },
      Lock: async () => { calls.push(['lock']); },
      Close: async () => {},
    } as unknown as ReturnType<typeof api>}};
    mock.timers.enable({apis: ['setInterval', 'Date'], now: 1_000_000});
    try {
      await body(calls, (change = {}, countdown = true) => <TooltipProvider><ShutdownDialog open mode="full" countdown={countdown}
        onOpenChange={() => {}} busy={false} run={run} state={{...state, ...change}}/></TooltipProvider>);
    } finally { mock.timers.reset(); delete window.go; }
  };
}

const seconds = (n: number) => act(() => { mock.timers.tick(n * 1000); });

test('unanswered, the question of the power key turns the computer off after its delay', withQuestion(async (calls, page) => {
  const view = render(page());
  try {
    assert.match(document.body.textContent ?? '', new RegExp(`Sans réponse, l’ordinateur s’éteint dans ${unansweredOffSeconds} s\\.`));
    await seconds(unansweredOffSeconds - 1);
    assert.match(document.body.textContent ?? '', /s’éteint dans 1 s\./);
    assert.deepEqual(calls, []);
    await seconds(1);
    assert.deepEqual(calls, [['unanswered']]);
    // Once, and the countdown gone.
    await seconds(unansweredOffSeconds);
    assert.deepEqual(calls, [['unanswered']]);
    assert.doesNotMatch(document.body.textContent ?? '', /Sans réponse/);
  } finally { view.unmount(); }
}));

test('a choice, or closing the question, stops its countdown', withQuestion(async (calls, page) => {
  let view = render(page());
  try {
    await act(async () => choice('Verrouiller')!.click());
    await seconds(unansweredOffSeconds * 2);
    assert.deepEqual(calls, [['lock']]);
  } finally { view.unmount(); }
  view = render(page());
  view.unmount();
  await seconds(unansweredOffSeconds * 2);
  assert.deepEqual(calls, [['lock']]);
}));

test('no countdown without the power key, locked, turning off or during that of the battery', withQuestion(async (calls, page) => {
  for (const [change, countdown] of [
    [{}, false],
    [{lock: {phase: 'locked'}}, true],
    [{leaving: {how: 'off'}}, true],
    [{batteryGuard: {offAt: 2_000_000}}, true],
    [{batteryGuard: {turningOff: true}}, true],
  ] as [Partial<State>, boolean][]) {
    const view = render(page(change, countdown));
    try {
      assert.doesNotMatch(document.body.textContent ?? '', /Sans réponse/);
      await seconds(unansweredOffSeconds * 2);
      assert.deepEqual(calls, []);
    } finally { view.unmount(); }
  }
}));

test('an update ready changes nothing to the unanswered shutdown', withQuestion(async (calls, page) => {
  const view = render(page({systemUpdate: {prepared: '2'} as State['systemUpdate']}));
  try {
    assert.match(document.body.textContent ?? '', /Sans réponse, l’ordinateur s’éteint dans/);
    await seconds(unansweredOffSeconds);
    assert.deepEqual(calls, [['unanswered']]);
  } finally { view.unmount(); }
}));

test('« Éteindre » chosen keeps the question of an islet that does not close', withQuestion(async (calls, page) => {
  const view = render(page());
  try {
    await act(async () => choice('Éteindre')!.click());
    await seconds(unansweredOffSeconds * 2);
    assert.deepEqual(calls, [['off', false, false]]);
  } finally { view.unmount(); }
}));
