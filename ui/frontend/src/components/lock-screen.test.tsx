import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { LockScreen } from '@/components/lock-screen';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type KeyCheck, type State } from '@/bridge';

const tick = () => new Promise(resolve => setTimeout(resolve, 20));

test('locked, the security key an islet holds is taken back, then given back at the unlock', async () => {
  const calls: string[] = [];
  let inIslet = true;
  let wake: (() => void) | null = null;
  window.go = {desktop: {API: {
    CheckSecurityKey: async (seen: KeyCheck): Promise<KeyCheck> => {
      const now: KeyCheck = inIslet ? {plugged: 'none', hasCode: false, reading: false, error: '', inIslets: ['usb-1-1.2']}
        : {plugged: 'one', hasCode: true, reading: false, error: '', inIslets: []};
      if (JSON.stringify(now) !== JSON.stringify(seen)) return now;
      await new Promise<void>(resolve => { wake = resolve; });
      return now;
    },
    UseDeviceHere: async (id: string) => { calls.push(`take ${id}`); inIslet = false; wake?.(); },
    GiveDeviceBack: async (id: string) => { calls.push(`give ${id}`); },
  } as unknown as ReturnType<typeof api>}};
  const state = {lock: {phase: 'locked', setAside: true}, devices: [], persons: [], vault: {available: true, exists: true, key: true, keyOffered: true}} as unknown as State;
  const view = render(<TooltipProvider><LockScreen state={state}/></TooltipProvider>);
  try {
    for (let i = 0; i < 5; i++) await act(tick);
    assert.deepEqual(calls, ['take usb-1-1.2']);
    assert.ok(document.querySelector('input[type="password"]'), 'the field of the code of the key');
    view.rerender(<TooltipProvider><LockScreen state={{...state, lock: {phase: ''}} as unknown as State}/></TooltipProvider>);
    await act(tick);
    assert.deepEqual(calls, ['take usb-1-1.2', 'give usb-1-1.2']);
  } finally { view.unmount(); (wake as (() => void) | null)?.(); delete window.go; }
});

test('a missing vault cannot turn the lock into a button without a code', () => {
  const state = {lock: {phase: 'locked', setAside: true}, devices: [], persons: []} as unknown as State;
  const view = render(<TooltipProvider><LockScreen state={state}/></TooltipProvider>);
  try {
    assert.ok(document.querySelector('input[type="password"]'));
    assert.equal(document.querySelector<HTMLButtonElement>('button[type="submit"]')?.disabled, true);
  } finally { view.unmount(); }
});
