import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { FixLock, PolicyRules, TransferLock } from '@/components/admin-rules';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { State } from '@/bridge';
import { lockedForAll, setBy } from '@/lib/organization';

const admin = {admin: {available: true, protected: false}, adminShown: true};

test('setBy says the organisation for a lock of the MDM, the administrator otherwise', () => {
  const state = {locked: {usb: 'all', camera: 'person', export: 'all'}} as unknown as State;
  assert.equal(setBy(state, 'usb'), 'par votre organisation');
  assert.equal(setBy(state, 'camera'), 'par votre organisation');
  assert.equal(setBy(state, 'export'), 'par votre organisation');
  assert.equal(setBy(state, 'microphone'), 'par l’administrateur');
  assert.equal(setBy(state, ['usb', 'camera']), 'par votre organisation');
  // Part of it the administrator's: not said the organisation's.
  assert.equal(setBy(state, ['usb', 'microphone']), 'par l’administrateur');
  assert.equal(setBy(state, []), 'par l’administrateur');
  assert.equal(setBy({} as State, 'usb'), 'par l’administrateur');
  assert.equal(setBy(null, 'usb'), 'par l’administrateur');
  assert.ok(lockedForAll(state, 'usb'));
  assert.ok(!lockedForAll(state, 'camera'));
});

test('in the administrator mode, what the MDM locks for everyone is greyed, what it locks for the person is not', () => {
  const run = async (action: () => Promise<void>) => action();
  const view = (locked: Record<string, string>) => {
    const state = {...admin, locked, transfer: {exportAllowed: false}} as unknown as State;
    return render(<TooltipProvider>
      <FixLock state={state} setting="batteryPercentage" what="le pourcentage" imposed busy={false} run={run}/>
      <TransferLock state={state} rule="export" busy={false} run={run}/>
      <PolicyRules state={state} busy={false} run={run} rules={[{rule: 'usb', title: 'USB', description: 'Clés et disques.', forbidden: true}]}/>
    </TooltipProvider>);
  };
  const controls = () => [...document.querySelectorAll('button')] as HTMLButtonElement[];
  const all = view({batteryPercentage: 'all', export: 'all', usb: 'all'});
  try {
    assert.equal(controls().length, 3);
    assert.ok(controls().every(b => b.disabled), 'locked for everyone');
    assert.ok(controls()[0].getAttribute('aria-label')?.includes('Réglé par votre organisation'));
    assert.ok(document.body.textContent?.includes('Réglé par votre organisation.'));
  } finally {
    all.unmount();
  }
  const person = view({batteryPercentage: 'person', export: 'person', usb: 'person'});
  try {
    assert.ok(controls().every(b => !b.disabled), 'locked for the person');
    assert.ok(controls()[0].getAttribute('aria-label')?.includes('Fixé par votre organisation'));
  } finally {
    person.unmount();
  }
});
