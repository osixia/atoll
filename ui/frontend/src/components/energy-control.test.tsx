import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import type { State } from '@/bridge';
import { BatteryOptimization, canChooseProfile } from '@/components/energy-control';
import { TooltipProvider } from '@/components/ui/tooltip';

const laptop = () => ({
  admin: {available: true, protected: false}, adminShown: true,
  power: {source: 'battery', activeProfile: 'power-saver', profiles: [{id: 'power-saver', available: true}], canSet: true},
  batteryGuard: {usualProfile: 'performance', optimizeOnBattery: true, onLaptopBattery: true},
  policyImposed: {powerProfile: false, optimizeOnBattery: true},
  locked: {optimizeOnBattery: 'all'},
} as unknown as State);
const view = (state: State) => render(<TooltipProvider>
  <BatteryOptimization state={state} busy={false} run={async action => action()}/>
</TooltipProvider>);

test('the battery lock holds on battery and leaves the usual profile free on mains', () => {
  const state = laptop();
  assert.equal(canChooseProfile(state), false);
  state.batteryGuard!.onLaptopBattery = false;
  assert.equal(canChooseProfile(state), true);
  const page = view(state);
  try {
    assert.match(page.container.textContent ?? '', /par votre organisation/);
    const buttons = [...page.container.querySelectorAll('button')];
    assert.equal(buttons.length, 2);
    assert.ok(buttons.every(button => button.disabled));
  } finally { page.unmount(); }
  state.locked!.optimizeOnBattery = 'person';
  const person = view(state);
  try {
    assert.equal(person.container.querySelectorAll('button:disabled').length, 1);
  } finally { person.unmount(); }
});

test('the profile lock leaves optimization free and desktops have no battery switch', () => {
  const state = laptop();
  state.locked = {};
  state.policyImposed!.powerProfile = true;
  state.policyImposed!.optimizeOnBattery = false;
  assert.equal(canChooseProfile(state), false);
  const page = view(state);
  try { assert.equal(page.container.querySelectorAll('button:disabled').length, 0); }
  finally { page.unmount(); }
  for (const source of ['ups', 'mains'] as const) {
    state.power.source = source;
    const desktop = view(state);
    try { assert.equal(desktop.container.textContent, ''); }
    finally { desktop.unmount(); }
  }
});
