import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { IsletGraphics3D } from '@/components/pages/environment';

const id = 'islet-00000001';
const base = {
  environments: [{id, name: 'Travail', state: 'running', color: '', imported: true} as EnvironmentStatus],
  admin: {available: true, protected: true, open: false}, isletPolicies: {[id]: {nameable: false, forbidden: [], imposed: [], devices: {}}},
  environmentBackups: {}, environmentSecureBoot: {[id]: true}, guestServices: {}, answeringIslets: [id], silentIslets: [],
} as unknown as State;
const text = () => document.body.textContent ?? '';
test('3D is optional on supported islets and a global ban takes precedence over an individual lock', async () => {
  const calls: [string, boolean][] = [];
  window.go = {desktop: {API: {SetEnvironmentGraphics3D: async (id: string, on: boolean) => { calls.push([id, on]); }} as unknown as ReturnType<typeof api>}};
  const row = (graphics3d?: boolean, policy = {}) => {
    const state = {...base, isletPolicies: {[id]: {...base.isletPolicies![id], graphics3d}}, ...policy};
    return <IsletGraphics3D state={state} id={id} busy={false} run={action => action()}/>;
  };
  const toggle = () => document.querySelector<HTMLButtonElement>('[role="switch"]');
  const view = render(row());
  try {
    assert.equal(toggle(), null);
    view.rerender(row(true));
    assert.equal(toggle()?.getAttribute('aria-checked'), 'true');
    await act(async () => toggle()?.click());
    assert.deepEqual(calls, [[id, false]]);
    view.rerender(row(false, {isletGraphics3d: 'off', locked: {isletGraphics3d: 'all'}, isletPolicies: {[id]: {...base.isletPolicies![id], graphics3d: false, imposed: ['graphics3d']}}}));
    assert.equal(toggle()?.disabled, true);
    assert.equal(toggle()?.getAttribute('aria-checked'), 'false');
    assert.match(text(), /par votre organisation/);
    view.rerender(row(false, {isletGraphics3d: 'on', isletPolicies: {[id]: {...base.isletPolicies![id], graphics3d: false, imposed: ['graphics3d']}}}));
    assert.equal(toggle()?.disabled, true);
    assert.match(text(), /par l’administrateur/);
  } finally { view.unmount(); }
});
