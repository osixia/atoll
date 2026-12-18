import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type PointerSettings, type State } from '@/bridge';
import { TooltipProvider } from '@/components/ui/tooltip';
import { PointerSection } from '@/components/pointer-card';

test('one shared set of pointer controls, touchpad switches only when present', async () => {
  const settings = {leftHanded: false, speed: 0.25, acceleration: true, naturalScroll: false,
    tapToClick: false, disableWhileTyping: true, disableWithMouse: false};
  const personal: PointerSettings[] = [], policy: PointerSettings[] = [];
  window.go = {desktop: {API: {
    SetPointer: async (value: PointerSettings) => { personal.push(value); },
    SetPolicyPointer: async (value: PointerSettings) => { policy.push(value); },
  } as unknown as ReturnType<typeof api>}};
  const page = (hasTouchpad: boolean, adminShown = false) => <TooltipProvider>
    <PointerSection state={{pointer: {...settings, error: '', hasTouchpad}, admin: {available: true}, adminShown,
      policyImposed: {input: {touchpadDisableWhileTyping: true}}, locked: {touchpadDisableWhileTyping: 'all'}} as unknown as State}
      busy={false} run={action => action()}/>
  </TooltipProvider>;
  const view = render(page(false));
  try {
    assert.doesNotMatch(document.body.textContent ?? '', /pavé tactile|organisation/);
    assert.equal(document.querySelectorAll('[role="switch"]').length, 1);
    view.rerender(page(true));
    assert.match(document.body.textContent ?? '', /Souris et pavé tactile/);
    assert.match(document.body.textContent ?? '', /par votre organisation/);
    assert.equal(document.querySelectorAll('[role="slider"]').length, 1);
    assert.equal(document.querySelectorAll('[role="switch"]').length, 4);
    assert.ok(document.querySelector<HTMLButtonElement>('#touchpadDisableWhileTyping')?.disabled);
    await act(async () => document.getElementById('touchpadTapToClick')!.click());
    assert.deepEqual(personal, [{...settings, tapToClick: true}]);
    view.rerender(page(true, true));
    await act(async () => document.getElementById('touchpadDisableWithMouse')!.click());
    assert.deepEqual(policy, [{...settings, disableWithMouse: true}]);
  } finally {
    view.unmount();
    delete window.go;
  }
});
