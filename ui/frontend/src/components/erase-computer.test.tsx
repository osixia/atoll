import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { EraseComputerSection } from '@/components/erase-computer';
import { shutdownStep } from '@/components/shutdown-screen';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, State } from '@/bridge';

const button = (text: string) => {
  const found = [...document.querySelectorAll('button')].find(b => b.textContent?.trim() === text);
  assert.ok(found, text);
  return found;
};
const text = () => document.body.textContent ?? '';
const typeIn = (field: HTMLInputElement, value: string) => act(() => {
  field.focus();
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value')?.set?.call(field, value);
  field.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true}));
});
const send = () => act(async () => {
  assert.equal(button('Tout effacer').disabled, false);
  document.querySelector('form')!.dispatchEvent(new Event('submit', {bubbles: true, cancelable: true}));
});
const show = (state: State) => render(<TooltipProvider><EraseComputerSection state={state} busy={false}/></TooltipProvider>);
const at = (more: object) => ({admin: {available: true, protected: true, open: true, retryAfter: 0}, computerErase: {wholeDisk: false, underWay: false}, ...more}) as unknown as State;

test('erasing the computer needs the loss accepted and the code again', async () => {
  const codes: string[] = [];
  let refused = 'Code administrateur incorrect.';
  window.go = {desktop: {API: {EraseComputer: async (code: string) => { codes.push(code); if (refused) throw new Error(refused); }} as unknown as ReturnType<typeof api>}};
  const view = show(at({}));
  try {
    act(() => button('Effacer…').click());
    assert.match(text(), /Toutes les personnes, tous les îlots/);
    assert.match(text(), /Exportez d’abord/);
    assert.match(text(), /quelques minutes au plus/);
    assert.equal(button('Tout effacer').disabled, true);
    act(() => document.querySelector<HTMLButtonElement>('[role="checkbox"]')!.click());
    assert.equal(button('Tout effacer').disabled, true, 'without the code');
    const code = () => document.querySelector<HTMLInputElement>('input[type="password"]')!;
    typeIn(code(), 'faux');
    await send();
    assert.deepEqual(codes, ['faux']);
    assert.match(text(), /Code administrateur incorrect/);
    assert.equal(code().value, '', 'the code kept');
    refused = '';
    typeIn(code(), 'une phrase longue');
    await send();
    assert.deepEqual(codes, ['faux', 'une phrase longue']);
    assert.doesNotMatch(text(), /Tout effacer/);
  } finally { view.unmount(); delete window.go; }
});

test('without a code the loss accepted is enough, and hours are said', () => {
  const view = show(at({admin: {available: true, protected: false, open: true, retryAfter: 0}, computerErase: {wholeDisk: true, underWay: false}}));
  try {
    act(() => button('Effacer…').click());
    assert.match(text(), /plusieurs heures : laissez cet ordinateur branché/);
    assert.equal(document.querySelector('input[type="password"]'), null);
    act(() => document.querySelector<HTMLButtonElement>('[role="checkbox"]')!.click());
    assert.equal(button('Tout effacer').disabled, false);
  } finally { view.unmount(); }
});

test('no erasing out of our ISO, and one under way covers the screen', () => {
  const view = show(at({computerErase: null}));
  try { assert.equal(view.container.textContent, ''); } finally { view.unmount(); }
  assert.deepEqual(shutdownStep(at({computerErase: {wholeDisk: false, underWay: true}})), {how: 'erase', step: {kind: 'ending'}});
});
