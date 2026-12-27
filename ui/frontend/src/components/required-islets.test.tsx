import '@/test/dom';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { act } from 'react';
import { render } from '@/test/dom';
import type { State } from '@/bridge';
import { RequiredIslets } from '@/components/required-islets';

const blocked = (extra: Partial<State> = {}) => ({
  environments: [{id: 'a', name: 'Ancien bureau'}],
  requiredIslets: [{key: 'bureau', name: 'Bureau', state: 'blocked', by: 'a', done: 0, total: 0}], ...extra,
}) as unknown as State;

test('an islet that waits for another to leave says which, and opens its page', async () => {
  const pages: string[] = [];
  const view = render(<RequiredIslets state={blocked()} navigate={panel => { pages.push(panel); }}/>);
  try {
    assert.match(document.body.textContent ?? '', /Retirez d’abord « Ancien bureau », qui prend sa place/);
    assert.doesNotMatch(document.body.textContent ?? '', /sans rien à faire/);
    await act(async () => { document.querySelector('button')!.click(); });
    assert.deepEqual(pages, ['a']);
  } finally {
    view.unmount();
  }
});

test('one the person may not remove sends to who can', () => {
  for (const extra of [{isletChangesRefused: true}, {removalRefused: ['a']}, {environments: []}] as Partial<State>[]) {
    const view = render(<RequiredIslets state={blocked(extra)} navigate={() => {}}/>);
    try {
      assert.match(document.body.textContent ?? '', /prend sa place et ne peut pas être retiré ici : demandez à l’administrateur/);
      assert.equal(document.querySelectorAll('button').length, 0);
    } finally {
      view.unmount();
    }
  }
});
