import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { OrganizationAssistanceSection } from '@/components/organization-assistance';
import type { api, OrganizationAssistance, OrganizationLink, State } from '@/bridge';

const section = (link: Partial<OrganizationLink> | null, assistance?: Partial<OrganizationAssistance>) =>
  <OrganizationAssistanceSection busy={false} state={{organizationLink: link && {last: 0, running: false, problem: '', ...link},
    organizationAssistance: {waiting: false, received: 0, ...assistance}} as unknown as State}/>;
const said = () => document.body.textContent ?? '';
const button = (name: string) => [...document.querySelectorAll('button')].find(b => b.textContent === name);

test('without an MDM, or once removed from it, nothing', () => {
  for (const link of [null, {problem: 'removed' as const}]) {
    const view = render(section(link));
    try { assert.equal(said(), ''); } finally { view.unmount(); }
  }
});

test('what leaves is said before it does, a refusal stays with the message', async () => {
  const sent: string[] = [];
  let refuse = true;
  window.go = {desktop: {API: {AskAssistance: async (text: string) => { sent.push(text); if (refuse) throw 'Attendez.'; }} as unknown as ReturnType<typeof api>}};
  const view = render(section({last: Date.now()}));
  try {
    await act(async () => button('Demander de l’aide')!.click());
    for (const word of ['votre message', 'le nom de cet ordinateur', 'sa version', 'son état', 'ne partent pas']) assert.ok(said().includes(word), word);
    assert.equal(sent.length, 0);
    assert.equal(document.querySelector('textarea')!.maxLength, 1000);
    const form = document.querySelector('form')!;
    const submit = () => act(async () => { form.dispatchEvent(new Event('submit', {bubbles: true, cancelable: true})); });
    await submit();
    assert.deepEqual(sent, ['']);
    assert.ok(said().includes('Attendez.') && document.querySelector('form'));
    refuse = false;
    await submit();
    assert.equal(sent.length, 2);
    assert.ok(!document.querySelector('form'));
  } finally { view.unmount(); delete window.go; }
});

test('where the request is: leaving, waiting for the network, received', () => {
  const view = render(section({running: true}, {waiting: true}));
  const title = () => document.querySelector('[role=status]')?.textContent;
  try {
    assert.equal(title(), 'Envoi de votre demande…');
    assert.ok(!button('Demander de l’aide'));
    view.rerender(section({problem: 'unreachable'}, {waiting: true}));
    assert.equal(title(), 'Votre demande n’est pas encore partie.');
    assert.ok(said().includes('partira toute seule'));
    view.rerender(section({problem: 'removed'}, {waiting: true}));
    assert.equal(title(), 'Votre demande ne peut pas partir.');
    assert.ok(!said().includes('toute seule'));
    view.rerender(section({}, {received: new Date(2026, 11, 24, 15, 0).getTime()}));
    assert.equal(title(), 'Votre organisation a reçu votre demande.');
    assert.ok(said().includes('24 décembre 2026'));
    assert.ok(button('Demander de l’aide'));
  } finally { view.unmount(); }
});
