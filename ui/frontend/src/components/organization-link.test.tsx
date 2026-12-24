import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { lastContact, OrganizationLinkSection } from '@/components/organization-link';
import type { api, OrganizationLink, OrganizationLinkProblem, State } from '@/bridge';

const section = (link: Partial<OrganizationLink> | null, busy = false, extra: Partial<State> = {}) =>
  <OrganizationLinkSection busy={busy} run={async action => action()}
    state={{organizationLink: link && {last: 0, running: false, problem: '', ...link}, ...extra} as unknown as State}/>;
const button = () => document.querySelector('button')!;
const title = () => document.querySelector('[role=status]')?.textContent;

test('without an MDM, nothing', () => {
  const view = render(section(null));
  try { assert.equal(document.body.textContent, ''); } finally { view.unmount(); }
});

test('the last contact, in everyday words', () => {
  const now = new Date(2026, 11, 24, 15, 0).getTime();
  const minutes = (n: number) => lastContact(now - n * 60_000, now);
  assert.equal(lastContact(0, now), 'Aucun contact pour l’instant.');
  assert.equal(minutes(0.5), 'Dernier contact à l’instant.');
  assert.equal(minutes(1), 'Dernier contact il y a 1 minute.');
  assert.equal(minutes(12), 'Dernier contact il y a 12 minutes.');
  assert.equal(minutes(60), 'Dernier contact il y a 1 heure.');
  assert.equal(minutes(23 * 60 + 59), 'Dernier contact il y a 23 heures.');
  assert.equal(minutes(24 * 60), 'Dernier contact le 23 décembre 2026 à 15:00.');
  // The clock went back since.
  assert.equal(minutes(-120), 'Dernier contact le 24 décembre 2026 à 17:00.');
});

test('« Synchroniser maintenant » asks, waits for the end and tells the result', async () => {
  let asked = 0;
  window.go = {desktop: {API: {Synchronize: async () => { asked++; }} as unknown as ReturnType<typeof api>}};
  const view = render(section({last: Date.now() - 12 * 60_000}));
  try {
    assert.equal(title(), 'Votre organisation répond.');
    assert.ok(document.body.textContent?.includes('Dernier contact il y a 12 minutes.'));
    assert.equal(button().textContent, 'Synchroniser maintenant');
    await act(async () => button().click());
    assert.equal(asked, 1);
    // The former problem is not said during a new try.
    view.rerender(section({running: true, problem: 'unreachable'}));
    assert.ok(button().disabled);
    assert.equal(button().getAttribute('aria-busy'), 'true');
    assert.equal(title(), 'Échange en cours…');
    await act(async () => button().click());
    assert.equal(asked, 1);
    view.rerender(section({last: Date.now()}));
    assert.ok(!button().disabled);
    assert.ok(document.body.textContent?.includes('Dernier contact à l’instant.'));
    view.rerender(section({}, true));
    assert.ok(button().disabled);
  } finally { view.unmount(); delete window.go; }
});

test('each problem has its words, and whom to ask', () => {
  const said = new Set<string>();
  for (const problem of ['unreachable', 'server', 'clock', 'enrollment', 'removed', 'version'] as OrganizationLinkProblem[]) {
    const view = render(section({problem, last: Date.now()}));
    try {
      said.add(title()!);
      assert.ok(document.body.textContent?.includes('Dernier contact à l’instant.'));
      assert.ok(!button().disabled);
    } finally { view.unmount(); }
  }
  assert.equal(said.size, 6);
  const support = {organization: {name: 'Lagune', support: {phone: '01'}}} as unknown as Partial<State>;
  const view = render(section({problem: 'server'}, false, support));
  try { assert.ok(document.body.textContent?.includes('contactez votre assistance')); } finally { view.unmount(); }
});
