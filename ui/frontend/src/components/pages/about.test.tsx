import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import type { api, Panel, State } from '@/bridge';
import { DetailsPage } from '@/components/about';
import { AboutQuestions, questionGroups } from '@/components/about-questions';
import { tabOf, trail } from '@/navigation';
import { AboutPage } from './about';

const base = {environments: [], networks: [], ethernet: [], tunnels: [], devices: [], publicName: 'Portable de Lucie'};
async function open(change = {}, components: unknown[] = [{id: 'a', name: 'Réseau', state: 'ready'}, {id: 'b', name: 'USB', state: 'ready'}]) {
  window.go = {desktop: {API: {About: async () => ({checkedAt: 1, components})} as unknown as ReturnType<typeof api>}};
  const opened: Panel[] = [];
  const view = render(<AboutPage state={{...base, ...change} as unknown as State} busy={false} run={action => action()} navigate={panel => opened.push(panel)}/>);
  await act(async () => {});
  return {opened, text: () => view.container.textContent ?? '', button: (text: string) => [...view.container.querySelectorAll('button')].find(b => b.textContent?.startsWith(text)),
    close: () => { view.unmount(); delete window.go; }};
}

test('alone, À propos opens the questions and the shortcuts, without organisation nor assistance', async () => {
  const page = await open();
  try {
    assert.match(page.text(), /Tout fonctionne\.2 éléments vérifiés.*Portable de Lucie/);
    assert.doesNotMatch(page.text(), /Votre organisation|Votre assistance/);
    act(() => page.button('Questions fréquentes')!.click());
    act(() => page.button('Raccourcis')!.click());
    assert.deepEqual(page.opened, ['questions', 'shortcuts']);
  } finally { page.close(); }
});

test('whom to call shows at once, with the request of help only on a managed computer', async () => {
  const support = {name: 'Assistance', hours: '9 h à 18 h', phone: '01 23 45 67 89', email: 'aide@example.org'};
  let page = await open({organization: {name: 'Exemple', support}});
  try {
    assert.match(page.text(), /9 h à 18 h01 23 45 67 89aide@example\.org/);
    assert.ok(!page.button('Demander de l’aide') && !page.button('Votre organisation'));
  } finally { page.close(); }
  page = await open({organizationLink: {last: 1, running: false, problem: ''}, organizationSees: 'state'});
  try {
    assert.ok(page.button('Demander de l’aide'));
    act(() => page.button('Votre organisation')!.click());
    assert.deepEqual(page.opened, ['exchanges']);
  } finally { page.close(); }
});

test('the tile of the organisation says what does not pass by itself', async () => {
  for (const [problem, said] of [['removed', true], ['version', true], ['enrollment', true], ['clock', true], ['unreachable', false], ['server', false]] as const) {
    const page = await open({organizationLink: {last: 1, running: false, problem}});
    try { assert.equal(/ne gère plus|ne connaît pas|ne reconnaît pas|semble fausse|ne répond pas|n’a pas pu/.test(page.text()), said, problem); } finally { page.close(); }
  }
});

test('its pages lead back to it, and the delays of the lock are in « Mon espace »', () => {
  for (const panel of ['details', 'questions', 'shortcuts', 'exchanges'] as Panel[]) {
    assert.equal(tabOf(panel), 'about');
    assert.deepEqual(trail(panel), ['about', panel]);
  }
  assert.equal(questionGroups.flatMap(g => g.questions).find(q => q.id === 'lock')!.page, 'space');
});

test('the state opens the details, whole when all is well, by its button beside those of a problem', async () => {
  let page = await open();
  try {
    act(() => page.button('Tout fonctionne')!.click());
    assert.deepEqual(page.opened, ['details']);
  } finally { page.close(); }
  page = await open({problem: {kind: 'tunnels', bad: true}, vpn: {configs: []}});
  try {
    assert.ok(document.querySelector('[data-icon-motion="state"] .osixia-atoll-state-pulse'));
    assert.ok(page.button('Réessayer') && !page.button('Un réseau privé'));
    act(() => page.button('Voir les détails')!.click());
    assert.deepEqual(page.opened, ['details']);
  } finally { page.close(); }
});

test('an element whose state is not known is not said to work', async () => {
  const page = await open({}, [{id: 'a', name: 'Réseau', state: 'unknown'}, {id: 'b', name: 'USB', state: 'ready'}]);
  try {
    assert.ok(page.button('1 élément à vérifier.'));
    assert.doesNotMatch(page.text(), /Tout fonctionne/);
  } finally { page.close(); }
});

test('the details name each element, what is to check first', async () => {
  window.go = {desktop: {API: {About: async () => ({checkedAt: 1, components: [{id: 'a', name: 'Réseau', state: 'ready'}, {id: 'b', name: 'USB', state: 'unavailable', description: 'Vos clés'}]})} as unknown as ReturnType<typeof api>}};
  const view = render(<DetailsPage state={base as unknown as State}/>);
  try {
    await act(async () => {});
    assert.equal(view.container.textContent, 'USBVos clésNe répond pasRéseauEn service');
  } finally { view.unmount(); delete window.go; }
});

test('a question chosen shows its answer and its page; those about two islets only with two', () => {
  const opened: Panel[] = [];
  const page = (count: number) => <AboutQuestions state={{...base, environments: Array.from({length: count}, (_, i) => ({id: `${i}`}))} as unknown as State} navigate={panel => opened.push(panel)}/>;
  const view = render(page(1));
  const button = (text: string) => [...view.container.querySelectorAll('button')].find(b => b.textContent === text);
  const answer = () => view.container.querySelector('[aria-label="Réponse"]')!;
  try {
    assert.ok(!button('Envoyer un fichier d’un îlot à un autre'));
    assert.match(answer().textContent!, /^Pourquoi des îlots séparés/);
    assert.equal(answer().getAttribute('aria-live'), null);
    act(() => button('Utiliser une clé USB dans un îlot')!.click());
    assert.equal(answer().querySelectorAll('li').length, 3);
    assert.equal(answer().getAttribute('aria-live'), 'polite');
    assert.equal(view.container.querySelector('[aria-current]')!.textContent, 'Utiliser une clé USB dans un îlot');
    act(() => button('Voir les périphériques')!.click());
    assert.deepEqual(opened, ['devices']);
    view.rerender(page(2));
    assert.ok(button('Envoyer un fichier d’un îlot à un autre'));
  } finally { view.unmount(); }
});
