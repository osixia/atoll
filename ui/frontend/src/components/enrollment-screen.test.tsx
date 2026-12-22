import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act, useState } from 'react';
import { render } from '@/test/dom';
import { EnrollmentScreen, spacedCode, type Enrollment } from '@/components/enrollment-screen';
import { type StartCall, type VaultView } from '@/components/vault-page';
import { TooltipProvider } from '@/components/ui/tooltip';

const tick = () => new Promise(resolve => setTimeout(resolve, 20));
// Still pages: the motion between the screens is not under test.
const media = globalThis.matchMedia;
Object.defineProperty(globalThis, 'matchMedia', {configurable: true, writable: true,
  value: (query: string) => query.includes('reduced-motion') ? {...media(query), matches: true} : media(query)});

const accessibility = {screenReader: false, voiceSpeed: 1, highContrast: false, sound: false, by: {}, imposed: {screenReader: false, voiceSpeed: false, highContrast: false}};
const viewAt = (enrollment: Enrollment) => ({mode: 'enroll', enrollment, organization: null, background: 0, accessibility} as unknown as VaultView);

// The screen with the calls given, as the start window: each answers the
// next view; watched, the views the agent tells by itself.
let watched: (view: VaultView) => void = () => {};
function Screen({first, call}: {first: VaultView; call: StartCall}) {
  const [view, setView] = useState(first);
  watched = setView;
  return <TooltipProvider><EnrollmentScreen view={view} setView={setView} call={call}/></TooltipProvider>;
}
const watch = async (enrollment: Enrollment) => {
  await act(async () => { watched(viewAt(enrollment)); });
  await act(tick);
};

const button = (name: string) => [...document.querySelectorAll('button')].find(b => b.textContent?.trim() === name);
const click = async (name: string) => {
  const b = button(name);
  assert.ok(b, `no button ${name}`);
  await act(async () => { b.click(); });
  await act(tick);
};
const text = () => document.body.textContent ?? '';
const alert = () => document.querySelector('[role="alert"]')?.textContent;
const awaited = (more: Partial<Enrollment> = {}): Enrollment => ({step: 'response', code: 'K7QM4XHP', error: '', reading: false, ...more});

test('the request written, the code to compare, then the response read from the key plugged in: the computer is ready', async () => {
  const asked: string[] = [];
  const call = (async (method: string) => { asked.push(method); return viewAt(awaited()); }) as StartCall;
  const view = render(<Screen first={viewAt(awaited({step: 'write'}))} call={call}/>);
  try {
    assert.ok(text().includes('Branchez la clé de votre organisation'));
    assert.ok(!text().includes('K7QM 4XHP'), 'the code before the request is written');
    await click('Écrire la demande');
    assert.ok(text().includes('Portez la clé à votre service informatique'));
    assert.ok(text().includes('K7QM 4XHP'));
    await click('J’ai la réponse');
    assert.ok(text().includes('Rebranchez la clé avec la réponse'));
    assert.ok(!button('Lire la réponse') && !button('Réessayer'), 'a reading to ask');
    await watch(awaited({reading: true}));
    assert.ok(text().includes('Lecture et vérification de la réponse…'));
    assert.ok(button('Retour')?.disabled);
    await watch(awaited({step: 'ready'}));
    assert.ok(text().includes('Cet ordinateur est prêt'));
    assert.ok(button('Éteindre'));
    assert.deepEqual(asked, ['WriteEnrollmentRequest']);
  } finally { view.unmount(); }
});

test('a key read while the code is shown: its reading, then its refusal, shown where the response is brought back', async () => {
  const refused = 'Cette réponse est pour un autre ordinateur. Vérifiez le code avec votre service informatique.';
  const call = (async () => viewAt(awaited({error: refused}))) as StartCall;
  const view = render(<Screen first={viewAt(awaited())} call={call}/>);
  try {
    assert.ok(text().includes('K7QM 4XHP'));
    await watch(awaited({reading: true}));
    assert.ok(text().includes('Rebranchez la clé avec la réponse'));
    assert.ok(text().includes('Lecture et vérification de la réponse…'));
    assert.ok(!button('Réessayer'), 'retried while read');
    await watch(awaited({error: refused}));
    assert.equal(alert(), refused);
    assert.ok(text().includes('Rebranchez la clé avec la réponse'));
    await click('Retour');
    assert.ok(text().includes('K7QM 4XHP'), 'the code to compare again');
  } finally { view.unmount(); }
});

test('a reading that failed is tried again by its button alone', async () => {
  const removed = 'Clé retirée trop tôt, rebranchez-la.';
  const asked: string[] = [];
  const call = (async (method: string) => { asked.push(method); return viewAt(awaited({step: 'ready'})); }) as StartCall;
  const view = render(<Screen first={viewAt(awaited({error: removed}))} call={call}/>);
  try {
    assert.equal(alert(), removed);
    await click('Réessayer');
    assert.ok(text().includes('Cet ordinateur est prêt'));
    assert.deepEqual(asked, ['ReadEnrollmentResponse']);
  } finally { view.unmount(); }
});

test('an expired response takes the screen back to writing the request', async () => {
  const expired = 'Cette réponse a expiré, refaites la demande.';
  const view = render(<Screen first={viewAt(awaited())} call={(async () => viewAt(awaited())) as StartCall}/>);
  try {
    await click('J’ai la réponse');
    await watch(awaited({step: 'write', error: expired}));
    assert.ok(text().includes('Branchez la clé de votre organisation'));
    assert.equal(alert(), expired);
  } finally { view.unmount(); }
});

test('the code reads in two groups of four', () => {
  assert.equal(spacedCode('K7QM4XHP'), 'K7QM 4XHP');
  assert.equal(spacedCode(''), '');
});
