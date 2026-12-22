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
// next view.
function Screen({first, call}: {first: VaultView; call: StartCall}) {
  const [view, setView] = useState(first);
  return <TooltipProvider><EnrollmentScreen view={view} setView={setView} call={call}/></TooltipProvider>;
}

const button = (name: string) => [...document.querySelectorAll('button')].find(b => b.textContent?.trim() === name);
const click = async (name: string) => {
  const b = button(name);
  assert.ok(b, `no button ${name}`);
  await act(async () => { b.click(); });
  await act(tick);
};
const text = () => document.body.textContent ?? '';

test('the request written, the code to compare, then the response read: the computer is ready', async () => {
  const asked: string[] = [];
  const answers: Record<string, Enrollment> = {
    WriteEnrollmentRequest: {step: 'response', code: 'K7QM4XHP', error: ''},
    ReadEnrollmentResponse: {step: 'ready', code: 'K7QM4XHP', error: ''},
  };
  const call = (async (method: string) => { asked.push(method); return viewAt(answers[method]); }) as StartCall;
  const view = render(<Screen first={viewAt({step: 'write', code: 'K7QM4XHP', error: ''})} call={call}/>);
  try {
    assert.ok(text().includes('Branchez la clé de votre organisation'));
    assert.ok(!text().includes('K7QM 4XHP'), 'the code before the request is written');
    await click('Écrire la demande');
    assert.ok(text().includes('Portez la clé à votre service informatique'));
    assert.ok(text().includes('K7QM 4XHP'));
    await click('J’ai la réponse');
    assert.ok(text().includes('Rebranchez la clé avec la réponse'));
    await click('Lire la réponse');
    assert.ok(text().includes('Cet ordinateur est prêt'));
    assert.ok(button('Éteindre'));
    assert.deepEqual(asked, ['WriteEnrollmentRequest', 'ReadEnrollmentResponse']);
  } finally { view.unmount(); }
});

test('a response refused is said where it was read, the key still to bring', async () => {
  const refused = 'Cette réponse est pour un autre ordinateur. Vérifiez le code avec votre service informatique.';
  const call = (async () => viewAt({step: 'response', code: 'K7QM4XHP', error: refused})) as StartCall;
  const view = render(<Screen first={viewAt({step: 'response', code: 'K7QM4XHP', error: ''})} call={call}/>);
  try {
    await click('J’ai la réponse');
    await click('Lire la réponse');
    assert.equal(document.querySelector('[role="alert"]')?.textContent, refused);
    assert.ok(text().includes('Rebranchez la clé avec la réponse'));
    await click('Retour');
    assert.ok(text().includes('K7QM 4XHP'), 'the code to compare again');
  } finally { view.unmount(); }
});

test('an expired response takes the screen back to writing the request', async () => {
  const expired = 'Cette réponse a expiré, refaites la demande.';
  const call = (async () => viewAt({step: 'write', code: 'K7QM4XHP', error: expired})) as StartCall;
  const view = render(<Screen first={viewAt({step: 'response', code: 'K7QM4XHP', error: ''})} call={call}/>);
  try {
    await click('J’ai la réponse');
    await click('Lire la réponse');
    assert.ok(text().includes('Branchez la clé de votre organisation'));
    assert.equal(document.querySelector('[role="alert"]')?.textContent, expired);
  } finally { view.unmount(); }
});

test('the code reads in two groups of four', () => {
  assert.equal(spacedCode('K7QM4XHP'), 'K7QM 4XHP');
  assert.equal(spacedCode(''), '');
});
