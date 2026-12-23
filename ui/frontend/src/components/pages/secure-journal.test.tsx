import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type State } from '@/bridge';
import { TooltipProvider } from '@/components/ui/tooltip';
import { JournalSection } from '@/components/pages/administration';

const run = async (action: () => Promise<void>) => { await action(); };
const text = () => document.body.textContent ?? '';
const toggle = () => {
  const found = document.querySelector<HTMLButtonElement>('[role="switch"]');
  assert.ok(found);
  return found;
};

// The secure journal of the computer (secureJournal, ARCHITECTURE.md 13.2):
// absent out of our ISO, turned on or off by the administrator, greyed when
// the MDM locks it for everyone.
test('the secure journal is turned on, absent out of our ISO, and locked by the MDM, it is said so', () => {
  const calls: unknown[][] = [];
  window.go = {desktop: {API: {SetSecureJournal: async (on: boolean) => { calls.push(['journal', on]); }} as unknown as ReturnType<typeof api>}};
  const section = (state: Partial<State>) => <TooltipProvider><JournalSection state={state as State} busy={false} run={run}/></TooltipProvider>;
  const view = render(section({}));
  try {
    assert.ok(!text().includes('Sceller le journal'));
    view.rerender(section({secureJournal: false}));
    assert.ok(text().includes('Sceller le journal de cet ordinateur'));
    assert.equal(toggle().getAttribute('aria-checked'), 'false');
    act(() => toggle().click());
    assert.deepEqual(calls, [['journal', true]]);
    view.rerender(section({secureJournal: true, locked: {secureJournal: 'all'}} as unknown as Partial<State>));
    assert.equal(toggle().getAttribute('aria-checked'), 'true');
    assert.ok(text().includes('Réglé par votre organisation.'));
    assert.ok(toggle().disabled);
  } finally {
    view.unmount();
    delete window.go;
  }
});

// How long the journal keeps an entry (journalRetention, ARCHITECTURE.md
// 13.2): its choices in months and years, the one set shown, greyed when
// the MDM locks it for everyone.
test('the retention of the journal shows its choices, and locked by the MDM, it is said so', () => {
  const section = (state: Partial<State>) => <TooltipProvider><JournalSection state={state as State} busy={false} run={run}/></TooltipProvider>;
  const select = () => document.querySelector<HTMLButtonElement>('#journal-retention');
  const view = render(section({secureJournal: false}));
  try {
    assert.equal(select(), null);
    view.rerender(section({secureJournal: false, journalRetention: {days: 365, choices: [90, 180, 365, 730]}}));
    assert.ok(text().includes('Durée de conservation'));
    assert.ok(select()?.textContent?.includes('1 an'));
    assert.ok(!select()?.disabled);
    view.rerender(section({secureJournal: false, journalRetention: {days: 90, choices: [90, 180, 365, 730]}, locked: {journalRetention: 'all'}} as unknown as Partial<State>));
    assert.ok(select()?.textContent?.includes('3 mois'));
    assert.ok(text().includes('Réglé par votre organisation.'));
    assert.ok(select()?.disabled);
  } finally {
    view.unmount();
  }
});

// Without an MDM, the verification key shows once: by itself after the
// journal is sealed here, by its button otherwise; noted before it closes.
test('the verification key shows once the journal is sealed, or when asked, and is noted', async () => {
  const taken: string[] = [];
  const key = '0a1b2c-3d4e5f-60718a-9bacbd/1c8e2f0-35a4e900';
  window.go = {desktop: {API: {
    SetSecureJournal: async () => {},
    TakeJournalKey: async () => { taken.push(key); return key; },
  } as unknown as ReturnType<typeof api>}};
  const section = (state: Partial<State>, busy = false) => <TooltipProvider><JournalSection state={state as State} busy={busy} run={run}/></TooltipProvider>;
  const button = (name: string) => [...document.querySelectorAll<HTMLButtonElement>('button')].find(b => b.textContent === name);
  let view = render(section({secureJournal: false}));
  try {
    await act(async () => toggle().click());
    assert.deepEqual(taken, []);
    // The agent made the key while the interface still works.
    await act(async () => view.rerender(section({secureJournal: true, journalKeyWaiting: true}, true)));
    assert.deepEqual(taken, []);
    await act(async () => view.rerender(section({secureJournal: true, journalKeyWaiting: true})));
    assert.equal(taken.length, 1);
    await act(async () => view.rerender(section({secureJournal: true, journalKeyWaiting: false})));
    assert.ok(document.querySelector(`[aria-label="Clé de vérification : ${key.replace(/[-/]/g, '$& ')}"]`));
    assert.ok(text().includes('Notez cette clé : elle ne s’affichera plus.'));
    assert.ok(button('Terminé')!.disabled);
    await act(async () => document.querySelector<HTMLButtonElement>('[role="checkbox"]')!.click());
    await act(async () => button('Terminé')!.click());
    assert.ok(!text().includes('3d4e5f'));
    assert.equal(taken.length, 1);
    view.unmount();
    // Turned on elsewhere: never by itself.
    view = render(section({secureJournal: true, journalKeyWaiting: true}));
    await act(async () => {});
    assert.equal(taken.length, 1);
    await act(async () => button('Afficher la clé')!.click());
    assert.equal(taken.length, 2);
    assert.ok(text().includes('3d4e5f-'));
  } finally {
    view.unmount();
    delete window.go;
  }
});
