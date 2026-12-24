import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { ActivationCodes, ExportForm, ImportDialog } from '@/components/policy-transfer';
import { Dialog } from '@/components/dialog';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type State, type TransferSelection } from '@/bridge';

const button = (text: string) => {
  const found = [...document.querySelectorAll('button')].find(b => b.textContent?.trim() === text);
  assert.ok(found, text);
  return found;
};
const control = (text: string) => {
  const label = [...document.querySelectorAll('label')].find(l => l.textContent === text || l.textContent?.startsWith(text));
  assert.ok(label, text);
  const found = document.getElementById(label.htmlFor);
  assert.ok(found, text);
  return found;
};
const tick = async () => { for (let i = 0; i < 5; i++) { await new Promise<void>(resolve => setImmediate(resolve)); act(() => {}); } };
// Types as React sees it here: the value through the native setter, then a
// key let go. React is loaded before the simulated page (src/test/dom.ts
// imports it), so it does not listen to input events and reads the value
// back at the keys instead.
const typeIn = (field: HTMLInputElement, value: string) => act(() => {
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value')?.set?.call(field, value);
  field.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true}));
});

// An export on a protected computer still starts with its own generated
// code: no administrator code is requested or sent, and the code shows
// only once the key is written, by groups.
test('an export goes through its four steps and shows its code after success', async () => {
  const requests: unknown[][] = [];
  let done = false;
  window.go = { desktop: { API: {
    ExportPolicy: async (...args: unknown[]) => { requests.push(args); return {path: 'sdb1/export', code: '0123456789ABCDEFGHJKMNPQ', warning: 'L’ordre de l’accueil a été adapté aux îlots sélectionnés.'}; },
  } as unknown as ReturnType<typeof api> } };
  const state = {admin: {available: true, protected: true, open: true}, devices: [
    {kind: 'storage', bus: 'usb', usbVM: true, connected: true, attached: false, id: 'usbvm-1-2', name: 'Clé'},
  ]} as unknown as State;
  const options: TransferSelection = {purpose: 'restore', organization: true, computer: true, public_name: false, inventory_number: false, base_state: true, people: []};
  const view = render(<TooltipProvider><Dialog open><ExportForm options={options} state={state} busy={false} run={async action => { await action(); }} done={() => { done = true; }}/></Dialog></TooltipProvider>);
  try {
    act(() => button('Continuer').click());
    assert.equal(control('Organisation').getAttribute('data-state'), 'checked');
    act(() => button('Continuer').click());
    assert.equal(button('Générer un code').getAttribute('data-state'), 'on');
    assert.equal(document.querySelector<HTMLInputElement>('input[type="password"]'), null);
    act(() => button('Continuer').click());
    assert.equal(document.getElementById(control('Clé').id)?.getAttribute('data-state'), 'checked');
    act(() => button('Exporter').click());
    await tick();
    assert.equal(requests.length, 1);
    assert.deepEqual(requests[0].slice(0, 3), ['usbvm-1-2', '', false]);
    assert.equal((requests[0][3] as {purpose: string}).purpose, 'restore');
    assert.equal(requests[0][4], '');
    assert.equal(done, false);
    assert.ok(document.querySelector('[aria-label="Code de l’export : 0123 4567 89AB CDEF GHJK MNPQ"]'));
    assert.ok(document.body.textContent?.includes('gardez-le à part de la clé'));
    assert.ok(document.body.textContent?.includes('L’ordre de l’accueil a été adapté'));
    act(() => button('J’ai noté le code').click());
    assert.equal(done, true);
  } finally { view.unmount(); delete window.go; }
});

// A model starts from the base of its islets, with the settings, and
// without any access chosen ahead.
test('a model starts from the base, with the settings and without access', () => {
  const state = {admin: {available: true, protected: true, open: true}, persons: [{id: 'alice', open: true, name: 'Alice'}], devices: []} as unknown as State;
  const options = {purpose: 'restore', organization: true, computer: true, public_name: false, inventory_number: false, base_state: false, people: [{key: 'alice', name: 'Alice', policy: true, settings: true, islets: ['islet-1'], islet_names: {'islet-1': 'Internet'}, secrets: ['personal-wifi:one', 'vpn:two'], secret_names: {'personal-wifi:one': 'Wi-Fi Bureau', 'vpn:two': 'Réseau privé'}}]} as const;
  const view = render(<TooltipProvider><Dialog open><ExportForm options={JSON.parse(JSON.stringify(options))} state={state} busy={false} run={async action => action()} done={() => {}}/></Dialog></TooltipProvider>);
  try {
    const model = document.querySelector<HTMLButtonElement>('[aria-label="Usage de l’export"] [value="model"]');
    assert.ok(model); act(() => model.click());
    act(() => button('Continuer').click());
    act(() => document.querySelector<HTMLButtonElement>('[aria-label="Détails de Alice"]')?.click());
    assert.equal(control('Préférences').getAttribute('data-state'), 'checked');
    assert.equal(control('Wi-Fi Bureau').getAttribute('data-state'), 'unchecked');
    assert.equal(control('Réseau privé').getAttribute('data-state'), 'unchecked');
    assert.equal(document.querySelector('[aria-label="État des îlots"] [data-state="on"]')?.textContent, 'Leur état de base');
    // No activation code for a model: each import draws its own.
    act(() => button('Continuer').click());
    assert.ok(![...document.querySelectorAll('label')].some(l => l.textContent === 'Exporter avec un code d’activation'));
  } finally { view.unmount(); }
});

// The closed spaces open once, with the administrator code, for all of
// them; the code is then sent with the export, never asked again.
test('the closed spaces open once with the administrator code', async () => {
  const reads: unknown[][] = [];
  const requests: unknown[][] = [];
  const open = {key: 'bob', name: 'Bob', policy: true, settings: true, recovery_required: true, islets: ['islet-2'], islet_names: {'islet-2': 'Debian'}};
  window.go = { desktop: { API: {
    ReadExportOptions: async (...args: unknown[]) => { reads.push(args); return {purpose: 'restore', organization: true, computer: true, public_name: false, inventory_number: false, base_state: false, people: [open]}; },
    ExportPolicy: async (...args: unknown[]) => { requests.push(args); return {path: 'sdb1/export', code: '', warning: ''}; },
  } as unknown as ReturnType<typeof api> } };
  const state = {admin: {available: true, protected: true, open: true}, persons: [], devices: [{kind: 'storage', bus: 'usb', usbVM: true, connected: true, attached: false, id: 'usbvm-1-2', name: 'Clé'}]} as unknown as State;
  const options: TransferSelection = {purpose: 'restore', organization: false, computer: false, public_name: false, inventory_number: false, base_state: false, people: [{key: 'bob', name: 'Bob', policy: true, settings: true, recovery_required: true}]};
  const view = render(<TooltipProvider><Dialog open><ExportForm options={options} state={state} busy={false} run={async action => { await action(); }} done={() => {}}/></Dialog></TooltipProvider>);
  try {
    act(() => button('Continuer').click());
    assert.ok(document.body.textContent?.includes('Espaces fermés : Bob'));
    act(() => button('Ouvrir').click());
    const field = document.querySelector<HTMLInputElement>('input[type="password"]');
    assert.ok(field);
    typeIn(field, 'admin-code');
    act(() => button('Ouvrir').click());
    await tick();
    assert.deepEqual(reads, [['admin-code', ['bob']]]);
    assert.ok(!document.body.textContent?.includes('Espaces fermés'));
    act(() => document.querySelector<HTMLButtonElement>('[aria-label="Exporter Bob"]')?.click());
    act(() => button('Continuer').click());
    act(() => button('Continuer').click());
    act(() => button('Fermer les îlots et exporter').click());
    await tick();
    assert.equal(requests.length, 1);
    assert.equal(requests[0][4], 'admin-code');
    assert.equal(requests[0][5], true);
  } finally { view.unmount(); delete window.go; }
});

// The option shows when the export carries people, unchecked, with any
// protection; the codes drawn show once, by person, with that of the export.
test('an export with an activation code per person shows them with its own code', async () => {
  const requests: unknown[][] = [];
  let done = false;
  window.go = { desktop: { API: {
    ExportPolicy: async (...args: unknown[]) => { requests.push(args); return {path: 'sdb1/export', code: 'ABCDEFGHJKMNPQRSTVWXYZ01', activations: [{person: 'alice', name: 'Alice', code: '0123456789ABCDEFGHJKMNPQ'}]}; },
  } as unknown as ReturnType<typeof api> } };
  const state = {admin: {available: true, protected: true, open: true}, persons: [{id: 'alice', open: true, name: 'Alice'}], devices: [
    {kind: 'storage', bus: 'usb', usbVM: true, connected: true, attached: false, id: 'usbvm-1-2', name: 'Clé'},
  ]} as unknown as State;
  const options: TransferSelection = {purpose: 'restore', organization: true, computer: true, public_name: false, inventory_number: false, base_state: true, people: [{key: 'alice', name: 'Alice', policy: true}]};
  const view = render(<TooltipProvider><Dialog open><ExportForm options={options} state={state} busy={false} run={async action => { await action(); }} done={() => { done = true; }}/></Dialog></TooltipProvider>);
  try {
    act(() => button('Continuer').click());
    act(() => button('Continuer').click());
    assert.equal(control('Exporter avec un code d’activation').getAttribute('data-state'), 'unchecked');
    act(() => control('Exporter avec un code d’activation').click());
    assert.equal(control('Exporter avec un code d’activation').getAttribute('data-state'), 'checked');
    act(() => button('Continuer').click());
    act(() => button('Exporter').click());
    await tick();
    assert.equal(requests.length, 1);
    assert.equal(requests[0][2], false);
    assert.equal((requests[0][3] as TransferSelection).activation_codes, true);
    assert.ok(document.querySelector('[aria-label="Code de l’export : ABCD EFGH JKMN PQRS TVWX YZ01"]'));
    assert.ok(document.querySelector('[aria-label="Code d’activation de Alice : 0123 4567 89AB CDEF GHJK MNPQ"]'));
    act(() => button('J’ai noté les codes').click());
    assert.equal(done, true);
  } finally { view.unmount(); delete window.go; }
});

// A person exported with her activation code has none drawn at the import:
// hers is the one given with the export.
test('an import says the code of a person is the one given with the export', () => {
  let done = false;
  const view = render(<Dialog open><ActivationCodes activations={[{person: 'a', name: 'Alice', code: ''}, {person: 'b', name: 'Bob', code: '0123456789ABCDEFGHJKMNPQ'}]} message="" done={() => { done = true; }}/></Dialog>);
  try {
    assert.ok(document.body.textContent?.includes('Alice : son code d’activation est celui donné avec l’export.'));
    assert.equal(document.querySelector('[aria-label^="Code d’activation de Alice"]'), null);
    assert.ok(document.querySelector('[aria-label="Code d’activation de Bob : 0123 4567 89AB CDEF GHJK MNPQ"]'));
    act(() => button('J’ai conservé les codes').click());
    assert.equal(done, true);
  } finally { view.unmount(); }
  const alone = render(<Dialog open><ActivationCodes activations={[{person: 'a', name: 'Alice', code: ''}]} message="" done={() => {}}/></Dialog>);
  try {
    assert.ok(document.body.textContent?.includes('donné avec l’export'));
    button('Fermer');
  } finally { alone.unmount(); }
});

// A folder of the organization is read, then applied whole: what it brings
// is said, nothing is chosen.
test('a folder of the organization applies whole', async () => {
  const requests: unknown[][] = [];
  let done = false;
  const read = {purpose: 'restore', organization: true, computer: true, public_name: false, inventory_number: false, base_state: true, from_mdm: true, operation_id: 'abc', people: [{key: 'p1', name: 'Lucie', policy: true}]};
  window.go = { desktop: { API: {
    USBFiles: async () => ({files: [{busId: '1-2', path: 'sdb1/dossier/osixia-atoll.policy', name: 'osixia-atoll.policy', size: 2048}], unreadable: []}),
    ImportPolicy: async (...args: unknown[]) => { requests.push(args); return requests.length === 1 ? {selection: read, needsPassword: false, message: ''} : {needsPassword: false, message: 'Réglages de votre organisation appliqués.'}; },
  } as unknown as ReturnType<typeof api> } };
  const state = {admin: {available: true, protected: true, open: true}, devices: []} as unknown as State;
  const view = render(<TooltipProvider><Dialog open><ImportDialog state={state} busy={false} run={async action => { await action(); }} done={() => { done = true; }}/></Dialog></TooltipProvider>);
  try {
    await tick();
    act(() => document.querySelector<HTMLElement>('[role="radio"]')!.click());
    act(() => button('Lire le contenu').click());
    await tick();
    assert.ok(document.body.textContent?.includes('Les autorisations de Lucie'));
    assert.equal(document.querySelector('[role="checkbox"]'), null);
    act(() => button('Importer').click());
    await tick();
    assert.equal((requests[1][2] as TransferSelection).operation_id, 'abc');
    assert.equal((requests[1][2] as TransferSelection).apply, true);
    assert.equal(done, true);
  } finally { view.unmount(); delete window.go; }
});
