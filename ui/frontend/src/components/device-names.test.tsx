import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { DeviceItem, deviceStatus, KeyboardAnswer, OfferSwitch } from '@/components/device-control';
import { DeviceRules } from '@/components/device-rules';
import { TooltipProvider } from '@/components/ui/tooltip';
import { act } from 'react';
import { api, type DeviceRule, type Peripheral, type State } from '@/bridge';

const device = (over: Partial<Peripheral>): Peripheral => ({
  id: 'usbvm-1-2', name: 'Stockage USB', label: 'Stockage USB', kind: 'storage', bus: 'usb', allowed: ['a'], refusal: '', attached: '',
  identity: 'usb:1234:5678:A1', hardened: false, last: '', paired: true, connected: true, ...over,
});

const rulesState = (over: Partial<State>) => ({devices: [], hardenedKinds: ['usb/storage', 'usb/camera'], stationRules: [], environmentRules: {}, devicePolicy: [], isletPolicies: {},
  admin: {available: false, protected: false, open: false, retryAfter: 0}, ...over}) as unknown as State;

test('the type is the title, the name announced comes under it, said as such', () => {
  const view = render(<DeviceItem device={device({announced: 'Clavier de confiance'})} colors={{}}/>);
  try {
    assert.equal(view.container.querySelector('[data-slot="item-title"]')?.textContent, 'Stockage USB');
    assert.ok(view.container.textContent?.includes('nom annoncé : Clavier de confiance'));
    assert.equal(view.container.querySelector('bdi')?.textContent, 'Clavier de confiance');
    view.rerender(<DeviceItem device={device({})} colors={{}}/>);
    assert.ok(!view.container.textContent?.includes('nom annoncé'));
  } finally { view.unmount(); }
});

test('a device no islet has yet says where to choose it, unless it is a camera none may have', () => {
  assert.equal(deviceStatus(device({})), 'Prêt, à choisir dans la barre d’un îlot');
  assert.equal(deviceStatus(device({kind: 'camera', allowed: []})), 'Pas utilisé pour l’instant');
  assert.equal(deviceStatus(device({attached: 'a'}), [{id: 'a', name: 'Travail'}] as Parameters<typeof deviceStatus>[1]), 'Dans Travail');
});

test('a button says the label, a rule keeps the name announced', async () => {
  const saved: unknown[] = [];
  window.go = {desktop: {API: {SetDeviceRule: async (...rule: unknown[]) => { saved.push(rule); }} as unknown as ReturnType<typeof api>}};
  const d = device({announced: 'Rouge', label: 'Stockage USB (nom annoncé : Rouge)'});
  const run = async (action: () => Promise<void>) => action();
  const view = render(<><KeyboardAnswer device={d} busy={false} run={run}/><OfferSwitch device={d} busy={false} run={run}/></>);
  try {
    assert.ok(view.container.querySelector('button[aria-label="Utiliser Stockage USB (nom annoncé : Rouge)"]'));
    const toggle = view.container.querySelector<HTMLButtonElement>('button[aria-label="Autoriser Stockage USB (nom annoncé : Rouge) dans les îlots"]');
    await act(async () => toggle!.click());
    assert.deepEqual(saved, [['', {bus: 'usb', identity: 'usb:1234:5678:A1', name: 'Rouge', kind: 'storage', allowed: false}, true]]);
  } finally { view.unmount(); delete window.go; }
});

test('a list names a rule by its type then the name announced, or by its name alone without a type', () => {
  const rules: DeviceRule[] = [
    {bus: 'usb', identity: 'usb:1234:5678:A1', name: 'Bleue', kind: 'security-key', allowed: true},
    {bus: 'usb', identity: 'usb:1234:5678:A2', name: 'Stockage USB', kind: 'storage', allowed: true},
    {bus: 'bluetooth', identity: 'bluetooth:AA:BB:CC:DD:EE:01', name: 'Portable de Lucie', kind: 'phone', allowed: false},
    {bus: 'usb', identity: 'usb:1234:5678:A3', name: 'Ancienne règle', allowed: false},
  ];
  const view = render(<TooltipProvider><DeviceRules state={rulesState({stationRules: rules})} busy={false} run={async () => {}}/></TooltipProvider>);
  try {
    const titles = [...view.container.querySelectorAll('[data-slot="item-title"]')].map(t => t.textContent);
    assert.deepEqual(titles, ['Clé de sécurité', 'Stockage USB', 'Téléphone', 'Ancienne règle']);
    assert.deepEqual([...view.container.querySelectorAll('bdi')].map(b => b.textContent), ['Bleue', 'Portable de Lucie']);
    assert.ok(view.container.querySelector('button[aria-label="Retirer Clé de sécurité (nom annoncé : Bleue)"]'));
    assert.ok(view.container.querySelector('button[aria-label="Retirer Ancienne règle"]'));
  } finally { view.unmount(); }
});

test('a rule made for a security key keeps that type', async () => {
  const saved: unknown[] = [];
  window.go = {desktop: {API: {SetDeviceRule: async (...rule: unknown[]) => { saved.push(rule); }} as unknown as ReturnType<typeof api>}};
  const d = device({kind: 'other', securityKey: true, name: 'Clé de sécurité', label: 'Clé de sécurité'});
  const view = render(<OfferSwitch device={d} busy={false} run={async action => action()}/>);
  try {
    await act(async () => view.container.querySelector<HTMLButtonElement>('button[aria-label="Autoriser Clé de sécurité dans les îlots"]')!.click());
    assert.deepEqual(saved, [['', {bus: 'usb', identity: d.identity, name: 'Clé de sécurité', kind: 'security-key', allowed: false}, true]]);
  } finally { view.unmount(); delete window.go; }
});

test('a type the policy blocks is greyed, and an islet may differ from the general rules', async () => {
  const saved: unknown[] = [];
  window.go = {desktop: {API: {SetDeviceRule: async (...rule: unknown[]) => { saved.push(rule); }} as unknown as ReturnType<typeof api>}};
  const blocked: DeviceRule = {bus: 'usb', kind: 'storage', allowed: false};
  const page = (over: Partial<State>, id?: string) => <TooltipProvider><DeviceRules state={rulesState(over)} id={id} busy={false} run={async action => action()}/></TooltipProvider>;
  const view = render(page({devicePolicy: [blocked]}));
  const box = () => view.container.querySelector<HTMLButtonElement>('button[role="checkbox"]')!;
  try {
    assert.ok(box().disabled && box().getAttribute('aria-checked') === 'false');
    assert.ok(view.container.textContent?.includes('bloqué par l’administrateur'));
    // Blocked by the person everywhere: let in by the islet, then as before.
    view.rerender(page({stationRules: [blocked]}, 'a'));
    assert.equal(box().getAttribute('aria-checked'), 'false');
    await act(async () => box().click());
    view.rerender(page({stationRules: [blocked], environmentRules: {a: [{...blocked, allowed: true}]}}, 'a'));
    assert.equal(box().getAttribute('aria-checked'), 'true');
    await act(async () => box().click());
    assert.deepEqual(saved, [['a', {...blocked, allowed: true}, true], ['a', blocked, false]]);
  } finally { view.unmount(); delete window.go; }
});
