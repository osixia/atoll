import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { DeviceItem, deviceStatus, KeyboardAnswer, OfferSwitch } from '@/components/device-control';
import { DeviceLists } from '@/components/device-rules';
import { TooltipProvider } from '@/components/ui/tooltip';
import { act } from 'react';
import { api, type Peripheral } from '@/bridge';

const device = (over: Partial<Peripheral>): Peripheral => ({
  id: 'usbvm-1-2', name: 'Stockage USB', label: 'Stockage USB', kind: 'storage', bus: 'usb', allowed: ['a'], refusal: '', attached: '',
  identity: 'usb:1234:5678:A1', hardened: false, last: '', paired: true, connected: true, ...over,
});

test('the type is the title, the name announced comes under it, said as such', () => {
  const view = render(<DeviceItem device={device({announced: 'Clavier de confiance'})} colors={{}}/>);
  try {
    assert.equal(view.container.querySelector('[data-slot="item-title"]')?.textContent, 'Stockage USB');
    assert.ok(view.container.textContent?.includes('se présente comme : Clavier de confiance'));
    assert.equal(view.container.querySelector('bdi')?.textContent, 'Clavier de confiance');
    view.rerender(<DeviceItem device={device({})} colors={{}}/>);
    assert.ok(!view.container.textContent?.includes('se présente comme'));
  } finally { view.unmount(); }
});

test('a device no islet has yet says where to choose it, unless it is a camera none may have', () => {
  assert.equal(deviceStatus(device({})), 'Prêt, à choisir dans la barre d’un îlot');
  assert.equal(deviceStatus(device({kind: 'camera', allowed: []})), 'Pas utilisé pour l’instant');
  assert.equal(deviceStatus(device({attached: 'a'}), [{id: 'a', name: 'Travail'}] as Parameters<typeof deviceStatus>[1]), 'Dans Travail');
});

test('a button says the label, a rule keeps the name announced', async () => {
  const saved: unknown[] = [];
  window.go = {desktop: {API: {SetStationRules: async (rules: unknown) => { saved.push(rules); }} as unknown as ReturnType<typeof api>}};
  const d = device({announced: 'Rouge', label: 'Stockage USB (se présente comme : Rouge)'});
  const run = async (action: () => Promise<void>) => action();
  const view = render(<><KeyboardAnswer device={d} busy={false} run={run}/><OfferSwitch device={d} busy={false} run={run}/></>);
  try {
    assert.ok(view.container.querySelector('button[aria-label="Utiliser Stockage USB (se présente comme : Rouge)"]'));
    const toggle = view.container.querySelector<HTMLButtonElement>('button[aria-label="Autoriser Stockage USB (se présente comme : Rouge) dans les îlots"]');
    await act(async () => toggle!.click());
    assert.deepEqual(saved, [{off: [], allow: [], deny: [{bus: 'usb', identity: 'usb:1234:5678:A1', name: 'Rouge', kind: 'storage'}]}]);
  } finally { view.unmount(); delete window.go; }
});

test('a list names a rule by its type then the name announced, or by its name alone without a type', () => {
  const rules = {off: [], allow: [
    {bus: 'usb' as const, identity: 'usb:1234:5678:A1', name: 'Bleue', kind: 'security-key' as const},
    {bus: 'usb' as const, identity: 'usb:1234:5678:A2', name: 'Stockage USB', kind: 'storage' as const},
    {bus: 'bluetooth' as const, identity: 'bluetooth:AA:BB:CC:DD:EE:01', name: 'Portable de Lucie', kind: 'phone' as const},
    {bus: 'usb' as const, identity: 'usb:1234:5678:A3', name: 'Ancienne règle'},
  ], deny: []};
  const view = render(<TooltipProvider><DeviceLists rules={rules} devices={[]} busy={false} change={() => {}}/></TooltipProvider>);
  try {
    const titles = [...view.container.querySelectorAll('[data-slot="item-title"]')].map(t => t.textContent);
    assert.deepEqual(titles, ['Clé de sécurité', 'Stockage USB', 'Téléphone', 'Ancienne règle']);
    assert.deepEqual([...view.container.querySelectorAll('bdi')].map(b => b.textContent), ['Bleue', 'Portable de Lucie']);
    assert.ok(view.container.querySelector('button[aria-label="Retirer Clé de sécurité (se présente comme : Bleue)"]'));
    assert.ok(view.container.querySelector('button[aria-label="Retirer Ancienne règle"]'));
  } finally { view.unmount(); }
});

test('a rule made for a security key keeps that type', async () => {
  const saved: unknown[] = [];
  window.go = {desktop: {API: {SetStationRules: async (rules: unknown) => { saved.push(rules); }} as unknown as ReturnType<typeof api>}};
  const d = device({kind: 'other', securityKey: true, name: 'Clé de sécurité', label: 'Clé de sécurité'});
  const view = render(<OfferSwitch device={d} busy={false} run={async action => action()}/>);
  try {
    await act(async () => view.container.querySelector<HTMLButtonElement>('button[aria-label="Autoriser Clé de sécurité dans les îlots"]')!.click());
    assert.deepEqual(saved, [{off: [], allow: [], deny: [{bus: 'usb', identity: d.identity, name: 'Clé de sécurité', kind: 'security-key'}]}]);
  } finally { view.unmount(); delete window.go; }
});
