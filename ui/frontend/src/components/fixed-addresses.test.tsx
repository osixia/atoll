import { act } from 'react';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { EthernetDevices, WiFiNetworks } from '@/components/network-control';
import { FixedAddressRules } from '@/components/pages/network';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, State } from '@/bridge';

const run = async (action: () => Promise<void>) => action();
const text = () => document.body.textContent ?? '';
const button = (name: string) => [...document.querySelectorAll('button')].find(b => b.textContent === name);
const state = (more: object) => ({
  admin: {available: true, protected: true, open: false}, devices: [], keys: [], ethernet: [], networks: [], savedNetworks: [],
  wifiRadio: {present: true, enabled: true, hardwareEnabled: true}, portal: {}, orgNetworks: {wifis: [], cable: null}, ...more,
}) as unknown as State;
const address = {address: '192.168.1.20', mask: '24', gateway: '', dns: null};
const port = {name: '00:00:5e:00:53:10', connection: '', status: 'Branchée', connected: false, enabled: true, carrier: true, managed: true, canToggle: true, canConfigure: true, noAddress: true};
const wifi = {id: '41', name: 'Bureau', active: false, signal: 80, bars: 3, security: 'WPA', saved: true, refused: false};

test('a port without address offers to enter one, unless it is forbidden', () => {
  const panel = (more: object, locked?: object) => <TooltipProvider><EthernetDevices rows state={state({ethernet: [{...port, ...more}], locked})} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel({}));
  try {
    assert.ok(button('Saisir une adresse fixe'));
    view.rerender(panel({addressClosed: true}));
    assert.ok(!button('Saisir une adresse fixe') && text().includes('Adresse fixe interdite par l’administrateur'));
    view.rerender(panel({addressClosed: true}, {localAddresses: 'all'}));
    assert.ok(text().includes('Adresse fixe interdite par votre organisation'));
    // The organisation's does not let out: going back is not offered.
    view.rerender(panel({connected: true, noAddress: false, unreachable: true, address, addressGiven: true}));
    assert.ok(button('Revenir à l’automatique'));
    view.rerender(panel({connected: true, noAddress: false, unreachable: true, address, addressGiven: true, addressClosed: true}));
    assert.ok(!button('Revenir à l’automatique') && button('Se déconnecter') && !text().includes('interdite'));
  } finally { view.unmount(); }
});

test('an unplugged port offers no connection, but keeps its other settings', () => {
  const panel = (more: object) => <TooltipProvider><EthernetDevices rows state={state({ethernet: [{...port, noAddress: false, ...more}]})} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel({carrier: false, status: 'Débranché', address}));
  try {
    assert.ok(!button('Se connecter') && text().includes('Débranché'));
    assert.equal(document.querySelectorAll('button').length, 1);
    view.rerender(panel({carrier: true}));
    assert.ok(button('Se connecter') && !button('Se connecter')!.disabled);
  } finally { view.unmount(); }
});

test('a Wi-Fi says whose its fixed address is', () => {
  window.go = {desktop: {API: {RefreshWiFi: async () => {}} as unknown as ReturnType<typeof api>}};
  const panel = (more: object) => <TooltipProvider><WiFiNetworks rows state={state({networks: [{...wifi, ...more}]})} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel({address}));
  try {
    assert.ok(text().includes('adresse fixe 192.168.1.20') && !text().includes('votre organisation'));
    view.rerender(panel({address, addressGiven: true, addressClosed: true}));
    assert.ok(text().includes('adresse fixe 192.168.1.20 réglée par votre organisation'));
    view.rerender(panel({noAddress: true}));
    assert.ok(button('Saisir une adresse fixe'));
    view.rerender(panel({noAddress: true, addressClosed: true}));
    assert.ok(!button('Saisir une adresse fixe') && text().includes('interdite par l’administrateur'));
  } finally { view.unmount(); delete window.go; }
});

test('the administrator permits the entry and drops the addresses given, unless locked for all', () => {
  const calls: unknown[] = [];
  window.go = {desktop: {API: {SetOwnAddresses: async (on: boolean) => { calls.push(on); }, DropGivenAddresses: async () => { calls.push('drop'); }} as unknown as ReturnType<typeof api>}};
  const panel = (more: object) => <TooltipProvider><FixedAddressRules state={state(more)} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel({ownAddresses: true}));
  const allow = () => document.querySelector<HTMLButtonElement>('#own-addresses')!;
  try {
    assert.ok(!button('Ne plus utiliser'));
    act(() => allow().click());
    view.rerender(panel({ownAddresses: true, locked: {fixedAddresses: 'person'}}));
    act(() => button('Ne plus utiliser')!.click());
    assert.deepEqual(calls, [false, 'drop']);
    view.rerender(panel({ownAddresses: false, locked: {fixedAddresses: 'all', localAddresses: 'all'}}));
    assert.ok(!button('Ne plus utiliser') && allow().disabled && text().includes('Réglé par votre organisation'));
  } finally { view.unmount(); delete window.go; }
});
