import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { EthernetDevices, WiFiNetworks } from '@/components/network-control';
import { NetworkCertificateSection } from '@/components/network-certificate';
import { CableDialog, certificateCable } from '@/components/org-networks';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, NetworkCertificate, State } from '@/bridge';

const run = async (action: () => Promise<void>) => action();
const text = () => document.body.textContent ?? '';
const button = (name: string) => [...document.querySelectorAll('button')].find(b => b.textContent === name);
const request = '-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----\n';
const inDays = (days: number) => Math.round(Date.now() / 1000) + days * 24 * 3600;
const state = (more: object, open = true) => ({
  admin: {available: true, protected: true, open}, devices: [], keys: [], ethernet: [], networks: [], savedNetworks: [],
  wifiRadio: {present: true, enabled: true, hardwareEnabled: true}, portal: {}, orgNetworks: {wifis: [], cable: null}, ...more,
}) as unknown as State;

test('the certificate of the computer is asked for, renewed and its key changed by the administrator alone', () => {
  const panel = (networkCertificate?: NetworkCertificate, open = true) => <TooltipProvider><NetworkCertificateSection state={state({networkCertificate}, open)} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel());
  try {
    assert.equal(text(), '');
    view.rerender(panel({state: 'missing', request, until: 0}, false));
    assert.equal(text(), '');
    view.rerender(panel({state: 'missing', request, until: 0}));
    assert.ok(text().includes('Enregistrez la demande') && button('Changer la clé') && button('Enregistrer')?.disabled);
    view.rerender(panel({state: 'missing', request: '', until: 0}));
    assert.ok(text().includes('n’est pas encore prête') && !button('Enregistrer') && !button('Changer la clé'));
    view.rerender(panel({state: 'ready', request, until: inDays(300)}));
    assert.ok(!text().includes('Enregistrez la demande'));
    view.rerender(panel({state: 'expired', request, until: inDays(-1)}));
    assert.ok(text().includes('a expiré le') && text().includes('Enregistrez la demande'));
    view.rerender(panel({state: 'otherKey', request, until: inDays(300)}));
    assert.ok(text().includes('n’est pas celui de cet ordinateur') && text().includes('Enregistrez la demande'));
    // Its former chip gone: only another key helps.
    view.rerender(panel({state: 'keyLost', request: '', until: 0}));
    assert.ok(text().includes('est perdue') && button('Changer la clé') && !button('Enregistrer'));
    view.rerender(panel({state: 'unsupported', request: '', until: 0}));
    assert.ok(text().includes('pas de puce de sécurité utilisable') && !button('Changer la clé'));
  } finally { view.unmount(); }
});

test('a Wi-Fi that recognises the computer asks the person nothing', () => {
  const joined: string[] = [];
  window.go = {desktop: {API: {ConnectWiFi: async (id: string) => { joined.push(id); }, RefreshWiFi: async () => {}} as unknown as ReturnType<typeof api>}};
  const network = {id: '41', name: 'Bureau', active: false, signal: 80, bars: 3, security: 'Entreprise', saved: false, refused: false, organization: true, imposed: true};
  const panel = (more: object) => <TooltipProvider><WiFiNetworks rows state={state({networks: [{...network, ...more}]}, false)} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel({certificate: true}));
  try {
    assert.ok(!text().includes('identifiant'));
    act(() => button('Se connecter')!.click());
    assert.deepEqual(joined, ['41']);
    assert.equal(document.querySelector('input'), null);
    view.rerender(panel({certificate: true, refused: true}));
    assert.ok(text().includes('Ce réseau a refusé cet ordinateur') && !text().includes('Mot de passe refusé'));
  } finally { view.unmount(); delete window.go; }
});

test('a cable that recognises the computer never asks for an account', () => {
  const port = {name: 'AA:BB:CC:DD:EE:01', connection: '', connected: false, enabled: true, carrier: true, managed: true, canToggle: true, canConfigure: true, refused: true, status: 'refus'};
  const panel = (certificate: boolean) => <TooltipProvider><EthernetDevices rows state={state({ethernet: [{...port, certificate}]}, false)} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel(false));
  try {
    assert.ok(button('Saisir l’identifiant'));
    view.rerender(panel(true));
    assert.ok(!button('Saisir l’identifiant'));
    // Nor for a fixed address, which would not help.
    Object.assign(port, {noAddress: true});
    view.rerender(panel(true));
    assert.ok(!button('Saisir une adresse fixe') && button('Se connecter'));
  } finally { view.unmount(); }
});

test('without a management server, the administrator gives the server of a cable by certificate', () => {
  const given: unknown[] = [];
  window.go = {desktop: {API: {SetCableAccount: async (c: unknown) => { given.push(c); }} as unknown as ReturnType<typeof api>}};
  const view = render(<TooltipProvider><CableDialog cable={certificateCable} state={state({})} busy={false} run={run} onClose={() => {}}/></TooltipProvider>);
  try {
    assert.ok(text().includes('Câble avec certificat') && !text().includes('mot de passe'));
    // Its server must be named.
    assert.equal(button('Enregistrer')!.disabled, true);
  } finally { view.unmount(); delete window.go; }
});
