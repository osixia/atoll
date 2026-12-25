import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { MiniConnection } from '@/components/mini-connection';
import { HostInternetSection, UsersStep, VPNManagement } from '@/components/vpn-management';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { ComputerNetwork, PlaceConfig, State } from '@/bridge';

const request = '-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----\n';
const own = (until: number, asked = request): ComputerNetwork => ({
  id: '000000000000', allowedIPs: ['0.0.0.0/0'], name: 'Siège', endpoint: 'vpn.example.org:500', peerKey: '', publicKey: '', addresses: [], link: 'off', failure: '',
  certificate: {serverId: 'vpn.example.org', request: asked, until},
});
// The person uses the same server by account.
const state = (computer?: ComputerNetwork, configs = true) => ({
  admin: {available: true, protected: true, open: true}, environments: [], tunnels: [], devices: [], keys: [],
  vpn: {available: true, error: '', canManage: true, canAssign: true, canConnect: true, hostNetwork: true, computer, places: [],
    configs: configs ? [{id: 'c1', name: 'Siège', addresses: [], publicKey: '', peerKey: '', endpoint: 'vpn.example.org:500', allowedIPs: ['0.0.0.0/0'], dns: [], dnsDomains: [], keepalive: 0, place: '', uses: [],
      ikev2: {serverId: 'vpn.example.org', identity: 'lucie'}}] : []},
}) as unknown as State;
const run = async (action: () => Promise<void>) => action();
const inDays = (days: number) => Math.round(Date.now() / 1000) + days * 24 * 3600;

test('a network of IPsec may be that of the computer, which asks for its certificate', () => {
  const panel = (computer?: ComputerNetwork) => <TooltipProvider><VPNManagement state={state(computer)} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel());
  const text = () => document.body.textContent ?? '';
  try {
    const row = [...document.querySelectorAll('button')].find(b => b.getAttribute('aria-expanded') === 'false');
    assert.ok(row);
    act(() => row.click());
    assert.ok(text().includes('Utiliser aussi pour cet ordinateur') && text().includes('avec son propre certificat'));
    assert.ok(!text().includes('BEGIN CERTIFICATE REQUEST'));
    view.rerender(panel(own(0)));
    assert.ok(text().includes('BEGIN CERTIFICATE REQUEST') && text().includes('Certificat rendu par l’administrateur'));
    // Its key not ready: nothing to give yet.
    view.rerender(panel(own(0, '')));
    assert.ok(text().includes('n’est pas encore prête') && !text().includes('Certificat rendu'));
    // Held: only its end, and a new one on demand.
    view.rerender(panel(own(inDays(300))));
    assert.ok(text().includes('Cet ordinateur est enregistré') && !text().includes('BEGIN CERTIFICATE REQUEST'));
    view.rerender(panel(own(inDays(3))));
    assert.ok(text().includes('cet ordinateur n’aura plus Internet après'));
    view.rerender(panel(own(inDays(-1))));
    assert.ok(text().includes('a expiré le') && text().includes('BEGIN CERTIFICATE REQUEST'));
  } finally { view.unmount(); }
});

test('the network a configuration gives the computer alone is enrolled beside its Internet', () => {
  const panel = (configs: boolean) => <TooltipProvider><HostInternetSection state={state(own(0), configs)} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel(false));
  const text = () => document.body.textContent ?? '';
  try {
    assert.ok(text().includes('Il attend son certificat') && text().includes('BEGIN CERTIFICATE REQUEST'));
    view.rerender(panel(true));
    assert.ok(text().includes('Il attend son certificat') && !text().includes('BEGIN CERTIFICATE REQUEST'));
  } finally { view.unmount(); }
});

const wireguard = (addresses: string[]): ComputerNetwork => ({id: '000000000000', allowedIPs: ['0.0.0.0/0'], name: 'Siège', endpoint: 'vpn.example.org:51820', peerKey: 'server', publicKey: 'computer-key', addresses, link: 'on', failure: ''});
const button = (label: string) => [...document.querySelectorAll('button')].filter(b => b.textContent === label);
const text = () => document.body.textContent ?? '';

test('the computer is no longer among those a private network is given to, once it has its own', () => {
  const tunnels = [{id: 'c1', name: 'Siège', link: 'on', failure: '', idle: false, uses: []}];
  const panel = (computer?: ComputerNetwork) => <TooltipProvider><VPNManagement state={{...state(computer), tunnels} as unknown as State} busy={false} run={run}/></TooltipProvider>;
  const view = render(panel());
  const choice = () => document.querySelector('[aria-label="Siège pour Cet ordinateur"]');
  try {
    const row = [...document.querySelectorAll('button')].find(b => b.getAttribute('aria-expanded') === 'false');
    act(() => row!.click());
    assert.ok(choice());
    view.rerender(panel(own(inDays(300))));
    assert.ok(!choice() && !text().includes('Sans effet') && text().includes('Utiliser aussi pour cet ordinateur'));
    view.rerender(panel());
    assert.ok(choice());
  } finally { view.unmount(); }
});

test('the key of the computer is changed once confirmed, where the organisation imposes the network too', async () => {
  let changed = 0;
  const before = (window as {go?: unknown}).go;
  (window as {go?: unknown}).go = {desktop: {API: {ChangeComputerVPNKey: async () => { changed++; }}}};
  const panel = (computer: ComputerNetwork, locked = false, open = true) => {
    const s = state(computer, false);
    return <TooltipProvider><HostInternetSection state={{...s, admin: {...s.admin, open}, ...(locked && {locked: {computerVpn: 'all'}})} as State} busy={false} run={run}/></TooltipProvider>;
  };
  const view = render(panel(wireguard(['10.8.0.12/32'])));
  try {
    // Its public key stays in sight for the server; nothing asked of its address.
    assert.ok(text().includes('computer-key') && !text().includes('Adresse de cet ordinateur'));
    act(() => button('Changer la clé')[0].click());
    assert.equal(changed, 0);
    assert.ok(text().includes('n’aura plus Internet, mises à jour comprises') && text().includes('Retirez aussi l’ancienne clé'));
    act(() => button('Annuler')[0].click());
    assert.equal(changed, 0);
    act(() => button('Changer la clé')[0].click());
    await act(async () => { button('Changer la clé').pop()!.click(); });
    assert.equal(changed, 1);
    // Imposed: its certificate is still given here, nothing else of it.
    view.rerender(panel(own(0), true));
    assert.ok(text().includes('fixé par votre organisation') && text().includes('BEGIN CERTIFICATE REQUEST') && text().includes('Certificat rendu') && button('Enregistrer').length === 1);
    view.rerender(panel(wireguard([]), true));
    assert.ok(text().includes('computer-key') && !text().includes('Adresse de cet ordinateur') && button('Enregistrer').length === 0);
    view.rerender(panel(own(0), true, false));
    assert.ok(!text().includes('Certificat rendu') && button('Changer la clé').length === 0);
    view.rerender(panel(own(0), true));
    act(() => button('Changer la clé')[0].click());
    assert.ok(!text().includes('Seule votre organisation') && text().includes('choisirez ici le certificat') && text().includes('annuler l’ancien certificat'));
  } finally { view.unmount(); (window as {go?: unknown}).go = before; }
});

test('adding a network, the computer is a choice only without its own', () => {
  const place = {id: 'p1', name: 'Bureau', allowedIPs: ['10.0.0.0/8'], dns: [], dnsDomains: [], onSite: false, uses: []};
  const added = (computer?: ComputerNetwork) => { const s = state(computer); return {...s, vpn: {...s.vpn, places: [place]}} as unknown as State; };
  const view = render(<UsersStep place={place as unknown as PlaceConfig} state={added()} busy={false} run={run} done={() => {}}/>);
  const choice = () => document.querySelector('[aria-label="Bureau pour Cet ordinateur"]');
  try {
    assert.ok(choice());
    view.rerender(<UsersStep place={place as unknown as PlaceConfig} state={added(own(0))} busy={false} run={run} done={() => {}}/>);
    assert.ok(!choice());
  } finally { view.unmount(); }
});

test('the certificate asked for is that of the computer', async () => {
  const before = (window as {go?: unknown}).go;
  (window as {go?: unknown}).go = {desktop: {API: {USBFiles: async () => ({files: [], unreadable: []})}}};
  const view = render(<TooltipProvider><HostInternetSection state={state(own(0), false)} busy={false} run={run}/></TooltipProvider>);
  try {
    await act(async () => { await new Promise(done => setTimeout(done, 20)); });
    assert.ok(text().includes('Branchez une clé USB contenant le certificat de cet ordinateur (.pem, .crt ou .cer).'));
  } finally { view.unmount(); (window as {go?: unknown}).go = before; }
});

test('the algorithms of a private network of the policy are seen with who fixed them, none for the others', () => {
  const place = {id: 'p1', name: 'Siège', allowedIPs: ['10.0.0.0/8'], dns: [], dnsDomains: [], onSite: false, uses: [], policy: 'siege', policyLogin: true, policyIdentity: 'lucie'};
  const algorithms = {ike: ['aes256gcm16-prfsha256-ecp256'], esp: ['aes256gcm16'], signatures: ['ecdsa-256-sha256']};
  const panel = (given: boolean, locked: boolean) => {
    const s = state();
    const configs = [{...s.vpn!.configs[0], place: 'p1', ikev2: {serverId: 'vpn.example.org', identity: 'lucie', ...(given && {algorithms})}}];
    return <TooltipProvider><VPNManagement state={{...s, admin: {...s.admin, open: false}, vpn: {...s.vpn, places: [place], configs}, ...(locked && {locked: {vpns: 'all'}})} as unknown as State} busy={false} run={run}/></TooltipProvider>;
  };
  const view = render(panel(true, false));
  try {
    act(() => [...document.querySelectorAll('button')].find(b => b.getAttribute('aria-expanded') === 'false')!.click());
    assert.ok(text().includes('Algorithmes de chiffrement fixés par l’administrateur : connexion aes256gcm16-prfsha256-ecp256 ; données aes256gcm16 ; signatures du serveur ecdsa-256-sha256.'));
    assert.ok(!text().includes('Algorithmes de la connexion'));
    view.rerender(panel(true, true));
    assert.ok(text().includes('fixés par votre organisation'));
    view.rerender(panel(false, true));
    assert.ok(!text().includes('Algorithmes'));
  } finally { view.unmount(); }
});

test('the person gives the algorithms of their own network', async () => {
  let saved: {ikev2?: {algorithms?: unknown}} | undefined;
  const before = (window as {go?: unknown}).go;
  (window as {go?: unknown}).go = {desktop: {API: {USBFiles: async () => ({files: [], unreadable: []}), SaveVPN: async (input: typeof saved) => { saved = input; }}}};
  const view = render(<TooltipProvider><VPNManagement state={state()} busy={false} run={run}/></TooltipProvider>);
  try {
    act(() => [...document.querySelectorAll('button')].find(b => b.getAttribute('aria-expanded') === 'false')!.click());
    await act(async () => { (document.querySelector('[aria-label="Réglages de Siège"]') as HTMLButtonElement).click(); });
    await act(async () => { [...document.querySelectorAll('button')].find(b => b.textContent?.startsWith('Réglages avancés'))!.click(); });
    const type = (label: string, value: string) => {
      const id = [...document.querySelectorAll('label')].find(l => l.textContent?.startsWith(label))!.getAttribute('for')!;
      const input = document.getElementById(id) as HTMLInputElement;
      act(() => {
        input.focus();
        Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), 'value')!.set!.call(input, value);
        input.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true}));
      });
    };
    type('Algorithmes de la connexion', 'aes256gcm16-prfsha256-ecp256, aes256-sha256-ecp384');
    type('Algorithmes des données', 'aes256gcm16');
    await act(async () => { document.querySelector('form')!.dispatchEvent(new Event('submit', {bubbles: true, cancelable: true})); });
    assert.deepEqual(saved?.ikev2?.algorithms, {ike: ['aes256gcm16-prfsha256-ecp256', 'aes256-sha256-ecp384'], esp: ['aes256gcm16'], signatures: []});
  } finally { view.unmount(); (window as {go?: unknown}).go = before; }
});

// On a screen without islet, the compact view of the network tells the
// state of the private network of the computer (ARCHITECTURE.md 9).
test('the compact view of the network says when the network of the computer does not come up', () => {
  const panel = (computer: ComputerNetwork, link = computer.link) => {
    const s = state({...computer, link}, false);
    return <TooltipProvider><MiniConnection busy={false} run={run} state={{...s, vpn: {...s.vpn, tunnelsOnly: ['_host']}, environment: '', environmentNetwork: {}, portal: {}, internet: 'full', ethernet: [], networks: [], wifiRadio: {},
      tunnels: [{id: computer.id, name: computer.name, link, failure: '', idle: false, uses: [{environment: '_host', required: true, on: false}]}]} as unknown as State}/></TooltipProvider>;
  };
  const wire = wireguard(['10.8.0.12/32']);
  const view = render(panel(wire));
  try {
    assert.ok(text().includes('Accessible par Siège') && !text().includes('Cet ordinateur n’a'));
    // Its Internet is not to be turned on beside it.
    assert.ok(!document.querySelector('[aria-label="Internet pour Cet ordinateur"]'));
    view.rerender(panel(wire, 'failed'));
    assert.ok(text().includes('Cet ordinateur n’a plus de réseau') && text().includes('L’accès à distance de Siège ne fonctionne pas.') && text().includes('Inaccessible par Siège'));
    assert.equal(button('Réessayer').length, 1);
    // Without its address or its certificate, trying again is of no use.
    for (const waiting of [{...wireguard([]), link: 'off'}, own(0), own(inDays(-1))]) {
      view.rerender(panel(waiting));
      assert.ok(text().includes('Cet ordinateur n’a pas de réseau') && text().includes('La page Réseau dit ce qu’il attend.') && text().includes('En attente de Siège'));
      assert.equal(button('Réessayer').length, 0);
    }
    // Leading to some addresses only: no Internet, and none to turn on.
    view.rerender(panel({...wire, allowedIPs: ['10.0.0.0/8']}));
    assert.ok(!text().includes('Accessible par') && !document.querySelector('[aria-label="Internet pour Cet ordinateur"]'));
  } finally { view.unmount(); }
});

// A private network of the organisation without its account, or without the
// enrolment of this computer, leaves the islet it carries without network:
// the compact view says what it waits for, without a retry.
test('the compact view of the network says what a network of the organisation waits for', () => {
  const place = {id: 'p1', name: 'Bureau', allowedIPs: ['0.0.0.0/0'], uses: [{environment: 'maison', required: true, on: false}]};
  const panel = (tunnel: object, vpn: object = {}) => {
    const s = state(undefined, false);
    return <TooltipProvider><MiniConnection busy={false} run={run} state={{...s, vpn: {...s.vpn, tunnelsOnly: [], places: [place], ...vpn}, environment: 'maison', environments: [{id: 'maison', name: 'Maison', color: ''}],
      environmentNetwork: {}, portal: {}, internet: 'full', ethernet: [], networks: [], wifiRadio: {},
      tunnels: [{id: 'p1', name: 'Bureau', link: 'off', failure: '', idle: false, uses: place.uses, ...tunnel}]} as unknown as State}/></TooltipProvider>;
  };
  const lost = 'Maison n’a pas de réseau';
  const view = render(panel({waits: 'account'}));
  try {
    assert.ok(text().includes(lost) && text().includes('Bureau attend votre compte : donnez-le dans la page Réseau.') && text().includes('En attente de votre compte'));
    assert.equal(button('Réessayer').length, 0);
    view.rerender(panel({waits: 'enrolment'}));
    assert.ok(text().includes(lost) && text().includes('Cet ordinateur n’est pas encore enregistré pour Bureau'));
    // Of some addresses only, beside the Internet: said on its row alone.
    const some = {places: [{...place, allowedIPs: ['10.0.0.0/8']}]};
    view.rerender(panel({waits: 'account'}, some));
    assert.ok(!text().includes(lost) && text().includes('En attente de votre compte'));
    view.rerender(panel({waits: 'account'}, {...some, tunnelsOnly: ['maison']}));
    assert.ok(text().includes(lost));
    // Turned off there, it holds nothing back.
    view.rerender(panel({waits: 'account', uses: [{environment: 'maison', required: false, on: false}]}));
    assert.ok(!text().includes(lost));
    view.rerender(panel({link: 'on'}));
    assert.ok(!text().includes(lost) && !text().includes('En attente'));
  } finally { view.unmount(); }
});
