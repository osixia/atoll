import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { WiFiNetworks } from '@/components/network-control';
import { CableDialog } from '@/components/org-networks';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, ServerAuthority, State } from '@/bridge';

test('a forgotten proposal remains editable by the administrator unless locked for everyone', () => {
  const panel = (open: boolean, lock: 'person' | 'all') => {
    const state = {
      admin: {available: true, protected: true, open}, locked: {wifiNetworks: lock},
      wifiRadio: {present: true, enabled: false, hardwareEnabled: true}, networks: [], savedNetworks: [],
      orgNetworks: {wifis: [{id: '41', key: 'a', ssid: 'Bureau', security: 'personal', imposed: true}]},
    } as unknown as State;
    return <TooltipProvider><WiFiNetworks rows state={state} busy={false} run={async action => action()}/></TooltipProvider>;
  };
  const view = render(panel(true, 'person'));
  const actions = () => document.querySelector('button[aria-label="Réglages de Bureau"]');
  try {
    assert.ok(actions());
    view.rerender(panel(true, 'all'));
    assert.equal(actions(), null);
    assert.ok(document.body.textContent?.includes('par votre organisation'));
    view.rerender(panel(false, 'person'));
    assert.equal(actions(), null);
  } finally { view.unmount(); }
});

test('the certificate of the organisation must be chosen, or is the one already kept', () => {
  const dialog = (authority?: ServerAuthority) => {
    const cable = {method: 'peap' as const, domain: 'radius.example.org', authority};
    const view = render(<TooltipProvider><CableDialog cable={cable} state={{devices: []} as unknown as State} busy={false} run={async action => action()} onClose={() => {}}/></TooltipProvider>);
    const button = (name: string) => [...document.querySelectorAll('button')].find(b => b.textContent === name)!;
    return {view, button, save: () => button('Enregistrer').disabled};
  };
  window.go = {desktop: {API: {USBFiles: async () => ({files: [], unreadable: []})} as unknown as ReturnType<typeof api>}};
  try {
    const usual = dialog();
    try {
      assert.equal(usual.save(), false);
      act(() => usual.button('Propre à l’organisation').click());
      assert.equal(usual.save(), true);
      act(() => usual.button('Reconnu partout').click());
      assert.equal(usual.save(), false);
    } finally { usual.view.unmount(); }
    const own = dialog({name: 'Autorité d’essai', until: 4102444800});
    try {
      assert.equal(own.save(), false);
      assert.ok(document.body.textContent?.includes('Autorité d’essai, valable jusqu’au'));
    } finally { own.view.unmount(); }
  } finally { delete window.go; }
});
