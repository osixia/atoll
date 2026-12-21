import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { WiFiNetworks } from '@/components/network-control';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { State } from '@/bridge';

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
