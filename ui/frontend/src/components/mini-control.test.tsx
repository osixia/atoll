import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { MiniControl } from '@/components/mini-control';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, type State } from '@/bridge';

const base = {
  wifiRadio: {}, networks: [], ethernet: [], tunnels: [], bluetooth: {},
  display: {outputs: [], brightness: {}, nightLight: {mode: 'off'}}, environments: [], devices: [],
  power: {profiles: []}, deviceAccess: {}, audio: {}, microphone: {}, speakers: [], microphones: [],
};

test('the Wi-Fi switch and its settings arrow work independently', () => {
  const calls: (string | boolean)[] = [];
  window.go = {desktop: {API: {
    SetWiFiEnabled: async (enabled: boolean) => { calls.push(enabled); },
    OpenMini: async (target: string) => { calls.push(target); },
  } as unknown as ReturnType<typeof api>}};
  const panel = (enabled: boolean, busy = false) => <TooltipProvider>
    <MiniControl busy={busy} run={action => action()} onEditing={() => {}} state={{
      ...base, wifiRadio: {present: true, enabled},
    } as unknown as State}/>
  </TooltipProvider>;
  const view = render(panel(true));
  try {
    const button = (label: string) => view.container.querySelector<HTMLButtonElement>(`button[aria-label^="${label}"]`)!;
    assert.equal(button('Wi-Fi').getAttribute('aria-pressed'), 'true');
    act(() => button('Wi-Fi').click());
    assert.deepEqual(calls, [false]);
    view.rerender(panel(false, true));
    assert.equal(button('Wi-Fi').getAttribute('aria-pressed'), 'false');
    assert.ok(button('Wi-Fi').disabled);
    act(() => button('Choisir un Wi-Fi').click());
    act(() => button('Écran').click());
    assert.deepEqual(calls, [false, 'wifi', 'display']);
  } finally { view.unmount(); delete window.go; }
});

test('islet shortcuts open their respective views and respect disabled access', () => {
  const calls: string[] = [];
  window.go = {desktop: {API: {
    OpenMini: async (target: string) => { calls.push(target); },
  } as unknown as ReturnType<typeof api>}};
  const panel = (allowed: boolean) => <TooltipProvider>
    <MiniControl busy={false} run={action => action()} onEditing={() => {}} state={{
      ...base, environment: 'web', environments: [{id: 'web', name: 'Internet', color: '#2563eb'}],
      environmentAudio: {}, environmentRules: {}, environmentNetwork: {web: allowed},
      environmentPeripherals: {web: {usb: allowed, bluetooth: allowed}},
      deviceAccess: {usbEnabled: true, cameraEnabled: allowed},
    } as unknown as State}/>
  </TooltipProvider>;
  const view = render(panel(true));
  try {
    const shortcut = (label: string) => view.container.querySelector<HTMLButtonElement>(`section[aria-label="Internet"] button[aria-label^="${label} :"]`);
    const labels = ['Réseau', 'Caméra', 'Périphériques'];
    for (const label of labels) act(() => shortcut(label)!.click());
    assert.deepEqual(calls, ['connection', 'camera', 'usb']);
    view.rerender(panel(false));
    for (const label of labels) assert.equal(shortcut(label), null);
  } finally { view.unmount(); delete window.go; }
});
