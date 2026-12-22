import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { api, type State } from '@/bridge';
import { TooltipProvider } from '@/components/ui/tooltip';
import { HardwareOffSection } from '@/components/pages/administration';

const run = async (action: () => Promise<void>) => { await action(); };
const text = () => document.body.textContent ?? '';
const box = (kind: string) => {
  const found = document.querySelector<HTMLButtonElement>(`#hardware-${kind}`);
  assert.ok(found);
  return found;
};

// The hardware cut on this computer (hardwareOff, ARCHITECTURE.md 10):
// absent out of our ISO, each kind checked or not by the administrator, a
// driver still loaded saying to restart, greyed when the MDM locks it for
// everyone.
test('the hardware is cut kind by kind, absent out of our ISO, and locked by the MDM, it is said so', async () => {
  const calls: unknown[][] = [];
  window.go = {desktop: {API: {
    SetHardwareOff: async (kind: string, off: boolean) => { calls.push([kind, off]); },
    HardwareOffLoaded: async () => ['firewire'],
  } as unknown as ReturnType<typeof api>}};
  const section = (state: Partial<State>) => <TooltipProvider><HardwareOffSection state={state as State} busy={false} run={run}/></TooltipProvider>;
  const view = render(section({}));
  try {
    assert.ok(!text().includes('Matériel à couper'));
    view.rerender(section({hardwareOff: []}));
    for (const label of ['Paiement sans contact (NFC)', 'Port FireWire', 'Modem 4G/5G intégré', 'Lecteur de cartes mémoire (SD)']) assert.ok(text().includes(label), label);
    assert.equal(box('modem').getAttribute('aria-checked'), 'false');
    act(() => box('modem').click());
    assert.deepEqual(calls, [['modem', true]]);
    await act(async () => { view.rerender(section({hardwareOff: ['firewire']})); });
    assert.equal(box('firewire').getAttribute('aria-checked'), 'true');
    assert.ok(text().includes('Port FireWire · encore utilisé, redémarrez l’ordinateur'));
    act(() => box('firewire').click());
    assert.deepEqual(calls[calls.length - 1], ['firewire', false]);
    view.rerender(section({hardwareOff: ['firewire'], locked: {hardwareOff: 'all'}} as unknown as Partial<State>));
    assert.ok(text().includes('Réglé par votre organisation.'));
    assert.ok(box('nfc').disabled);
  } finally {
    view.unmount();
    delete window.go;
  }
});
