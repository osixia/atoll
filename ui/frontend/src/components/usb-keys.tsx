import { Usb } from 'lucide-react';
import type { Peripheral, State } from '@/bridge';
import { Button } from '@/components/ui/button';

// A key osixia-atoll-agent can write on: plugged in, held by no islet, on USB,
// whichever side holds it, the USB VM (usbVM) or the computer.
export const writableKey = (d: Peripheral) => d.kind === 'storage' && d.connected && !d.attached && d.bus === 'usb';

// The keys plugged in that no islet holds, a button each, to write on one
// what osixia-atoll-agent makes (a request of this computer, its settings): the
// interface only chooses the key, never the name nor the content.
export function UsbKeyButtons({state, busy, label, empty, onChoose}: {
  state: State; busy: boolean; label(name: string): string; empty: string; onChoose(device: string): void;
}) {
  const keys = state.devices.filter(writableKey);
  if (!keys.length) return <p className="flex items-center gap-2 text-sm text-muted-foreground"><Usb className="size-4"/>{empty}</p>;
  return <div className="flex flex-wrap gap-2">
    {keys.map(k => <Button key={k.id} type="button" disabled={busy} onClick={() => onChoose(k.id)}><Usb/>{label(k.label)}</Button>)}
  </div>;
}
