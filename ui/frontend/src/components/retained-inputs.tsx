import { Announced } from '@/components/announced';
import { Keyboard, Mouse } from 'lucide-react';
import { api, type State } from '@/bridge';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';

type Run = (action: () => Promise<void>) => Promise<void>;

// The keyboards and mice the person registered (ARCHITECTURE.md 2.1), each
// forgotten here; nothing else is told of them, nor of the other persons.
export function RetainedInputsSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const list = state.retainedInputs ?? [];
  if (list.length === 0) return null;
  return <SettingsSection icon={<Keyboard/>} title="Claviers et souris enregistrés">
    {list.map(d => <SettingsRow key={d.id} icon={d.keyboard ? <Keyboard/> : <Mouse/>} title={d.name} description={<><Announced name={d.announced} prominent={d.bluetooth}/>{d.bluetooth ? 'Bluetooth' : 'USB'}</>}>
      <Button size="sm" variant="ghost" disabled={busy} onClick={() => void run(() => api().ForgetInput(d.id))}>Oublier</Button>
    </SettingsRow>)}
  </SettingsSection>;
}
