import { Server } from 'lucide-react';
import type { State } from '@/bridge';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { setBy } from '@/lib/organization';

// Where the updates of the system come from when the organisation chose it
// (ARCHITECTURE.md 13.3): nothing to change here, nothing said otherwise.
export function UpdateSourceSection({state}: {state: State}) {
  const source = state.systemUpdate?.source;
  if (!source) return null;
  return <SettingsSection title="Origine des mises à jour" icon={<Server/>}>
    <SettingsRow title={source} description={`Les mises à jour d’Osixia Atoll viennent de cette adresse. Choix fixé ${setBy(state, 'updateSource')}.`}/>
  </SettingsSection>;
}
