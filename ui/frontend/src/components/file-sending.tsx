import { ForbidLock } from '@/components/admin-rules';
import { setBy } from '@/lib/organization';
import { FileUp } from 'lucide-react';
import { api, type State } from '@/bridge';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// The sends of files between islets on this computer (ARCHITECTURE.md
// 11.7): closed until opened here, or from the first offer; each send still
// waits for the person to choose where it goes.
export function FileSendingSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  if (state.environments.length < 2) return null;
  const rules = state.fileSending;
  // A section of its own, its switch beside its title, what it means in a row.
  return <SettingsSection icon={<FileUp/>} title="Partage de fichiers"
    action={<div className="flex items-center gap-2">
      <ForbidLock state={state} rule="fileSending" what="le partage de fichiers" forbidden={!!state.policyImposed?.fileSendingOff} busy={busy} run={run}/>
      <Switch aria-label="Partage de fichiers entre les îlots" checked={rules.enabled} disabled={busy || !rules.available || !!state.policyImposed?.fileSendingOff}
        onCheckedChange={enabled => void run(() => api().SetFileSending(enabled))}/>
    </div>}>
    <SettingsRow description={!rules.available ? 'Indisponible pour le moment. Si cela dure, redémarrez cet ordinateur.'
      : rules.enabled ? 'Les îlots peuvent s’envoyer des fichiers : à chaque envoi, vous choisissez où il va.'
      : `Les îlots ne peuvent pas s’envoyer de fichiers${state.policyImposed?.fileSendingOff ? ` : réglé ${setBy(state, 'fileSending')}` : ''}.`}/>
  </SettingsSection>;
}

