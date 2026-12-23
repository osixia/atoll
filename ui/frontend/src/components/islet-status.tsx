import type { EnvironmentStatus, State } from '@/bridge';
import { CircleAlert } from 'lucide-react';
import { BackupsDialog } from '@/components/backups-dialog';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { Spinner } from '@/components/ui/spinner';
import { operationTitles, placeText } from '@/lib/environments';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// Where an islet is, in a sentence, the same on its home card and under the
// title of its page: what is under way, turning; its screens; in the
// background with its work kept; or closed. opening: its opening asked,
// before its operation shows.
export function IsletWhere({state, environment: e, opening = false}: {state: State; environment: EnvironmentStatus; opening?: boolean}) {
  if (opening) return <Underway text="Ouverture…"/>;
  if (e.operation) return <Underway text={operationTitles[e.operation]}/>;
  if (state.storagePaused?.includes(e.id)) return 'En pause, presque plus de place';
  return placeText(state, e, true);
}


// An operation under way, turning.
function Underway({text}: {text: string}) {
  return <span className="flex items-center gap-1.5"><Spinner className="size-3.5"/>{text}</span>;
}

// Its last opening failed: a backup to restore, chosen by the person in the
// list, none proposed (ARCHITECTURE.md 11.2.5), on its card and on its page.
export function OpenFailedNotice({state, environment: e, busy, run}: {state: State; environment: EnvironmentStatus; busy: boolean; run: Run}) {
  const last = state.lastBackups?.[e.id] ?? 0;
  if (!e.openFailed || !e.backupable || e.operation || !last) return null;
  return <SettingsGroup><SettingsRow icon={<CircleAlert className="text-destructive"/>} title={`${e.name} ne s’ouvre plus`}
    description="Choisissez une sauvegarde à restaurer.">
    <BackupsDialog state={state} busy={busy} run={run} environment={e.id} triggerVariant="default" triggerLabel="Restaurer une sauvegarde…"/>
  </SettingsRow></SettingsGroup>;
}
