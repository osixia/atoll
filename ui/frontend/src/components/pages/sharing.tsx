import type { State } from '@/bridge';
import { FileSendingSection } from '@/components/file-sending';
import { ClipboardSendingSection } from '@/components/mini-clipboard';

type Run = (action: () => Promise<void>) => Promise<void>;

export function SharingPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  if (state.environments.length < 2) return null;
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2">
    <FileSendingSection state={state} busy={busy} run={run}/>
    <ClipboardSendingSection state={state} busy={busy} run={run}/>
  </div>;
}
