import type { State } from '@/bridge';
import { AdvancedSection } from '@/components/advanced-settings';
import { KeyboardRepeat, KeyboardSection } from '@/components/keyboard-card';
import { PointerAcceleration, PointerSection } from '@/components/pointer-card';
import { RetainedInputsSection } from '@/components/retained-inputs';

type Run = (action: () => Promise<void>) => Promise<void>;

// Keyboard and mouse settings, applied by the compositor: they stay on the
// host. Keyboard | mouse, those registered, then the advanced
// settings of both over the whole width, folded, as on the other pages.
export function InputPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  return <div className="grid items-start gap-x-6 gap-y-8 lg:grid-cols-2">
    <KeyboardSection state={state} busy={busy} run={run}/>
    <PointerSection state={state} busy={busy} run={run}/>
    <RetainedInputsSection state={state} busy={busy} run={run}/>
    <AdvancedSection className="lg:col-span-2">
      <KeyboardRepeat state={state} busy={busy} run={run}/>
      <PointerAcceleration state={state} busy={busy} run={run}/>
    </AdvancedSection>
  </div>;
}
