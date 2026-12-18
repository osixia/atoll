import { useEffect, useState } from 'react';
import { Cpu, Lock, MemoryStick } from 'lucide-react';
import { api, type IsletAllotment, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { IsletFixLock } from '@/components/admin-rules';
import { Button } from '@/components/ui/button';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { Label } from '@/components/ui/label';
import { Slider } from '@/components/ui/slider';

type Run = (action: () => Promise<void>) => Promise<void>;

const gigabytes = (mib: number) => `${(mib / 1024).toLocaleString('fr-FR', {maximumFractionDigits: 1})} Go`;

// The memory and the processors of an islet, read when its page shows them:
// each set on this computer, unless the organisation imposes it, and back
// to the value it proposes, or that of the islet. Applied at its next start;
// beyond them, Atoll keeps room for its display, never the whole computer.
export function IsletAllotmentSettings({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  const [allotment, setAllotment] = useState<IsletAllotment | null>(null);
  const [memory, setMemory] = useState(0);
  const [cpus, setCPUs] = useState(0);
  const load = async () => {
    const next = await api().EnvironmentAllotment(id);
    setAllotment(next); setMemory(next.memoryMiB); setCPUs(next.cpus);
  };
  // Read again when the policy imposes them, or no longer.
  const given = state.isletPolicies?.[id]?.imposed.filter(s => s === 'memory' || s === 'cpus').join() ?? '';
  useEffect(() => { void load().catch(() => setAllotment(null)); }, [id, given]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!allotment) return null;
  // 0 sends a value back to what it would be without a choice.
  const save = (memoryMiB: number, count: number) => void run(async () => {
    await api().SetEnvironmentAllotment(id, memoryMiB === allotment.defaultMemoryMiB ? 0 : memoryMiB, count === allotment.defaultCPUs ? 0 : count);
    await load();
  });
  const changed = (!allotment.memoryImposed && allotment.memoryMiB !== allotment.defaultMemoryMiB) || (!allotment.cpusImposed && allotment.cpus !== allotment.defaultCPUs);
  const imposed = <span className="inline-flex items-center gap-1 text-xs text-muted-foreground"><Lock className="size-3"/>Fixé {setBy(state, 'islets')}</span>;
  // A row each, its value at the right of its name, its slider under them.
  return <div className="grid gap-2">
    <SettingsGroup>
      <SettingsRow>
        <div className="grid w-full gap-3 py-1">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1">
              <Label id={`${id}-cpus`} className="gap-2"><Cpu className="size-4 text-muted-foreground" aria-hidden="true"/>Processeur</Label>
              <IsletFixLock state={state} id={id} setting="cpus" what="ses processeurs" busy={busy} run={run}/>
            </div>
            {allotment.cpusImposed ? imposed : <span className="text-sm font-semibold tabular-nums">{cpus}</span>}
          </div>
          <Slider aria-labelledby={`${id}-cpus`} min={1} max={allotment.maxCPUs} step={1} value={[cpus]} valueText={value => `${value} ${value === 1 ? "processeur" : "processeurs"}`}
            disabled={busy || allotment.cpusImposed} onValueChange={([value]) => setCPUs(value)} onValueCommit={([value]) => save(memory, value)}/>
          <div className="flex justify-between text-xs text-muted-foreground"><span>1</span><span>{allotment.maxCPUs}</span></div>
        </div>
      </SettingsRow>
      <SettingsRow>
        <div className="grid w-full gap-3 py-1">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1">
              <Label id={`${id}-memory`} className="gap-2"><MemoryStick className="size-4 text-muted-foreground" aria-hidden="true"/>Mémoire</Label>
              <IsletFixLock state={state} id={id} setting="memory" what="sa mémoire" busy={busy} run={run}/>
            </div>
            {allotment.memoryImposed ? imposed : <span className="text-sm font-semibold tabular-nums">{gigabytes(memory)}</span>}
          </div>
          <Slider aria-labelledby={`${id}-memory`} min={allotment.minMemoryMiB} max={allotment.maxMemoryMiB} step={512} value={[memory]} valueText={value => `${(value / 1024).toLocaleString("fr-FR")} gigaoctets`}
            disabled={busy || allotment.memoryImposed} onValueChange={([value]) => setMemory(value)} onValueCommit={([value]) => save(value, cpus)}/>
          <div className="flex justify-between text-xs text-muted-foreground"><span>{gigabytes(allotment.minMemoryMiB)}</span><span>{gigabytes(allotment.maxMemoryMiB)}</span></div>
        </div>
      </SettingsRow>
    </SettingsGroup>
    {changed && <Button variant="ghost" size="sm" className="justify-self-start" disabled={busy}
      onClick={() => save(allotment.memoryImposed ? memory : allotment.defaultMemoryMiB, allotment.cpusImposed ? cpus : allotment.defaultCPUs)}>
      Revenir à la valeur proposée ({gigabytes(allotment.defaultMemoryMiB)}, {allotment.defaultCPUs} processeur{allotment.defaultCPUs > 1 ? 's' : ''})
    </Button>}
  </div>;
}
