import { lazy, Suspense, useEffect, useState } from 'react';
import { Cpu, HardDrive, MemoryStick } from 'lucide-react';
import { api, onBlank, onView, type EnvironmentResources as Resources, type EnvironmentStatus } from '@/bridge';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { bytes, integer } from '@/lib/resource-values';
import { Spinner } from '@/components/ui/spinner';

// The charts are the only use of Recharts. Load them with the first
// reading, without delaying the subscription to window events.
const ResourceChart = lazy(() => import('./resource-chart'));
export type Sample = {at: number; cpu: number | null; memory: number | null};
const historyDuration = 5 * 60_000;
const unavailable: Resources = {diskBytes: null, sharedBaseBytes: null, memoryBytes: null, cpuPercent: null, simulated: false};

// Only the visible environment page polls. Requests never overlap; switching
// page, blanking the Wails window or hiding the tab discards late responses.
export function EnvironmentResources({environment, visible}: {environment: EnvironmentStatus; visible: boolean}) {
  const {id, name} = environment;
  const [active, setActive] = useState(visible);
  const [tabVisible, setTabVisible] = useState(!document.hidden);
  const [data, setData] = useState<Resources | null>(null);
  const [samples, setSamples] = useState<Sample[]>([]);
  useEffect(() => setActive(visible), [visible]);
  useEffect(() => {
    const offBlank = onBlank(() => setActive(false));
    const offView = onView((view, panel) => setActive(view === 'full' && panel === `${id}/resources`));
    const onVisibility = () => setTabVisible(!document.hidden);
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      offBlank(); offView();
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [id]);
  useEffect(() => {
    if (!active || !tabVisible || environment.state === 'absent') return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    setData(null);
    const poll = async () => {
      let result = unavailable;
      try {
        result = await api().EnvironmentResources(id);
      } catch {
        // Keep missing readings as gaps, never as zero.
      }
      if (!cancelled) {
        const at = Date.now();
        setData(result);
        setSamples(previous => {
          const recent = previous.filter(point => point.at >= at - historyDuration).slice(-149);
          const last = recent[recent.length - 1];
          if (last && at - last.at > 5000) recent.push({at: at - 1, cpu: null, memory: null});
          return [...recent, {at, cpu: result.cpuPercent, memory: result.memoryBytes}].slice(-150);
        });
      }
      if (!cancelled) timer = setTimeout(() => void poll(), 2000);
    };
    void poll();
    return () => { cancelled = true; clearTimeout(timer); };
  }, [id, active, tabVisible, environment.state]);

  if (environment.state === 'absent') return null;
  if (!data) return <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner className="size-3.5"/>Mesure en cours…</p>;
  // A row each, its value at the right of its name, its curve under them.
  return <div className="grid gap-2">
    <SettingsGroup>
      <SettingsRow icon={<Cpu/>} title="Processeur" description={`Part de la puissance attribuée à ${name} utilisée en ce moment.`}>
        <span className="text-xl font-semibold tabular-nums">{data.cpuPercent === null ? 'Indisponible' : `${integer.format(data.cpuPercent)} %`}</span>
      </SettingsRow>
      <SettingsRow className="pt-0 before:hidden"><Suspense fallback={<div className="h-24"/>}><ResourceChart samples={samples} metric="cpu"/></Suspense></SettingsRow>
      <SettingsRow icon={<MemoryStick/>} title="Mémoire" description="Place occupée dans la mémoire de cet ordinateur.">
        <span className="text-xl font-semibold tabular-nums">{bytes(data.memoryBytes)}</span>
      </SettingsRow>
      <SettingsRow className="pt-0 before:hidden"><Suspense fallback={<div className="h-24"/>}><ResourceChart samples={samples} metric="memory"/></Suspense></SettingsRow>
      <SettingsRow icon={<HardDrive/>} title="Disque" description="Cet îlot, sauvegardes comprises, sur cet ordinateur.">
        <span className="text-xl font-semibold tabular-nums">{bytes(data.diskBytes)}</span>
      </SettingsRow>
      <SettingsRow title="Fichiers de base partagés" description="Ils peuvent servir à plusieurs îlots. Les périphériques USB ne sont pas comptés.">
        <span className="text-base font-semibold tabular-nums">{bytes(data.sharedBaseBytes ?? null)}</span>
      </SettingsRow>
    </SettingsGroup>
    <p className="px-1 text-xs text-muted-foreground">Depuis l’ouverture de cette page · 5 dernières minutes au maximum.{!active || !tabVisible ? ' Mesures en pause.' : ''}</p>
    {data.simulated && <p className="px-1 text-xs text-muted-foreground">Mesures d’exemple</p>}
  </div>;
}
