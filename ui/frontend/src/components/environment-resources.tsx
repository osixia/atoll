import { useEffect, useState } from 'react';
import { Cpu, HardDrive, MemoryStick } from 'lucide-react';
import { api, onBlank, onView, type EnvironmentResources as Resources, type EnvironmentStatus } from '@/bridge';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { ChartContainer, ChartTooltip, ChartTooltipContent } from '@/components/ui/chart';
import { Line, LineChart, XAxis, YAxis } from 'recharts';
import { Spinner } from '@/components/ui/spinner';

type Sample = {at: number; cpu: number | null; memory: number | null};
const historyDuration = 5 * 60_000;
const unavailable: Resources = {diskBytes: null, sharedBaseBytes: null, memoryBytes: null, cpuPercent: null, simulated: false};
const decimal = new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 1});
const integer = new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 0});
const bytes = (value: number | null) => value === null ? 'Indisponible'
  : value >= 1e9 ? `${decimal.format(value / 1e9)} Go`
  : value >= 1e6 ? `${integer.format(value / 1e6)} Mo`
  : value === 0 ? '0 Mo' : '< 1 Mo';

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
      <SettingsRow className="pt-0 before:hidden"><ResourceChart samples={samples} metric="cpu"/></SettingsRow>
      <SettingsRow icon={<MemoryStick/>} title="Mémoire" description="Place occupée dans la mémoire de cet ordinateur.">
        <span className="text-xl font-semibold tabular-nums">{bytes(data.memoryBytes)}</span>
      </SettingsRow>
      <SettingsRow className="pt-0 before:hidden"><ResourceChart samples={samples} metric="memory"/></SettingsRow>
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

function ResourceChart({samples, metric}: {samples: Sample[]; metric: 'cpu' | 'memory'}) {
  const cpu = metric === 'cpu';
  return <ChartContainer className="h-24 w-full [--color-cpu:var(--primary)] [--color-memory:var(--primary)]" config={{[metric]: {label: cpu ? 'Processeur' : 'Mémoire'}}}>
    <LineChart accessibilityLayer data={samples} margin={{left: 4, right: 4, top: 8, bottom: 0}}>
      <XAxis dataKey="at" type="number" domain={['dataMin', 'dataMax']} tickLine={false} axisLine={false} minTickGap={48}
        tickFormatter={value => new Date(value).toLocaleTimeString('fr-FR', {hour: '2-digit', minute: '2-digit', second: '2-digit'})}/>
      <YAxis hide domain={cpu ? [0, 100] : [0, 'auto']}/>
      <ChartTooltip content={<ChartTooltipContent labelFormatter={(_, payload) => new Date(Number(payload[0]?.payload.at)).toLocaleTimeString('fr-FR')}
        formatter={value => cpu ? `${integer.format(Number(value))} %` : bytes(Number(value))}/>}/>
      <Line type="linear" dataKey={metric} stroke={`var(--color-${metric})`} strokeWidth={2} dot={{r: 2}} activeDot={{r: 4}} connectNulls={false} isAnimationActive={false}/>
    </LineChart>
  </ChartContainer>;
}
