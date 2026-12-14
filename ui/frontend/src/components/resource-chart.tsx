import { ChartContainer, ChartTooltip, ChartTooltipContent } from '@/components/ui/chart';
import { Line, LineChart, XAxis, YAxis } from 'recharts';
import type { Sample } from './environment-resources';
import { bytes, integer } from '@/lib/resource-values';

export default function ResourceChart({samples, metric}: {samples: Sample[]; metric: 'cpu' | 'memory'}) {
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
