import { useEffect, useState } from 'react';
import { Sun, SunDim } from 'lucide-react';
import { api, type State } from '@/bridge';
import { Label } from '@/components/ui/label';
import { Slider } from '@/components/ui/slider';

// Brightness of the built-in screen, between a dim and a bright sun, in its
// section of the page Écran and in the compact display view, whose rows say
// what it is; an external screen is set with its own buttons.
export function Brightness({state, busy, run}: {state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>}) {
  const {brightness} = state.display;
  // The slider moves freely; the brightness is applied when it is released.
  const [level, setLevel] = useState(brightness.level);
  useEffect(() => setLevel(brightness.level), [brightness.level]);
  return <>
    <SunDim aria-hidden="true" className="size-4 shrink-0 text-muted-foreground"/>
    <div className="min-w-0 flex-1">
      <Label id="brightness" className="sr-only">Luminosité de l’écran intégré</Label>
      <Slider valueText={value => `${value} pour cent`} aria-labelledby="brightness" min={1} max={100} step={1} value={[level]} disabled={busy}
        onValueChange={([value]) => setLevel(value)} onValueCommit={([value]) => void run(() => api().SetBrightness(value))}/>
    </div>
    <Sun aria-hidden="true" className="size-4 shrink-0 text-muted-foreground"/>
  </>;
}
