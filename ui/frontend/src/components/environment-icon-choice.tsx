import { useState } from 'react';
import { RotateCcw } from 'lucide-react';
import { api, type EnvironmentStatus } from '@/bridge';
import { defaultEnvironmentIcon, iconChoices } from '@/lib/environment-icons';
import { EnvironmentIcon } from '@/components/environment-label';
import { onColor } from '@/lib/colors';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from '@/components/ui/popover';
import { menuSurface } from '@/lib/surface';
import { cn } from '@/lib/utils';

// The icon beside the page title, on a square of its colour as on its home
// card, opens the choice directly.
export function EnvironmentIconChoice({environment, busy, locked, run}: {
  environment: EnvironmentStatus; busy: boolean; locked?: boolean; run(action: () => Promise<void>): Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const current = environment.icon || defaultEnvironmentIcon(environment.id);
  const choose = (icon: string) => void run(async () => {
    await api().SetEnvironmentIcon(environment.id, icon);
    setOpen(false);
  });
  const label = `Changer l’icône de ${environment.name}`;
  return <Popover open={open} onOpenChange={setOpen}>
    <Hint label={locked ? 'Icône fixée sur cet ordinateur' : 'Changer l’icône'}><PopoverTrigger asChild>
      <Button variant="ghost" className="size-11 rounded-xl p-0 hover:opacity-90 disabled:opacity-100" style={{backgroundColor: environment.color}} disabled={busy || locked} aria-label={label}>
        <EnvironmentIcon environment={{...environment, color: onColor(environment.color)}} className="size-5"/>
      </Button>
    </PopoverTrigger></Hint>
    <PopoverContent align="start" className={cn(menuSurface, 'grid w-fit gap-3')} aria-label={label}>
      <PopoverTitle>Choisir une icône</PopoverTitle>
      <div className="grid grid-cols-5 gap-2">
        {iconChoices.map(choice => <Button key={choice.id} variant="outline" size="icon" disabled={busy}
          aria-label={choice.name} aria-pressed={current === choice.id}
          style={current === choice.id ? {borderColor: environment.color, backgroundColor: `color-mix(in srgb, ${environment.color} 15%, transparent)`} : undefined}
          onClick={() => choose(choice.id)}>
          <EnvironmentIcon environment={{...environment, icon: choice.id}} className="size-5"/>
        </Button>)}
      </div>
      <Button variant="ghost" size="sm" disabled={busy} onClick={() => choose('')}><RotateCcw/>Icône d’origine</Button>
    </PopoverContent>
  </Popover>;
}
