import { useState } from 'react';
import { RotateCcw } from 'lucide-react';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { defaultEnvironmentIcon, iconChoices } from '@/lib/environment-icons';
import { EnvironmentIcon } from '@/components/environment-label';
import { onColor, palette } from '@/lib/colors';
import { setBy } from '@/lib/organization';
import { IsletFixLock, settingRules } from '@/components/admin-rules';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from '@/components/ui/popover';
import { menuSurface } from '@/lib/surface';
import { cn } from '@/lib/utils';

// The icon beside the page title, on a square of its colour as on its home
// card, opens the choice of both. It stays open from one choice to the next,
// the icon and the page showing each at once. One imposed says by whom; both
// imposed, nothing opens, but for the administrator, whose lock is inside.
export function EnvironmentIconChoice({environment, state, busy, run}: {
  environment: EnvironmentStatus; state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const {id, name, color} = environment;
  const current = environment.icon || defaultEnvironmentIcon(id);
  const iconLocked = !!state.appearanceImposed?.icons.includes(id), colorLocked = !!state.appearanceImposed?.colors.includes(id);
  const locked = iconLocked && colorLocked && !settingRules(state);
  const setIcon = (icon: string) => void run(() => api().SetEnvironmentIcon(id, icon));
  const setColor = (next: string) => void run(() => api().SetEnvironmentColor(id, next));
  const label = `Changer l’icône et la couleur de ${name}`;
  return <Popover open={open} onOpenChange={setOpen}>
    <Hint label={locked ? `Icône et couleur fixées ${setBy(state, 'islets')}` : 'Changer l’icône et la couleur'}><PopoverTrigger asChild>
      <Button variant="ghost" className="size-11 rounded-xl p-0 hover:opacity-90 disabled:opacity-100" style={{backgroundColor: color}} disabled={busy || locked} aria-label={label}>
        <EnvironmentIcon environment={{...environment, color: onColor(color)}} className="size-5"/>
      </Button>
    </PopoverTrigger></Hint>
    <PopoverContent align="start" className={cn(menuSurface, 'grid w-fit gap-5')} aria-label={label}>
      <section className="grid gap-3">
        <div className="flex min-h-8 items-center justify-between gap-2">
          <PopoverTitle>Icône</PopoverTitle>
          {!iconLocked && <Hint label="Icône d’origine"><Button variant="ghost" size="icon-sm" aria-label="Icône d’origine" disabled={busy} onClick={() => setIcon('')}><RotateCcw/></Button></Hint>}
        </div>
        {iconLocked ? <p className="text-sm text-muted-foreground">Fixée {setBy(state, 'islets')}.</p> : <div className="grid grid-cols-5 gap-2">
          {iconChoices.map(choice => <Button key={choice.id} variant="outline" size="icon" disabled={busy}
            aria-label={choice.name} aria-pressed={current === choice.id}
            style={current === choice.id ? {borderColor: color, backgroundColor: `color-mix(in srgb, ${color} 15%, transparent)`} : undefined}
            onClick={() => setIcon(choice.id)}>
            <EnvironmentIcon environment={{...environment, icon: choice.id}} className="size-5"/>
          </Button>)}
        </div>}
      </section>
      <section className="grid gap-3">
        <div className="flex min-h-8 items-center justify-between gap-2">
          <PopoverTitle>Couleur</PopoverTitle>
          <div className="flex items-center gap-1">
            <IsletFixLock state={state} id={id} setting="color" what="sa couleur" busy={busy} run={run}/>
            {!colorLocked && <>
              <Hint label="Autre couleur"><Input id={`${id}-color`} type="color" aria-label="Autre couleur" className="h-8 w-10 p-1" value={color || '#000000'} disabled={busy} onChange={event => setColor(event.target.value)}/></Hint>
              <Hint label="Couleur d’origine"><Button variant="ghost" size="icon-sm" aria-label="Couleur d’origine" disabled={busy} onClick={() => setColor('')}><RotateCcw/></Button></Hint>
            </>}
          </div>
        </div>
        {/* One colour among a few: arrows go from one to the next; choosing
            the current one again keeps it. */}
        {colorLocked ? <p className="text-sm text-muted-foreground">Fixée {setBy(state, 'islets')}.</p>
          : <ToggleGroup type="single" className="grid w-fit grid-cols-6 gap-2.5" aria-label="Couleur" value={color} disabled={busy} onValueChange={c => c && setColor(c)}>
            {palette.map(c => <ToggleGroupItem key={c} value={c} aria-label={`Couleur ${c}`} className="h-7 w-7 min-w-7 rounded-full! border-2 border-transparent px-0 disabled:opacity-50 data-[state=on]:border-foreground"
              style={{backgroundColor: c}}/>)}
          </ToggleGroup>}
      </section>
    </PopoverContent>
  </Popover>;
}
