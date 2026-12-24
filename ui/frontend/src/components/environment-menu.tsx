import { Children, Fragment, useState, type ReactNode } from 'react';
import { ChevronsLeftRight, Ellipsis, Monitor, MonitorUp, MonitorX, Pause, Power, Star, StarOff } from 'lucide-react';
import { api, type EnvironmentStatus, type Panel, type State } from '@/bridge';
import { everywhereAction, isOpen, onThisScreen } from '@/lib/environments';
import { accent } from '@/lib/colors';
import { CloseEnvironmentDialog, leaveEnvironmentScreen } from '@/components/environment-controls';
import { settingRules } from '@/components/admin-rules';
import { Button } from '@/components/ui/button';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { IsletGlyph } from '@/components/islet-glyph';
import { menuSurface, menuRows } from '@/lib/surface';
import { cn } from '@/lib/utils';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// The same secondary actions on home, on the page of an islet and in the
// compact selector, « ici » the screen of the window. Opening
// everywhere is supplied by each view so its loss-of-work question stays.
export function EnvironmentMenu({environment: e, state, busy, run, openEverywhere, pauseItem = true, settings, startupItem = true, children}: {environment: EnvironmentStatus; state: State; busy: boolean; run: Run; openEverywhere: () => void; pauseItem?: boolean; settings?: (() => void) | false; startupItem?: boolean; children?: ReactNode}) {
  const extra = Children.toArray(children).length > 0;
  const [stopping, setStopping] = useState(false);
  const open = isOpen(e);
  const force = e.stuck;
  // Held by the close it does not follow, only forcing it is left to do.
  const forceOnly = force && busy;
  const here = onThisScreen(state, e);
  const chosen = state.environmentScreens[e.id] ?? [];
  const several = !!state.output && chosen.length > 1;
  const everywhere = everywhereAction(state, e);
  const bar = here && several && chosen[0] !== state.output;
  // Here alone: from several screens, or moved from another screen, where
  // « Étendre ici » would add this one; the islet of this screen stays
  // behind it, nothing closes (useEnvironmentHereOnly).
  const only = !!state.output && (here ? several : e.shown);
  const leave = here && several;
  // Not when the caller shows « Mettre en pause » as its main button.
  const pause = pauseItem && e.shown;
  const closeItem = () => <DropdownMenuItem variant={force ? 'destructive' : 'default'} disabled={!force && e.operation === 'closing'} onSelect={() => setStopping(true)}><Power/>{force ? 'Forcer la fermeture' : 'Fermer'}</DropdownMenuItem>;
  const displayActions = !!(everywhere || bar || only || leave);
  // Imposed by the computer, nothing to choose; not where a screen chooses
  // what it shows (the compact view of a screen, startupItem false).
  const startup = startupItem && !state.policyImposed?.defaultIslet;
  const groups = forceOnly && open ? [closeItem()] : [
    displayActions && <>
      {everywhere && <DropdownMenuItem onSelect={openEverywhere}><ChevronsLeftRight/>{everywhere}</DropdownMenuItem>}
      {bar && <DropdownMenuItem onSelect={() => makePrimary()}><MonitorUp/>Déplacer la barre ici</DropdownMenuItem>}
      {only && <DropdownMenuItem onSelect={() => void run(() => here ? api().SetEnvironmentScreens(e.id, [state.output]) : api().UseEnvironmentHereOnly(e.id), {free: true})}><Monitor/>Afficher ici seulement</DropdownMenuItem>}
      {leave && <DropdownMenuItem onSelect={() => leaveEnvironmentScreen(e, state, run)}><MonitorX/>Libérer cet écran</DropdownMenuItem>}
    </>,
    (settings !== false || startup) && <>
      {settings !== false && <DropdownMenuItem onSelect={() => settings ? settings() : void api().Expand(e.id as Panel).catch(() => {})}><IsletGlyph state={state} sober="details"/>Détails de l’îlot</DropdownMenuItem>}
      {startup && <StartupItem environment={e} state={state} run={run}/>}
    </>,
    (pause || open) && <>
      {pause && <DropdownMenuItem onSelect={() => void run(() => api().ControlEnvironment(e.id, 'pause'), {free: true})}><Pause/>Mettre en pause</DropdownMenuItem>}
      {open && closeItem()}
    </>,
    extra && children,
  ].filter(Boolean);
  if (groups.length === 0) return null;
  const makePrimary = () => void run(() => api().SetEnvironmentScreens(e.id,
    [state.output, ...state.screens.map(s => s.output).filter(output => output !== state.output && chosen.includes(output))]));
  return <>
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon-sm" className="[--environment:currentColor]" aria-label={`Autres actions pour ${e.name}`} disabled={busy && !force}><Ellipsis/></Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" style={accent(e.color)} className={cn(menuSurface, menuRows, '[&_[data-slot=dropdown-menu-item]:not([data-variant=destructive])_svg]:text-(--environment)')}>
        {/* By theme, a separator between them: its screens; its page,
            going there rather than acting on it (the full window opens on it
            from a compact view, Expand; the home page goes there itself,
            settings; none on its own page, false), and whether it opens at
            the start, a choice about the islet; pausing and closing, what
            stops; what the view adds, going back on an islet that no longer
            opens, copying, resetting or removing it, moving its card on
            home, last. */}
        {groups.map((group, index) => <Fragment key={index}>{index > 0 && <DropdownMenuSeparator/>}{group}</Fragment>)}
      </DropdownMenuContent>
    </DropdownMenu>
    <CloseEnvironmentDialog environment={e} state={state} open={stopping} onOpenChange={setStopping} busy={busy} run={run}/>
  </>;
}

// Whether the islet opens at the start, in every menu of an islet, beside
// its details: a choice about the islet, not what it does now. One at a
// time, choosing another replaces it; in the administrator mode, the
// default of the computer. Imposed, nothing to do, so the menu shows no action
// at all (a greyed « Ne plus ouvrir » read oddly): the star beside its name on home
// says it, fixed, in its tooltip; its lock is in the advanced settings, Ordinateur.
function StartupItem({environment: e, state, run}: {environment: EnvironmentStatus; state: State; run: Run}) {
  const chosen = state.defaultIslet === e.id;
  const set = () => void run(() => (settingRules(state) ? api().SetPolicyDefaultIslet : api().SetDefaultIslet)(chosen ? '' : e.id));
  return <DropdownMenuItem onSelect={set}>
    {chosen ? <StarOff/> : <Star/>}
    {chosen ? 'Ne plus ouvrir au démarrage' : 'Ouvrir au démarrage'}
  </DropdownMenuItem>;
}
