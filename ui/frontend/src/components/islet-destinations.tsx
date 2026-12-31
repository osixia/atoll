import type { ReactNode } from 'react';
import { CircleAlert, TriangleAlert } from 'lucide-react';
import type { EnvironmentStatus, State } from '@/bridge';
import { EnvironmentIcon, IsletText } from '@/components/environment-label';
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from '@/components/ui/item';
import { SettingsGroup, SettingsLabel } from '@/components/settings-group';
import { accent, onColor } from '@/lib/colors';
import { canCohabit, groupName, groupOf, compareGroups, placeText } from '@/lib/environments';
import { inOrder } from '@/lib/home-order';
import { cn } from '@/lib/utils';

// The islets something can go to from source, the files of a send or the
// copied text: by archipelago, under its small title (none without
// archipelagos), archipelagos and islets in the order of the home page
// (homeOrder), in the rows of « Afficher » (IsletRow). The actions, on the
// right, are shown under the pointer (revealedIslet, given by the caller).
// An islet that may not be open beside the source is greyed, without
// action: opening it would close the source, and what it sends with it.
export function IsletDestinations({state, source, destinations, actions}: {
  state: State; source: Pick<EnvironmentStatus, 'id' | 'name'>; destinations: EnvironmentStatus[]; actions(e: EnvironmentStatus): ReactNode;
}) {
  const order = state.homeOrder ?? {archipelagos: [], environments: []};
  const groups = inOrder([...new Set(state.environments.map(e => groupOf(state, e.id)))].sort(compareGroups), order.archipelagos)
    .filter(group => destinations.some(e => groupOf(state, e.id) === group));
  const ids = inOrder(state.environments.map(e => e.id), order.environments);
  const sorted = [...destinations].sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id));
  const together = new Set(state.environments.map(e => groupOf(state, e.id))).size <= 1;
  return groups.map(group => <section key={group} className="grid gap-2" aria-label={together ? undefined : groupName(state, group)}>
    {!together && <SettingsLabel>{groupName(state, group)}</SettingsLabel>}
    <SettingsGroup>
      {sorted.filter(e => groupOf(state, e.id) === group).map(e => {
        const apart = !canCohabit(state, source.id, e.id);
        return <IsletRow key={e.id} islet={e} dim={apart}
          description={apart ? <IsletText text={`Ne peut pas être ouvert en même temps que ${source.name}`} islets={state.environments}/>
            : <><IsletAlert islet={e}/><IsletText text={placeText(state, e)} islets={state.environments}/></>}
          actions={!apart && actions(e)}/>;
      })}
    </SettingsGroup>
  </section>);
}

// A button of an islet row shown only under the pointer or the keyboard, its
// place kept so that the rows do not move; always on a touch screen, as
// joining a Wi-Fi network. They stay while the menu of the row is open, the
// pointer and the focus then in the menu, outside the row.
export const revealedIslet = 'opacity-0 transition-opacity group-hover/islet:opacity-100 group-focus-within/islet:opacity-100 group-has-[[aria-expanded=true]]/islet:opacity-100 focus-visible:opacity-100 data-[state=open]:opacity-100 [@media(hover:none)]:opacity-100';

// An islet in the rows of a settings group, as on its card of the home
// page: its icon in a square of its colour, its name, where it is, then its
// actions; the name and a line under it are as tall as the icon; dim greys an islet that cannot be chosen.
export function IsletRow({islet, description, actions, dim = false}: {
  islet: Pick<EnvironmentStatus, 'id' | 'name' | 'color' | 'icon'>; description?: ReactNode; actions?: ReactNode; dim?: boolean;
}) {
  return <Item variant="outline" size="sm" className={cn('group/islet flex-wrap', dim && 'opacity-60')} style={accent(islet.color)}>
    <ItemMedia className="size-10 translate-y-0! rounded-lg" style={{backgroundColor: islet.color}}><EnvironmentIcon environment={{...islet, color: onColor(islet.color)}}/></ItemMedia>
    <ItemContent className="min-h-10 min-w-0 justify-center gap-0">
      <ItemTitle className="max-w-full leading-5 wrap-anywhere">{islet.name}</ItemTitle>
      {description && <ItemDescription className="leading-5">{description}</ItemDescription>}
    </ItemContent>
    {actions && <ItemActions className="shrink-0 flex-wrap justify-end gap-1">{actions}</ItemActions>}
  </Item>;
}

// What goes wrong with an islet, said in colour under its name as on its
// card of the home page: it no longer opens, or it did not close.
export function IsletAlert({islet: e}: {islet: EnvironmentStatus}) {
  if (e.openFailed && e.backupable && !e.operation) return <span className="flex items-center gap-1.5 font-medium text-destructive"><CircleAlert className="size-3.5 shrink-0" aria-hidden="true"/>Ne s’ouvre plus</span>;
  if (e.stuck) return <span className="flex items-center gap-1.5 font-medium text-warning"><TriangleAlert className="size-3.5 shrink-0" aria-hidden="true"/>Ne s’est pas fermé</span>;
  return null;
}
