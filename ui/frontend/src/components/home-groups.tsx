import { useEffect, useState } from 'react';
import { ArrowDown, ArrowLeft, ArrowRight, ArrowUp, ArrowUpDown, GripVertical, Pencil, Plus, Waves } from 'lucide-react';
import { api, type State } from '@/bridge';
import { setBy } from '@/lib/organization';
import { compareGroups, groupName, groupOf, releaseOf, releases } from '@/lib/environments';
import { moved } from '@/lib/home-order';
import { ReleaseIcon } from '@/components/release';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { Dialog, DialogFooter, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/dialog';
import { Input } from '@/components/ui/input';
import { SettingsChoice, SettingsChoices } from '@/components/settings-group';
import { Select, SelectContent, SelectItem, SelectTrigger } from '@/components/ui/select';
import { DropdownMenuItem, DropdownMenuSeparator, DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger } from '@/components/ui/dropdown-menu';

type Run = (action: () => Promise<void>) => Promise<void>;
export const usedGroups = (state: State) => [...new Set(state.environments.map(e => groupOf(state, e.id)))];

const releaseChoices = {
  none: {name: 'Laisser ouvert', text: 'Continue de fonctionner.'},
  standby: {name: 'Mettre en pause', text: 'Libère une partie de la mémoire et garde votre travail pour reprendre là où vous en étiez.'},
  stop: {name: 'Arrêter', text: 'Ferme l’archipel pour mieux protéger ses données quand vous en utilisez un autre. Le travail non enregistré sera perdu.'},
};

const cohabitationIconTones = {
  none: 'text-emerald-600 dark:text-emerald-400',
  standby: 'text-sky-600 dark:text-sky-400',
  stop: 'text-red-600 dark:text-red-400',
};

export function CohabitationButton({group, state, busy, run}: {group: string; state: State; busy: boolean; run: Run}) {
  const release = releaseOf(state, group) === 'pause' ? 'standby' : releaseOf(state, group) as keyof typeof releaseChoices;
  // The choice waits for « Enregistrer »: it may close islets, and a click
  // aside changes nothing. Opened again, the window shows the saved choice.
  const [open, setOpen] = useState(false);
  const [chosen, setChosen] = useState(release);
  const show = (value: boolean) => { setOpen(value); if (value) setChosen(release); };
  const imposed = !!state.groupPolicies?.[group]?.cohabitationImposed;
  return <Dialog open={open} onOpenChange={show}>
    {/* Fixed with the archipelago by the policy: greyed, as the lock shows. */}
    <DialogTrigger asChild><Button variant="ghost" size="sm" disabled={busy || imposed}><ReleaseIcon release={release} className={cohabitationIconTones[release]}/>Cohabitation</Button></DialogTrigger>
    <DialogContent className="max-h-[85dvh] overflow-y-auto">
      <DialogHeader>
        <DialogTitle>Cohabitation de {groupName(state, group)}</DialogTitle>
        <DialogDescription>Quand vous ouvrez un autre archipel :</DialogDescription>
      </DialogHeader>
      {/* The three choices in rows: the icon and the name, the sentence below. */}
      <SettingsChoices value={chosen} disabled={busy || imposed} onValueChange={value => setChosen(value as typeof release)}>
        {releases.map(value => <SettingsChoice key={value} id={`cohabit-${group}-${value}`} value={value}
          title={<span className="flex items-center gap-2"><ReleaseIcon release={value} className={`size-4 ${cohabitationIconTones[value]}`}/>{releaseChoices[value].name}</span>}
          description={releaseChoices[value].text}/>)}
      </SettingsChoices>
      {imposed && <p className="text-sm text-muted-foreground">Cohabitation fixée {setBy(state)}</p>}
      <DialogFooter>
        <Button variant="ghost" onClick={() => setOpen(false)}>Annuler</Button>
        {!imposed && <Button disabled={busy || chosen === release} onClick={() => { setOpen(false); void run(() => api().SetGroupRelease(group, chosen)); }}>Enregistrer</Button>}
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// Moving a card without the mouse, from its menu: left or right in its
// archipelago, to another one, or to a new one. Membership is separate from
// ordering: an imposed display order does not prohibit choosing a group.
// Empty groups disappear from home automatically.
// The policy may fix its archipelago, or keep it out of one it fixes.
function moveChoices(state: State, id: string) {
  const group = groupOf(state, id);
  if (state.groupImposed?.includes(id)) return {targets: [] as string[], canCreate: false, fixed: true};
  // Those with islets, and those the policy gives, but not the ones it fixes.
  const known = [...new Set([...usedGroups(state), ...Object.keys(state.groupPolicies ?? {})])].sort(compareGroups);
  return {targets: known.filter(g => g !== group && !state.groupPolicies?.[g]?.fixed),
    canCreate: state.environments.filter(e => groupOf(state, e.id) === group).length > 1, fixed: false};
}

// Whether a card has somewhere to go, for its menu to offer « Déplacer ».
export function canMoveEnvironment(state: State, id: string, members: string[]) {
  const {targets, canCreate} = moveChoices(state, id);
  return targets.length > 0 || canCreate || members.length > 1;
}

export function EnvironmentMoveMenu({id, state, busy, run, members, reorder}: {id: string; state: State; busy: boolean; run: Run; members: string[]; reorder(members: string[]): void}) {
  const {targets, canCreate, fixed} = moveChoices(state, id);
  const index = members.indexOf(id);
  // In an archipelago fixed by the policy, its order with it.
  const imposed = fixed;
  if (!canMoveEnvironment(state, id, members)) return null;
  const step = (by: number) => {
    const next = index + by;
    if (!imposed && index >= 0 && next >= 0 && next < members.length) reorder(moved(members, index, next));
  };
  return <DropdownMenuSub>
    <DropdownMenuSubTrigger disabled={busy}><GripVertical/>Déplacer</DropdownMenuSubTrigger>
    <DropdownMenuSubContent>
      {members.length > 1 && <>
        <DropdownMenuItem disabled={imposed || index <= 0} onSelect={() => step(-1)}><ArrowLeft/>Déplacer à gauche</DropdownMenuItem>
        <DropdownMenuItem disabled={imposed || index < 0 || index >= members.length - 1} onSelect={() => step(1)}><ArrowRight/>Déplacer à droite</DropdownMenuItem>
          {(targets.length > 0 || canCreate) && <DropdownMenuSeparator/>}
      </>}
      {targets.map(g => <DropdownMenuItem key={g} onSelect={() => void run(() => api().SetEnvironmentGroup(id, g))}><Waves/>Déplacer vers {groupName(state, g)}</DropdownMenuItem>)}
      {canCreate && <DropdownMenuItem onSelect={() => void run(async () => { await api().CreateGroup('', [id]); })}><Plus/>Nouvel archipel</DropdownMenuItem>}
      {fixed && <p className="px-2 py-1.5 text-xs text-muted-foreground">Archipel fixé {setBy(state)}</p>}
    </DropdownMenuSubContent>
  </DropdownMenuSub>;
}

export function GroupOrderChoice({group, groups, state, busy, reorder}: {group: string; groups: string[]; state: State; busy: boolean; reorder(groups: string[]): void}) {
  const index = groups.indexOf(group);
  const imposed = state.homeOrderImposed?.groups;
  if (groups.length < 2) return null;
  // Fixed by the administrator: greyed, its usual icon.
  return <Select value="" disabled={busy || imposed} onValueChange={value => {
    const next = index + (value === 'up' ? -1 : 1);
    if (!imposed && index >= 0 && next >= 0 && next < groups.length) reorder(moved(groups, index, next));
  }}>
    <Hint label="Déplacer l’archipel">
      <SelectTrigger aria-label={`Déplacer l’archipel ${groupName(state, group)}`} className="size-8 shrink-0 justify-center border-0 bg-transparent p-0 shadow-none hover:bg-accent dark:bg-transparent dark:hover:bg-accent [&>svg:last-child]:hidden"><ArrowUpDown className="size-4"/></SelectTrigger>
    </Hint>
    <SelectContent>
      <SelectItem value="up" disabled={imposed || index <= 0}><span className="flex items-center gap-2"><ArrowUp className="size-4"/>Déplacer vers le haut</span></SelectItem>
      <SelectItem value="down" disabled={imposed || index < 0 || index >= groups.length - 1}><span className="flex items-center gap-2"><ArrowDown className="size-4"/>Déplacer vers le bas</span></SelectItem>
      {imposed && <p className="px-2 py-1.5 text-xs text-muted-foreground">Ordre fixé {setBy(state)}</p>}
    </SelectContent>
  </Select>;
}

export function GroupName({group, state, busy, run}: {group: string; state: State; busy: boolean; run: Run}) {
  const name = groupName(state, group);
  const [draft, setDraft] = useState(name);
  const [editing, setEditing] = useState(false);
  useEffect(() => setDraft(name), [name]);
  if (state.groupPolicies?.[group]?.nameImposed) return <span className="truncate text-base font-semibold">{name}</span>;
  // A title aligned on the cards, its pencil after it under the pointer or
  // to the keyboard; renaming, a field in its place, its text where the
  // title was: Enter or leaving it saves, Escape gives the name back.
  if (!editing) return <span className="flex min-w-0 items-center gap-1">
    <span className="truncate text-base font-semibold">{name}</span>
    <Hint label="Renommer">
      <Button variant="ghost" size="icon-xs" aria-label={`Renommer ${name}`} disabled={busy}
        className="text-muted-foreground opacity-0 transition-opacity group-hover/archipelago:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100"
        onClick={() => setEditing(true)}><Pencil/></Button>
    </Hint>
  </span>;
  const done = (save: boolean) => {
    setEditing(false);
    if (save && draft.trim() && draft.trim() !== name) void run(() => api().SetGroupName(group, draft.trim()));
    else setDraft(name);
  };
  return <Input autoFocus aria-label={`Nom de ${name}`} value={draft} maxLength={32} disabled={busy}
    className="-ml-2 h-8 max-w-64 px-2 text-base font-semibold"
    onChange={e => setDraft(e.target.value)} onBlur={() => done(true)}
    onKeyDown={e => { if (e.key === 'Enter') done(true); if (e.key === 'Escape') { e.preventDefault(); done(false); } }}/>;
}
