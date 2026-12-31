import { UserCog } from 'lucide-react';
import { ArchipelagoLock, PolicyRuleRow, FixLock, settingRules } from '@/components/admin-rules';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { lockedForAll } from '@/lib/organization';
import { useEffect, useState, type ReactNode } from 'react';
import { CircleAlert, Monitor, Play, Power, RotateCcw, TriangleAlert } from 'lucide-react';
import { api, type EnvironmentStatus, type HomeOrder, type Panel, type State } from '@/bridge';
import { groupName, groupOf, compareGroups, holding, isOpen, onThisScreen } from '@/lib/environments';
import { cn } from '@/lib/utils';
import { IsletTile } from '@/components/environment-label';
import { CloseEnvironmentDialog, OpenButton, useOpenEnvironment } from '@/components/environment-controls';
import { EnvironmentMenu } from '@/components/environment-menu';
import { Card, CardDescription, CardFooter, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { IsletWhere } from '@/components/islet-status';
import { BackupsDialog } from '@/components/backups-dialog';
import { useResetIslet } from '@/components/reset-islet-dialog';
import { DropdownMenuItem } from '@/components/ui/dropdown-menu';
import { AddIsletDialog, FirstIslet } from '@/components/add-islet-dialog';
import { HomeArrangement } from '@/components/home-arrangement';
import { canMoveEnvironment, CohabitationButton, EnvironmentMoveMenu, GroupName, GroupOrderChoice } from '@/components/home-groups';
import { inOrder } from '@/lib/home-order';
import { Spinner } from '@/components/ui/spinner';
import { IsletSea } from '@/components/islet';
import { IsletGlyph } from '@/components/islet-glyph';
import { CardDecor, cardHover, CardIcon, cardSurface, skyOf } from '@/components/card-decor';
import { RestartNotice } from '@/components/restart-update';
import { RequiredIslets } from '@/components/required-islets';
import { WithdrawnIslets } from '@/components/withdrawn-islets';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// The home page, « Mes îlots », for a person who knows nothing of VMs, is a
// launcher: one tile per environment, always in the same place whatever its
// state, with its icon and its colour, where it is in a sentence; a click
// shows it, its menu holds the rest (pause, closing, its page). Several
// groups have their own sections.
// Pausing and standby are left to the system,
// the devices waiting for a choice to the bar and to the page USB et
// Bluetooth. An operation under way, wherever it was asked from, shows in
// its tile; the controls it holds (holding) wait for its end, those of its
// group stay free.
export function HomePage({state, busy, run, navigate}: {state: State; busy: boolean; run: Run; navigate(panel: Panel): void}) {
  // Release the SVG trees while the window is hidden. Keep the tiles,
  // their dialogs and any pending arrangement mounted, but out of the
  // layout: hidden, the window lays the page out 0 wide, a letter a line,
  // and WebKitGTK kept the height of a row of the grid so laid out once the
  // window was shown again, one card twice as tall as it should be.
  const [hidden, setHidden] = useState(document.hidden);
  useEffect(() => {
    const changed = () => setHidden(document.hidden);
    document.addEventListener('visibilitychange', changed);
    changed();
    return () => document.removeEventListener('visibilitychange', changed);
  }, []);
  // An arrangement being saved shows at once; its status only when the save
  // lasts, so that the cards do not jump at each drop.
  const [pending, setPending] = useState<{order: HomeOrder; environmentGroups?: State['environmentGroups']} | null>(null);
  const saving = useLasting(!!pending);
  const pendingOrder = pending?.order;
  if (pending?.environmentGroups) state = {...state, environmentGroups: pending.environmentGroups};
  const order = pendingOrder ?? state.homeOrder ?? {archipelagos: [], environments: []};
  const groups = inOrder([...new Set(state.environments.map(e => groupOf(state, e.id)))].sort(compareGroups), order.archipelagos);
  const ids = inOrder(state.environments.map(e => e.id), order.environments);
  const saveOrder = (next: HomeOrder) => {
    setPending({order: next});
    void run(() => api().SetHomeOrder(next)).finally(() => setPending(null));
  };
  const reorderEnvironments = (group: string, members: string[]) => {
    let index = 0;
    saveOrder({archipelagos: groups, environments: ids.map(id => groupOf(state, id) === group ? members[index++] : id)});
  };
  const arranging = busy || !!pendingOrder || state.environments.some(e => !!e.operation);
  if (state.environments.length === 0 && !state.requiredIslets?.length) return state.withdrawnIslets?.length
    ? <div className={cn('grid content-start gap-6', hidden && 'hidden')}><WithdrawnIslets state={state} busy={busy} run={run}/><FirstIslet state={state}/></div>
    : <FirstIslet state={state}/>;
  // The card « Ajouter un îlot » ends each archipelago, but not one the
  // policy fixes, where nothing goes; what the administrator forbids is not
  // shown (Administration, below). With no archipelago to hold it, it is alone.
  const addable = state.isletChangesRefused ? [] : groups.filter(group => !state.groupPolicies?.[group]?.fixed);
  const addAlone = !state.isletChangesRefused && !addable.length;
  return <div className={cn('grid content-start gap-6', hidden && 'hidden')}>
    <RestartNotice state={state} busy={busy} run={run}/>
    <WithdrawnIslets state={state} busy={busy} run={run}/>
    <RequiredIslets state={state} navigate={navigate}/>
    {saving && <span role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner className="size-3.5"/>Enregistrement…</span>}
    <HomeArrangement state={state} groups={groups} ids={ids} busy={arranging}
      reorderGroups={next => saveOrder({archipelagos: next, environments: ids})} reorderEnvironments={reorderEnvironments}
      moveEnvironment={(id, group, members) => {
        const environments = groups.flatMap(g => g === group ? members : ids.filter(other => other !== id && groupOf(state, other) === g));
        setPending({order: {archipelagos: groups, environments}, environmentGroups: {...state.environmentGroups, [id]: group}});
        void run(async () => {
          await api().SetEnvironmentGroup(id, group);
          const current = await api().Snapshot();
          await api().SetHomeOrder({archipelagos: current.homeOrder.archipelagos, environments});
        }).finally(() => setPending(null));
      }}
      createGroup={id => void run(async () => { await api().CreateGroup('', [id]); })}
      header={(group, handle) => <div className="group/archipelago flex flex-wrap items-center justify-between gap-2">
        <div className="relative flex min-w-0 items-center gap-1">{handle}<ArchipelagoLock state={state} group={group} busy={arranging} run={run}/><GroupName group={group} state={state} busy={arranging} run={run}/></div>
        <div className="ml-auto flex shrink-0 items-center gap-1">
          <CohabitationButton group={group} state={state} busy={arranging} run={run}/>
          <GroupOrderChoice group={group} groups={groups} state={state} busy={arranging} reorder={next => saveOrder({archipelagos: next, environments: ids})}/>
        </div>
      </div>}
      add={group => addable.includes(group) && <AddIsletCard state={state} group={group} archipelago={groups.length > 1 ? groupName(state, group) : undefined}/>}
      tile={(id, dragHandle) => <EnvironmentTile environment={state.environments.find(e => e.id === id)!} state={state}
        busy={busy || !!holding(state, id)} arranging={arranging} run={run} navigate={navigate} dragHandle={dragHandle}
        phase={hidden ? undefined : ids.indexOf(id) / ids.length} members={ids.filter(other => groupOf(state, other) === groupOf(state, id))}
        reorder={members => reorderEnvironments(groupOf(state, id), members)}/>}/>
    {addAlone && <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3"><AddIsletCard state={state}/></div>}
    <HomeAdministration state={state} busy={busy} run={run}/>
  </div>;
}

// An environment, as a tile of « Cet ordinateur »: its name, where it is in a
// sentence, and its menu at the top right, which leads to its page. Behind,
// its islet, its icon then on its colour before its name (Atoll), or its icon
// alone, large, in its colour (Sober); open, a line of its colour around it, dashed while it opens or rests in pause. Only its
// buttons and its menu act, never the card itself. When it needs an answer, the card asks it, at the bottom: one that did not close, opened
// to answer the window waiting in it, or forced; one that no longer opens,
// back to a backup, opened anyway or reset from its menu.
function EnvironmentTile({environment: e, state, busy, arranging, run, navigate, dragHandle, phase, members, reorder}: {environment: EnvironmentStatus; state: State; busy: boolean; arranging: boolean; run: Run; navigate(panel: Panel): void; dragHandle: ReactNode; phase?: number; members: string[]; reorder(members: string[]): void}) {
  const opener = useOpenEnvironment(e, state, run);
  const {opening} = opener;
  const reset = useResetIslet({environment: e, state, busy, run});
  const [forcing, setForcing] = useState(false);
  const available = e.state !== 'absent';
  const paused = e.state === 'paused' || e.state === 'saved';
  const dashed = opening || paused;
  const outlined = !dashed && isOpen(e);
  const stuck = e.stuck;
  const failed = e.openFailed && e.backupable && !e.operation && !opening;
  const showStatus = opening || !!e.operation || e.stuck || e.unplugged || e.state !== 'off';
  const answer = failed || stuck;
  const sober = state.homeCards === 'sober';
  const move = canMoveEnvironment(state, e.id, members);
  const menu = (extra?: ReactNode) => <EnvironmentMenu environment={e} state={state} busy={busy || opening} run={run} openEverywhere={opener.openEverywhere} settings={() => navigate(e.id as Panel)}>
    {extra}
    {move && <EnvironmentMoveMenu id={e.id} state={state} busy={arranging} run={run} members={members} reorder={reorder}/>}
  </EnvironmentMenu>;
  // Always a border, transparent when there is nothing to say, so that the
  // card keeps its size from one state to the other; as tall as the tiles of
  // « Cet ordinateur » (tileGrid).
  const here = onThisScreen(state, e);
  return <Card className={cn('relative isolate min-h-39 gap-3 overflow-hidden rounded-3xl border-[1.5px] pt-5 pb-4 shadow-none', cardHover, dashed && 'border-dashed', !available && 'opacity-60')}
    style={cardSurface(state.homeCards, e.color, outlined || dashed)}>
    {dragHandle}
    {/* Behind, Atoll: its islet under its sky; its phase, its place among
        the cards, spreads the visitors so that the cards take turns. */}
    {phase !== undefined && !answer && <CardDecor look={state.homeCards} color={e.color} phase={phase} sky={skyOf(e, opening)} still={state.wavesSaving}/>}
    {sober && <CardIcon environment={e} faint={!!answer}/>}
    {/* Its head in flex boxes, not grids (CardHeader is one): hidden, the
        window lays the page out 0 wide, a word a line, and WebKitGTK kept
        the height of the grid once it was wide again, pushing the buttons
        down. */}
    <div data-slot="card-header" className="relative z-10 flex flex-col gap-2 px-5">
      <div className="flex min-w-0 items-start gap-3">
        {/* The name and the state are as tall as the icon together; without
            state, the name is at its middle. */}
        {!sober && <IsletTile environment={e}/>}
        <div className={cn('flex min-w-0 flex-col', !sober && 'min-h-11 justify-center', !sober && !failed && 'pr-10')}>
          <CardTitle className="min-w-0 text-lg leading-6 font-semibold tracking-tight wrap-anywhere">{e.name}</CardTitle>
          <CardDescription className="leading-5 text-balance empty:hidden">
            {failed ? <>
              <span className="flex items-center gap-1.5 font-medium text-destructive"><CircleAlert className="size-3.5"/>Ne s’ouvre plus</span>
            </> : stuck ? <>
              <span className="flex items-center gap-1.5 font-medium text-warning"><TriangleAlert className="size-3.5"/>Ne s’est pas fermé</span>
              {!e.operation && <span className="block">Une fenêtre attend peut-être votre réponse.</span>}
            </> : showStatus && <IsletWhere state={state} environment={e} opening={opening}/>}
          </CardDescription>
        </div>
        {available && !failed && <div className="-mt-1 -mr-2 ml-auto shrink-0">{menu()}</div>}
      </div>
    </div>
    {/* The main action and the menu stay together; their icons stay neutral,
        but « Mettre en pause » keeps the colour of the islet, as on its page. */}
    {available && answer && <CardFooter className="relative z-10 mt-auto flex-wrap gap-1.5 px-5 [--environment:currentColor]">
      {failed ? <>
        <BackupsDialog state={state} busy={busy} run={run} environment={e.id} triggerVariant="default" triggerLabel="Restaurer une sauvegarde…"/>
        {menu(<>
          <DropdownMenuItem onSelect={() => opener.open()}><Play/>Ouvrir quand même</DropdownMenuItem>
          {!state.resetRefused?.includes(e.id) && <DropdownMenuItem variant="destructive" disabled={reset.disabled} onSelect={reset.request}><RotateCcw/>Réinitialiser…</DropdownMenuItem>}
        </>)}
      </> : stuck ? <>
        {/* While its close waits on, the host refuses to open it. */}
        {!e.operation && <OpenButton opener={{...opener, dialog: undefined}} environment={e} state={state} busy={busy} otherScreens={false} label="Ouvrir"/>}
        <Button size="sm" variant="outline" onClick={() => setForcing(true)}><Power/>Forcer la fermeture</Button>
      </> : null}
    </CardFooter>}
    {/* As in « Afficher », but always visible: the islet of this screen,
        behind the window, comes back by closing it; the others have their button (« Ouvrir », « Déplacer ici », « Étendre ici »); other
        screens stay in the menu. */}
    {available && !answer && <CardFooter className="relative z-10 mt-auto gap-1.5 px-5">
      {here
        ? <Button size="sm" aria-label={`Afficher ${e.name}`} onClick={() => void run(() => api().Close(), {free: true})}><Monitor/>Afficher</Button>
        : <OpenButton opener={opener} environment={e} state={state} busy={busy} otherScreens={false}/>}
    </CardFooter>}
    {opener.dialog}
    {reset.dialog}
    <CloseEnvironmentDialog environment={e} state={state} open={forcing} onOpenChange={setForcing} busy={busy} run={run}/>
  </Card>;
}

// The last card of an archipelago, which adds an islet to it: as tall as those
// of the islets (EnvironmentTile) and on their light and their sea, in the
// violet of Osixia Atoll, but fainter, so that it is not taken for one; no
// line around it: dashed, it says opening or in pause, plain, open. The palm of Osixia, « + » when sober, and its words on
// one line; the whole card is its button. archipelago names it, for a screen
// reader, when there are several.
function AddIsletCard({state, group, archipelago}: {state: State; group?: string; archipelago?: string}) {
  const sober = state.homeCards === 'sober';
  return <AddIsletDialog state={state} group={group} trigger={<Button variant="ghost" data-icon-motion="palm" aria-label={archipelago ? `Ajouter un îlot dans ${archipelago}` : undefined}
    className={cn('relative isolate h-full min-h-39 w-full gap-3 overflow-hidden rounded-3xl border-[1.5px] text-base hover:bg-transparent hover:text-foreground dark:hover:bg-transparent', cardHover)}
    style={{borderColor: 'var(--tile-edge, transparent)', backgroundColor: 'color-mix(in oklab, var(--foreground) 2%, transparent)', backgroundOrigin: 'border-box',
      backgroundImage: sober ? 'none' : 'var(--tile-glow, radial-gradient(ellipse 13rem 9rem at 90% 100%, color-mix(in oklab, var(--primary) 18%, transparent), transparent))'}}>
    {!sober && <IsletSea color="var(--primary)"/>}
    <span aria-hidden="true" className="relative z-10 [&>svg]:size-7.5!"><IsletGlyph state={state} sober="add" gradient/></span>
    <span className="relative z-10">Ajouter un îlot</span>
  </Button>}/>;
}

// Whether a state has lasted half a second.
function useLasting(on: boolean) {
  const [lasting, setLasting] = useState(false);
  useEffect(() => {
    if (!on) { setLasting(false); return; }
    const timer = setTimeout(() => setLasting(true), 500);
    return () => clearTimeout(timer);
  }, [on]);
  return lasting;
}

// Secure Boot for every Linux islet of the person (ARCHITECTURE.md 11.1,
// « Démarrage vérifié des îlots Linux »): on, imposed; off, each islet's
// own setting again.
function IsletSecureBootRule({state, busy, run}: {state: State; busy: boolean; run: (action: () => Promise<void>) => Promise<void>}) {
  const locked = lockedForAll(state, 'isletSecureBoot');
  return <SettingsRow whole htmlFor="islet-secure-boot-required" title="Démarrage vérifié pour tous les îlots Linux"
    description={`Chacun ne démarre alors que des systèmes signés par leur éditeur ; un autre système ne démarre plus. Sinon, chaque îlot a son propre réglage.${locked ? ' Réglé par votre organisation.' : ''}`}>
    <Switch id="islet-secure-boot-required" checked={!!state.isletSecureBootRequired} disabled={busy || locked} onCheckedChange={on => void run(() => api().SetPolicyRule('isletSecureBoot', !on))}/>
  </SettingsRow>;
}

// In the administrator mode, under the islets: what has no button of its own.
function HomeAdministration({state, busy, run}: {state: State; busy: boolean; run: (action: () => Promise<void>) => Promise<void>}) {
  if (!settingRules(state)) return null;
  const graphicsLocked = lockedForAll(state, 'isletGraphics3d');
  const imposed = !!state.homeOrderImposed?.groups;
  return <SettingsSection icon={<UserCog/>} title="Administration">
    {/* Forbidden, « Ajouter » is no longer shown, nor « Retirer » on an islet. */}
    <PolicyRuleRow row={{rule: 'isletChanges', title: 'Autoriser à ajouter et retirer des îlots', description: 'Sinon, « Ajouter » disparaît de l’accueil.', forbidden: !!state.isletChangesRefused}} busy={busy} run={run} locked={lockedForAll(state, 'isletChanges')}/>
    <IsletSecureBootRule state={state} busy={busy} run={run}/>
    <SettingsRow title="Accélération 3D des îlots Linux" htmlFor="islet-graphics-3d"
      description={`Le réglage s’applique après fermeture et réouverture. Si la 3D est interdite pour un îlot, elle le reste.${graphicsLocked ? ' Réglage fixé par votre organisation.' : ''}`}>
      <Select value={state.isletGraphics3d || 'choice'} disabled={busy || graphicsLocked} onValueChange={choice => void run(() => api().SetIsletGraphics3D(choice))}>
        <SelectTrigger id="islet-graphics-3d" className="w-56"><SelectValue/></SelectTrigger>
        <SelectContent>
          <SelectItem value="choice">Au choix par îlot</SelectItem>
          <SelectItem value="on">Activée pour tous</SelectItem>
          <SelectItem value="off">Désactivée pour tous</SelectItem>
        </SelectContent>
      </Select>
    </SettingsRow>
    <PolicyRuleRow row={{rule: 'isletCopies', title: 'Autoriser les copies d’îlots', description: 'Sinon, « Faire une copie » disparaît du menu de chaque îlot.', forbidden: !!state.isletCopiesRefused}} busy={busy} run={run} locked={lockedForAll(state, 'isletCopies')}/>
    <PolicyRuleRow row={{rule: 'isletResets', title: 'Autoriser à réinitialiser les îlots', description: 'Sinon, « Réinitialiser… » disparaît du menu de chaque îlot.', forbidden: !!state.isletResetsRefused}} busy={busy} run={run} locked={lockedForAll(state, 'isletResets')}/>
    <PolicyRuleRow row={{rule: 'isletRemovals', title: 'Autoriser à retirer les îlots', description: 'Sinon, « Retirer cet îlot… » disparaît du menu de chaque îlot.', forbidden: !!state.isletRemovalsRefused}} busy={busy} run={run} locked={lockedForAll(state, 'isletRemovals')}/>
    <SettingsRow title="Ordre des archipels" description="Leur ordre entre eux à l’accueil, tel qu’il est maintenant.">
      <FixLock state={state} setting="homeOrder" what="l’ordre des archipels" imposed={imposed} busy={busy} run={run}/>
    </SettingsRow>
  </SettingsSection>;
}
