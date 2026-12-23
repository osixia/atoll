import { RestartNotice } from '@/components/restart-update';
import { useState } from 'react';
import { Check, Plus, TriangleAlert } from 'lucide-react';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { allScreens, groupName, groupOf, compareGroups, hereSentences, holding, onThisScreen, openDescription, placeText, screenName, screenSentences } from '@/lib/environments';
import { inOrder } from '@/lib/home-order';
import { OpenButton } from '@/components/environment-controls';
import { EnvironmentMenu } from '@/components/environment-menu';
import { IsletText } from '@/components/environment-label';
import { ReleaseIcon } from '@/components/release';
import { accent } from '@/lib/colors';
import { cn } from '@/lib/utils';
import { IsletAlert, IsletRow, revealedIslet } from '@/components/islet-destinations';
import { MiniSection, MiniView } from '@/components/mini-view';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { Button, buttonVariants } from '@/components/ui/button';
import { addIsletInFullWindow, FirstIslet } from '@/components/add-islet-dialog';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// Compact window opened from the name of the environment in the Osixia Atoll bar
// (ARCHITECTURE.md 10.7): the environments, that of the screen checked, by
// group when there are several, in the order of home, the one on this
// screen framed in its colour. Each line says where the environment is
// under its name. As on home, its button says « Ouvrir » when it is not
// here and the state « Affiché ici » when it is. One of another group releases those in
// memory, as their group says; the view asks first
// only when that closes some, or the one it replaces, losing their unsaved
// work. The view then closes over it.
// The menu shared with home carries closing, pause and the other screen
// choices, including « Déplacer la barre ici » on several screens. Its action
// « Libérer cet écran » leaves it, pausing on its last screen, its screens kept
// for when it shows again; every screen may be empty, all the environments
// in the background, which the view then says at its top.
// What choosing a line does, its button on the right, as in the other lists
// of the interface: the line itself does nothing.
export function MiniEnvironments({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  // The question asked before an opening that loses work: here, or on every
  // screen (all).
  const [asked, setAsked] = useState<{e: EnvironmentStatus; all: boolean} | null>(null);
  const confirm = asked?.e ?? null;
  const current = state.environments.find(e => onThisScreen(state, e));
  const use = (e: EnvironmentStatus, all = false) => void run(() => all ? api().UseEnvironmentEverywhere(e.id) : api().UseEnvironmentHere(e.id), {free: true});
  const sentences = (e: EnvironmentStatus, all: boolean) => all ? screenSentences(state, e.id, allScreens(state, e)) : hereSentences(state, e.id);
  // A choice waits while an operation holds its environment, its own or one
  // of another group; those of one group run at once.
  const locked = (id: string) => busy || !!holding(state, id);
  const choose = (e: EnvironmentStatus, all = false) => sentences(e, all).lost ? setAsked({e, all}) : use(e, all);
  // The same saved order as home, for both groups and their environments;
  // newly added entries follow the saved ones, retired entries are ignored.
  const order = state.homeOrder ?? {archipelagos: [], environments: []};
  const groups = inOrder([...new Set(state.environments.map(e => groupOf(state, e.id)))].sort(compareGroups), order.archipelagos);
  const byID = new Map(state.environments.map(e => [e.id, e]));
  const environments = inOrder([...byID.keys()], order.environments).flatMap(id => byID.get(id) ?? []);
  // Named after its place among several screens, as the sentences name them:
  // « Écran de gauche », « Écran 4 »; alone, « Sur cet écran ».
  const mark = state.screens.length > 1 ? state.screens.find(s => s.output === state.output) : undefined;
  const title = mark ? screenName(state, mark).replace(/^l’é/, 'É') : 'Sur cet écran';
  // No arrows: the full window opens from « Osixia Atoll », in the middle of
  // the bar.
  return <MiniView title={title}>
    <RestartNotice state={state} busy={busy} run={run}/>
    {/* Before the first islet, the same invitation as home; adding opens
        the full window there with its dialog, too large for this view. */}
    {state.environments.length === 0 ? <FirstIslet state={state}
      action={<Button onClick={() => void addIsletInFullWindow()}><Plus/>Ajouter</Button>}/>
    : confirm ? <SettingsGroup>
      <SettingsRow className="flex-col items-stretch gap-3 py-3.5">
        <p className="flex items-center gap-2 font-medium"><TriangleAlert className="size-4 shrink-0 text-warning" aria-hidden="true"/>Ouvrir {confirm.name} ?</p>
        <div className="grid gap-1 text-sm text-muted-foreground">{sentences(confirm, !!asked?.all).texts.map(t => <p key={t}><IsletText text={t} islets={state.environments}/></p>)}</div>
        <div className="flex gap-2">
          <Button size="sm" style={accent(confirm.color)} aria-label={openDescription(confirm, state)} disabled={locked(confirm.id)} onClick={() => { setAsked(null); use(confirm, !!asked?.all); }}><ReleaseIcon release="none"/>Ouvrir</Button>
          <Button size="sm" variant="ghost" onClick={() => setAsked(null)}>Annuler</Button>
        </div>
      </SettingsRow>
    </SettingsGroup> : groups.map(group => <MiniSection key={group} title={groups.length > 1 ? groupName(state, group) : undefined}>
      <SettingsGroup aria-label={groupName(state, group)}>
        {environments.filter(e => groupOf(state, e.id) === group).map(e => {
          const here = e.id === current?.id;
          // The islet of this screen says so; the others are opened by their
          // button, shown under the pointer, as their menu.
          return <IsletRow key={e.id} islet={e} dim={e.state === 'absent'}
            description={<>
              <IsletAlert islet={e}/>
              <IsletText text={placeText(state, e)} islets={state.environments}/>
              {e.unplugged && !e.operation && <span className="block">Son écran a été débranché.</span>}
            </>}
            actions={e.state !== 'absent' && <>
              {here && <span className={cn(buttonVariants({variant: 'ghost', size: 'sm'}), 'pointer-events-none')}><Check style={{color: e.color}} aria-hidden="true"/>Affiché ici</span>}
              {!here && <OpenButton environment={e} state={state} busy={locked(e.id)} otherScreens={false} className={cn(e.operation !== 'opening' && revealedIslet)}
                opener={{open: () => choose(e), opening: e.operation === 'opening', elsewhere: []}}/>}
              <span className={cn('inline-flex', revealedIslet)}><EnvironmentMenu environment={e} state={state} busy={locked(e.id)} run={run} openEverywhere={() => choose(e, true)} startupItem={false}/></span>
            </>}/>;
        })}
      </SettingsGroup>
    </MiniSection>)}
  </MiniView>;
}
