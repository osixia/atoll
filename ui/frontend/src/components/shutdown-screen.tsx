import { TriangleAlert } from 'lucide-react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { api, type State } from '@/bridge';
import { listWords } from '@/lib/environments';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import { useChangeFade } from '@/components/code-kind-choice';
import { Actions, StartDisc, StartFrame, StartTitle, startOrganization, useScreenMotion, type Organization } from '@/components/vault-page';

type Run = (action: () => Promise<void>) => Promise<void>;
export type LeavingHow = 'off' | 'restart' | 'session' | 'erase';

// A step of the shutdown: the islets closing, one that does not close, the
// end.
export type ShutdownStep =
  | {kind: 'closing'; names: string[]}
  | {kind: 'stuck'; names: string[]}
  | {kind: 'failed'; message: string}
  | {kind: 'ending'};

// The title, from the choice to the end: what is under way.
const endings: Record<LeavingHow, string> = {off: 'Extinction', restart: 'Redémarrage', session: 'Fermeture de la session', erase: 'Effacement de cet ordinateur'};
// The waiting said again as it lasts, before an islet is said stuck
// (stuckAfter, 30 s in osixia-atoll-ui): when each line comes, from the start of
// the step.
const waitingAfter = [8_000, 18_000];

// The line under the title while islets close, or at the end, by how long
// the step has lasted (0, 1 or 2).
function waitingWords(names: string[], stage: number): string {
  if (!names.length) return ['Un instant…', 'Encore un instant…', 'Merci de votre patience…'][stage];
  const many = names.length > 1, who = listWords(names);
  return [
    `Fermeture de ${who}…`,
    `${who} ${many ? 'terminent' : 'termine'} ce qui était en cours…`,
    `${who} ${many ? 'ont' : 'a'} besoin d’un peu plus de temps…`,
  ][stage];
}

// How long the step has lasted, in stages of waitingAfter: one timer at a
// time, none after the last.
function useWaitingStage(kind: ShutdownStep['kind']): number {
  const [stage, setStage] = useState(0);
  useEffect(() => { setStage(0); }, [kind]);
  useEffect(() => {
    if (kind === 'failed' || stage >= waitingAfter.length) return;
    const t = setTimeout(() => setStage(stage + 1), waitingAfter[stage] - (stage ? waitingAfter[stage - 1] : 0));
    return () => clearTimeout(t);
  }, [stage, kind]);
  return stage;
}

const forcing: Record<LeavingHow, string> = {off: 'Forcer et éteindre', restart: 'Forcer et redémarrer', session: 'Forcer et fermer la session', erase: ''};

// The screen of the shutdown (ARCHITECTURE.md 11.1.2), over everything,
// the locked screen too, from the choice of the person to the end, in the
// frame of the start and of the locked screen (StartFrame): its step, said
// in words, and what can still be done there: an islet that does not
// close, forcing it or going back to it; otherwise nothing but waiting.
// framed: its veil, the whole screen, as in the preview (make preview); in
// the interface, inside its window, with the same lights and waves. Drawn from its props
// alone.
export function ShutdownScreen({step, how, person, organization = null, framed = false, busy = false, onCancel, onForce}: {step: ShutdownStep; how: LeavingHow; person?: string; organization?: Organization | null; framed?: boolean; busy?: boolean; onCancel?(): void; onForce?(): void}) {
  const own = useRef<HTMLDivElement>(null);
  useEffect(() => { own.current?.focus(); }, []);
  const stage = useWaitingStage(step.kind);
  // From one step to the next, the same frame, its lights and waves going
  // on: only the content of the pane moves, as between the screens of the
  // start.
  const screen = useScreenMotion(step.kind, [], true);
  // In the disc above the title, what happens: turning while it
  // takes time (AGENTS.md), the warning of an islet that does not close.
  let icon: ReactNode = <Spinner className="size-10"/>, heading: string, text: string, force: ReactNode = null;
  if (step.kind === 'failed') {
    icon = <TriangleAlert className="size-10"/>;
    heading = how === 'restart' ? 'Redémarrage impossible' : 'Extinction impossible';
    text = step.message;
  } else if (step.kind === 'closing') {
    // The end as the title from the start, what closes said by its name.
    heading = endings[how];
    text = waitingWords(step.names, stage);
  } else if (step.kind === 'stuck') {
    icon = <TriangleAlert className="size-10"/>;
    heading = `${listWords(step.names)} ${step.names.length > 1 ? 'ne se ferment pas' : 'ne se ferme pas'}`;
    text = 'Une fenêtre y attend peut-être votre réponse. Annulez pour y retourner, ou forcez : ce qui n’est pas enregistré sera perdu.';
    force = onForce && <Button variant="destructive" size="lg" className="px-8" disabled={busy} onClick={onForce}>{forcing[how]}</Button>;
  } else {
    heading = endings[how];
    text = how === 'erase' ? 'L’écran va devenir noir, puis l’effacement commencera. N’éteignez pas cet ordinateur.' : waitingWords([], stage);
  }
  // The line under the title fades in when its sentence changes, as the
  // waiting lasts, not at first.
  const fade = useChangeFade(text);
  // Cancelling only for an islet that does not close: back to it, to answer
  // what it may ask; the shutdown, confirmed already, is not asked again.
  const cancellable = !!onCancel && (step.kind === 'stuck' || step.kind === 'failed');
  return <div ref={own} tabIndex={-1} role="alertdialog" aria-modal="true" aria-label={heading} className="fixed inset-0 z-[60] outline-none">
    <StartFrame organization={organization} framed={framed} person={person} screen={screen}>
      <div role="status" aria-live="polite">
        {/* As the heading of the locked screen (PersonHeading): the disc in
            the colour of the person when the computer has several, else in
            the gradient of Osixia Atoll, astride the pane, above the title
            and its line. */}
        <StartTitle disc={<StartDisc person={person}>{icon}</StartDisc>} title={heading}><p key={text} className={fade}>{text}</p></StartTitle>
        {/* On the right, as on the other screens of the start (Actions). */}
        {(force || cancellable) && <Actions>
          {cancellable && (step.kind === 'failed'
            ? <Button size="lg" onClick={onCancel}>Fermer</Button>
            : <Button variant="ghost" size="lg" onClick={onCancel}>Annuler</Button>)}
          {force}
        </Actions>}
      </div>
    </StartFrame>
  </div>;
}

// The step of the moment, from the state osixia-atoll-ui gives: the shutdown
// asked (leaving); then the one
// osixia-atoll-agent leads when nobody is there, at the end of a lock or at a
// critical battery, which cannot be cancelled and asks nothing
// (ARCHITECTURE.md 11.1.2): the islets still open are said closing.
export function shutdownStep(state: State): {step: ShutdownStep; how: LeavingHow} | null {
  // Asked, nothing stops it any more (ARCHITECTURE.md 6.0).
  if (state.computerErase?.underWay) return {how: 'erase', step: {kind: 'ending'}};
  const unattended = state.lock.phase === 'off' || !!state.batteryGuard?.turningOff;
  const leaving = state.leaving?.failure && (unattended || state.lock.phase) ? undefined : state.leaving;
  const how = leaving?.how ?? 'off';
  if (leaving?.failure) return {how, step: {kind: 'failed', message: leaving.failure}};
  if (!leaving && !unattended) return null;
  const closing = state.environments.filter(e => leaving ? e.operation === 'closing' : e.state === 'running' || e.state === 'paused').map(e => e.name);
  // Slow to close, an islet is said stuck while the shutdown waits on: the
  // question asked, nothing more if it closes by itself (ARCHITECTURE.md
  // 11.1.2). At the end of a lock, nothing is asked.
  const stuck = leaving ? state.environments.filter(e => e.stuck).map(e => e.name) : [];
  if (stuck.length) return {how, step: {kind: 'stuck', names: stuck}};
  if (closing.length) return {how, step: {kind: 'closing', names: closing}};
  return {how, step: {kind: 'ending'}};
}

// The screen of the shutdown in the interface: cancelling, at once, even
// while the shutdown asked still waits, gives the islets back; forcing asks the same shutdown again, the islets that did
// not close stopped.
export function ShutdownOverlay({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const now = shutdownStep(state);
  if (!now) return null;
  const leaving = state.leaving;
  // The shutdown still waiting, forcing stops the islets that do not close,
  // and it goes on by itself; stopped on them, it is asked again, forced.
  const force = () => void run(async () => {
    if (!leaving) return;
    if (!leaving.stuck) {
      for (const e of state.environments.filter(e => e.stuck)) await api().ForceCloseEnvironment(e.id);
      return;
    }
    // Islets that still do not close are said by the state (stuck), not
    // by an error.
    await (leaving.how === 'session' ? api().Logout(true) : api().Shutdown(leaving.how === 'restart', true));
  });
  return <ShutdownScreen step={now.step} how={now.how} person={state.personsAddable && (state.persons?.length ?? 0) > 1 ? state.persons?.find(p => p.open)?.id : undefined} organization={startOrganization(state)} busy={busy}
    onCancel={leaving ? () => void api().CancelShutdown().catch(() => {}) : undefined} onForce={leaving ? force : undefined}/>;
}
