import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api, type OrganizationLinkProblem, type State } from '@/bridge';
import { helpWords } from '@/components/about';
import type { Notice } from '@/components/page-tile';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

const minute = 60_000;
const hour = 60 * minute;
const day = new Intl.DateTimeFormat('fr-FR', {day: 'numeric', month: 'long', year: 'numeric'});
const time = new Intl.DateTimeFormat('fr-FR', {hour: '2-digit', minute: '2-digit'});

// When the last exchange was, for a sentence; the date past a day, or when
// the clock of the computer went back since.
export function lastContact(last: number, now: number) {
  if (!last) return 'Aucun contact pour l’instant.';
  const since = now - last;
  if (since < -minute || since >= 24 * hour) return `Dernier contact le ${day.format(last)} à ${time.format(last)}.`;
  if (since < minute) return 'Dernier contact à l’instant.';
  const [count, unit] = since < hour ? [Math.floor(since / minute), 'minute'] : [Math.floor(since / hour), 'heure'];
  return `Dernier contact il y a ${count} ${unit}${count > 1 ? 's' : ''}.`;
}

// Why the last exchange failed, and what becomes of it (ARCHITECTURE.md 7.3).
const problems: Record<OrganizationLinkProblem, {title: string; advice(help: string): string}> = {
  unreachable: {title: 'Votre organisation ne répond pas pour l’instant.', advice: help => `Vérifiez que cet ordinateur est bien connecté : il réessaiera tout seul. Si cela dure, ${help}.`},
  server: {title: 'L’échange avec votre organisation n’a pas pu se faire.', advice: help => `Cet ordinateur réessaiera tout seul. Si cela dure, ${help}.`},
  clock: {title: 'L’heure de cet ordinateur semble fausse.', advice: help => `Sans la bonne heure, il ne peut pas joindre votre organisation. Si cela dure, ${help}.`},
  enrollment: {title: 'Votre organisation ne reconnaît pas cet ordinateur.', advice: help => `Ses règles et vos fichiers restent en place. Pour le faire reconnaître, ${help}.`},
  removed: {title: 'Votre organisation ne gère plus cet ordinateur.', advice: () => 'Ses règles et vos fichiers restent en place. Rien n’est effacé.'},
  version: {title: 'Votre organisation ne connaît pas encore cette version d’Osixia Atoll.', advice: help => `Ses règles restent en place. Si cela dure, ${help}.`},
};

// Its tile on « À propos » says the problem that does not pass by itself; an
// organisation that does not answer for now is tried again.
export function organizationNotice({organizationLink: link}: State): Notice | undefined {
  if (!link?.problem || link.running || link.problem === 'unreachable' || link.problem === 'server') return undefined;
  return {text: problems[link.problem].title, kind: 'warning'};
}

// The exchanges with the organisation that manages the computer, and « Synchroniser
// maintenant »: nothing without an MDM. The title alone is read out when it
// changes, not the minutes that pass.
export function OrganizationLinkSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const link = state.organizationLink;
  const last = link?.last ?? 0;
  const [now, setNow] = useState(() => Date.now());
  const shown = !!link;
  useEffect(() => {
    if (!shown) return;
    setNow(Date.now());
    if (!last) return;
    const timer = setInterval(() => setNow(Date.now()), minute);
    return () => clearInterval(timer);
  }, [shown, last]);
  if (!link) return null;
  const problem = link.problem && !link.running ? problems[link.problem] : null;
  const title = link.running ? 'Échange en cours…' : problem ? problem.title : last ? 'Votre organisation répond.' : 'Cet ordinateur n’a pas encore joint votre organisation.';
  return <SettingsSection icon={<RefreshCw/>} title="Échanges avec votre organisation">
    <SettingsRow title={<span role="status" className={problem ? 'text-warning' : undefined}>{title}</span>}
      description={<>{problem && `${problem.advice(helpWords(state))} `}{lastContact(last, now)}</>}/>
    <SettingsRow className="justify-end">
      <Button disabled={busy || link.running} aria-busy={link.running} onClick={() => void run(() => api().Synchronize())}>
        {link.running && <Spinner role={undefined} aria-label={undefined} aria-hidden="true"/>}Synchroniser maintenant
      </Button>
    </SettingsRow>
  </SettingsSection>;
}
