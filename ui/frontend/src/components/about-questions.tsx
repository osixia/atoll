import { useState } from 'react';
import { Copy, KeyRound, Lock, Monitor, PackageCheck, Send, Shield, Usb, Volume2, Wifi, type LucideIcon } from 'lucide-react';
import type { Panel, State } from '@/bridge';
import { GradientIcon } from '@/components/icon-card';
import { tileClass } from '@/components/page-tile';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

// A frequent question, its answer, in steps when there is something to do
// or in one sentence, what else to know (note), and the page where it is
// done. The words of the screens are quoted as the screens write them: a
// label that changes changes here too (about-questions.test.ts).
export interface Question { id: string; icon: LucideIcon; title: string; steps?: string[]; note?: string; page?: Panel; action?: string; needs?: 'two' }

export const questionGroups: {title: string; questions: Question[]}[] = [
  {title: 'Vos îlots', questions: [
    {id: 'file', icon: Send, needs: 'two', title: 'Envoyer un fichier d’un îlot à un autre',
      steps: ['Dans l’îlot, faites un clic droit sur le fichier, puis « Envoyer vers… ».', 'Choisissez l’îlot qui le reçoit.'],
      note: 'Si l’entrée n’apparaît pas, cet envoi n’est pas permis : il se règle dans les partages.',
      page: 'sharing', action: 'Voir les partages'},
    {id: 'text', icon: Copy, needs: 'two', title: 'Copier du texte d’un îlot à un autre',
      steps: ['Copiez le texte dans l’îlot.', 'Ouvrez « Copier-coller » dans la barre et choisissez l’îlot où l’envoyer.', 'Collez-le dans cet îlot avec Ctrl+V.'],
      note: 'Il reste disponible une minute.',
      page: 'sharing', action: 'Voir les partages'},
    {id: 'why', icon: Shield, title: 'Pourquoi des îlots séparés ?',
      note: 'Chaque îlot est comme un petit ordinateur à part : ce qui arrive dans l’un, un virus par exemple, n’atteint ni les autres ni cet ordinateur.'},
  ]},
  {title: 'Brancher et se connecter', questions: [
    {id: 'usb', icon: Usb, title: 'Utiliser une clé USB dans un îlot',
      steps: ['Branchez la clé : la barre la montre en attente.', 'Choisissez « Utiliser » pour l’îlot qui la reçoit.', 'Avant de la retirer, éjectez-la dans cet îlot pour ne pas perdre de données.'],
      page: 'devices', action: 'Voir les périphériques'},
    {id: 'wifi', icon: Wifi, title: 'Se connecter à un Wi-Fi',
      steps: ['Choisissez le Wi-Fi et tapez son mot de passe.', 'S’il demande de vous connecter sur une page, comme à l’hôtel ou à la gare, choisissez « Ouvrir la page de connexion ».'],
      note: 'Cette page se ferme toute seule une fois connecté.',
      page: 'network', action: 'Voir le réseau'},
    {id: 'screen', icon: Monitor, title: 'Brancher un deuxième écran',
      steps: ['Branchez-le : une barre apparaît en haut.', 'Cliquez à gauche de cette barre pour choisir ce qui s’affiche sur cet écran.'],
      page: 'screen', action: 'Voir les écrans'},
    {id: 'sound', icon: Volume2, title: 'Le son ou le micro ne marche pas',
      steps: ['Dans le Centre de contrôle de la barre, vérifiez que le son et le micro ne sont pas coupés pour tous les îlots.', 'Sur la page de l’îlot, vérifiez qu’il a le droit de les utiliser.'],
      page: 'sound', action: 'Voir le son'},
  ]},
  {title: 'Votre ordinateur', questions: [
    {id: 'code', icon: KeyRound, title: 'J’ai oublié mon code de déverrouillage',
      steps: ['Sur l’écran de démarrage, choisissez « Code oublié ? ».', 'Tapez le code de secours de 24 caractères que cet ordinateur vous a demandé de noter.']},
    {id: 'lock', icon: Lock, title: 'Quand je ferme le capot ou que je m’éloigne',
      note: 'L’ordinateur se verrouille et met vos îlots en pause : rien n’est perdu. Sans retour de votre part, il les ferme et s’éteint, bien plus tard.',
      page: 'space', action: 'Voir les délais'},
    {id: 'updates', icon: PackageCheck, title: 'Installer les mises à jour',
      note: 'Les nouvelles versions des îlots se téléchargent seules : la page Mises à jour montre ce qui attend. Vous n’avez rien d’autre à faire.',
      page: 'updates', action: 'Voir les mises à jour'},
  ]},
];

// The page « Questions fréquentes »: the questions on the left, by subject,
// the answer of the chosen one on the right, the first at once; those about
// sending between islets only with two of them, as the page of the partages.
export function AboutQuestions({state, navigate}: {state: State; navigate(panel: Panel): void}) {
  const groups = questionGroups.map(g => ({...g, questions: g.questions.filter(q => q.needs !== 'two' || state.environments.length > 1)}));
  const [chosen, setChosen] = useState('');
  const all = groups.flatMap(g => g.questions);
  const shown = all.find(q => q.id === chosen) ?? all[0];
  return <div className="grid items-start gap-4 md:grid-cols-[24.5rem_minmax(0,1fr)]">
    <nav aria-label="Questions" className="grid gap-2.5 rounded-3xl bg-foreground/[0.045] p-3">
      {groups.map(g => <section key={g.title} aria-label={g.title} className="grid gap-0.5">
        <h2 className="px-3 py-1 text-[13px] font-semibold text-muted-foreground">{g.title}</h2>
        {g.questions.map(q => <button key={q.id} type="button" aria-current={q === shown || undefined} onClick={() => setChosen(q.id)}
          className={cn('flex min-h-9.5 items-center gap-3 rounded-xl px-3 py-1.5 text-left text-sm font-medium outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 [&_svg]:size-4 [&_svg]:shrink-0',
            q === shown ? 'bg-foreground/12' : 'text-foreground/80 hover:bg-accent [&_svg]:text-muted-foreground')}>
          <q.icon aria-hidden="true"/>{q.title}
        </button>)}
      </section>)}
    </nav>
    {/* Read by the screen reader once a question is chosen, not as the page
        opens. */}
    <section aria-label="Réponse" aria-live={chosen ? 'polite' : undefined} className={cn(tileClass, 'relative isolate grid content-start gap-6 self-stretch overflow-hidden p-8')}>
      {/* Its icon large in the background, as on the tiles. */}
      <span aria-hidden="true" className="pointer-events-none absolute -right-5 -bottom-6 -z-10 opacity-45"><GradientIcon icon={shown.icon} className="size-52"/></span>
      <h2 className="text-2xl font-semibold tracking-tight text-balance">{shown.title}</h2>
      {shown.steps && <ol className="grid gap-4">{shown.steps.map((step, i) => <li key={step} className="flex gap-3.5 text-base leading-relaxed">
        <span aria-hidden="true" className="flex size-7 shrink-0 items-center justify-center rounded-full bg-foreground/10 text-sm font-semibold">{i + 1}</span>
        <span className="max-w-prose">{step}</span>
      </li>)}</ol>}
      {shown.note && <p className={cn('max-w-prose leading-relaxed text-pretty', shown.steps ? 'text-sm text-muted-foreground' : 'text-base')}>{shown.note}</p>}
      {shown.page && shown.action && <Button variant="outline" className="justify-self-start" onClick={() => navigate(shown.page!)}>{shown.action}</Button>}
    </section>
  </div>;
}
