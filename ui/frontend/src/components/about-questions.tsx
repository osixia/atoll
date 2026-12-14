import { useState } from 'react';
import { ChevronDown, CircleHelp } from 'lucide-react';
import type { Panel, State } from '@/bridge';
import { SettingsGroup, SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { cn } from '@/lib/utils';

// A frequent question, its answer, and the page where it is done. The
// words of the screens are quoted as the screens write them: a label that
// changes changes here too (about-questions.test.ts).
export interface Question { id: string; title: string; answer: string; page?: Panel; action?: string; needs?: 'two' }

export const questions: Question[] = [
  {id: 'file', needs: 'two', title: 'Envoyer un fichier d’un îlot à un autre',
    answer: 'Dans l’îlot, faites un clic droit sur le fichier, puis « Envoyer vers… », et choisissez l’îlot qui le reçoit. Si l’entrée n’apparaît pas, cet envoi n’est pas permis : il se règle dans les partages.',
    page: 'sharing', action: 'Voir les partages'},
  {id: 'text', needs: 'two', title: 'Copier du texte d’un îlot à un autre',
    answer: 'Copiez le texte dans l’îlot, puis ouvrez « Copier-coller » dans la barre et choisissez l’îlot où l’envoyer. Collez-le avec Ctrl+V : il reste disponible une minute.',
    page: 'sharing', action: 'Voir les partages'},
  {id: 'usb', title: 'Utiliser une clé USB dans un îlot',
    answer: 'Branchez la clé : la barre la montre en attente. Choisissez « Utiliser » pour l’îlot qui la reçoit. Avant de la retirer, éjectez-la dans cet îlot pour ne pas perdre de données.',
    page: 'devices', action: 'Voir les périphériques'},
  {id: 'wifi', title: 'Se connecter à un Wi-Fi, même d’hôtel ou de gare',
    answer: 'Choisissez le Wi-Fi et tapez son mot de passe. S’il demande de vous connecter sur une page, « Ouvrir la page de connexion » l’affiche ; elle se ferme toute seule une fois connecté.',
    page: 'network', action: 'Voir le réseau'},
  {id: 'screen', title: 'Brancher un deuxième écran',
    answer: 'Branchez-le : une barre apparaît en haut. Cliquez à gauche de cette barre pour choisir ce qui s’affiche sur cet écran.',
    page: 'screen', action: 'Voir les écrans'},
  {id: 'sound', title: 'Le son ou le micro ne marche pas dans un îlot',
    answer: 'Vérifiez dans le Centre de contrôle de la barre que le son et le micro ne sont pas coupés pour tous les îlots, puis, sur la page de l’îlot, qu’il a le droit de les utiliser.',
    page: 'sound', action: 'Voir le son'},
  {id: 'code', title: 'J’ai oublié mon code de déverrouillage',
    answer: 'Sur l’écran de démarrage, choisissez « Code oublié ? » et tapez le code de secours de 24 caractères que cet ordinateur vous a demandé de noter.'},
  {id: 'updates', title: 'Installer les mises à jour',
    answer: 'Les nouvelles versions des îlots se téléchargent seules : la page Mises à jour montre ce qui attend. Vous n’avez rien d’autre à faire.',
    page: 'updates', action: 'Voir les mises à jour'},
  {id: 'lock', title: 'Quand je ferme le capot ou que je m’éloigne',
    answer: 'L’ordinateur se verrouille et met vos îlots en pause : rien n’est perdu. Sans retour de votre part, il les ferme et s’éteint, bien plus tard.',
    page: 'protection', action: 'Voir les délais'},
  {id: 'why', title: 'Pourquoi des îlots séparés ?',
    answer: 'Chaque îlot est comme un petit ordinateur à part : ce qui arrive dans l’un, un virus par exemple, n’atteint ni les autres ni cet ordinateur.'},
];

// The frequent questions, one open at a time; those about sending between
// islets only with two of them, as the page of the partages.
export function AboutQuestions({state, navigate}: {state: State; navigate(panel: Panel): void}) {
  const shown = questions.filter(q => q.needs !== 'two' || state.environments.length > 1);
  const [open, setOpen] = useState('');
  return <SettingsSection icon={<CircleHelp/>} title="Questions fréquentes" bare>
    <SettingsGroup>
      {shown.map((q, i) => <Collapsible key={q.id} open={open === q.id} onOpenChange={next => setOpen(next ? q.id : '')}
        className={cn('relative', i > 0 && 'before:absolute before:top-0 before:right-0 before:left-4 before:h-px before:bg-border')}>
        <CollapsibleTrigger asChild>
          <button type="button" className="flex min-h-12 w-full items-center gap-3 px-4 text-left outline-none hover:bg-foreground/[0.03] focus-visible:bg-accent">
            <span className={cn('flex-1 text-sm', open === q.id ? 'font-semibold' : 'font-medium')}>{q.title}</span>
            <ChevronDown aria-hidden="true" className={cn('size-4 shrink-0 text-muted-foreground transition-transform', open === q.id && 'rotate-180')}/>
          </button>
        </CollapsibleTrigger>
        <CollapsibleContent>
          <div className="grid justify-items-start gap-3 pt-0 pr-11 pb-4 pl-4">
            <p className="text-sm leading-relaxed text-muted-foreground">{q.answer}</p>
            {q.page && q.action && <Button size="sm" variant="ghost" className="-ml-3" onClick={() => navigate(q.page!)}>{q.action}</Button>}
          </div>
        </CollapsibleContent>
      </Collapsible>)}
    </SettingsGroup>
  </SettingsSection>;
}
