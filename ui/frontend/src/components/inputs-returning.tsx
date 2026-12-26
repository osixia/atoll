import { Bluetooth } from 'lucide-react';
import type { InputsReturning } from '@/bridge';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';

// The Bluetooth keyboard or mouse cut while the space of the person opened,
// until it is back (ARCHITECTURE.md 11.6.4): the same words in the bar and
// in the header of the full window. At first it comes back by itself, and
// nothing is asked; long, the person wakes it.
export function returningWords({keyboard, mouse, late}: InputsReturning) {
  if (!late) return `${keyboard && mouse ? 'Clavier et souris' : keyboard ? 'Clavier' : 'Souris'} en reconnexion…`;
  return keyboard && mouse ? 'Réveillez le clavier et la souris' : keyboard ? 'Appuyez sur une touche du clavier' : 'Bougez la souris';
}

// What to do, on the pages of the Bluetooth, once it is long.
export function ReturningAdvice({returning}: {returning?: InputsReturning | null}) {
  if (!returning?.late) return null;
  const {keyboard, mouse} = returning;
  const advice = keyboard && mouse ? 'Appuyez sur une touche du clavier et bougez la souris. S’ils ne répondent toujours pas, éteignez-les puis rallumez-les.'
    : keyboard ? 'Appuyez sur une touche. S’il ne répond toujours pas, éteignez-le puis rallumez-le.'
    : 'Bougez-la. Si elle ne répond toujours pas, éteignez-la puis rallumez-la.';
  const title = keyboard && mouse ? 'Le clavier et la souris ne sont pas revenus' : keyboard ? 'Le clavier n’est pas revenu' : 'La souris n’est pas revenue';
  return <SettingsGroup><SettingsRow icon={<Bluetooth/>} title={title} description={advice}/></SettingsGroup>;
}
