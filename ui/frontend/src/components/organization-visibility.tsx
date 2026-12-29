import { Eye } from 'lucide-react';
import type { State } from '@/bridge';
import { SettingsSection } from '@/components/settings-group';

// What the organisation sees of this computer, said to the person in
// « À propos », « Votre organisation » (ARCHITECTURE.md 7.3, « Jamais »): only with an MDM, or an
// organization file that names one; nothing without one. The journal only
// with the secure journal of the computer on (ARCHITECTURE.md 13.2).
export const organizationSeesWords = {
  state: 'Votre organisation voit l’état de cet ordinateur et tous vos îlots, y compris ceux que ses règles ou celles de l’administrateur font retirer.',
  refused: 'Quand cet ordinateur refuse ce qu’elle lui envoie, elle voit quoi et pourquoi.',
  asked: 'Quand vous lui demandez de l’aide, elle reçoit votre message et le nom de cet ordinateur.',
  journal: 'Elle voit aussi les actions importantes, le nom des fichiers envoyés d’un îlot à l’autre, le site des liens ouverts d’un îlot dans un autre et les périphériques branchés.',
  security: 'Elle voit enfin quand vous ouvrez et fermez votre espace, si un code tapé est juste ou faux, quand un réseau privé se connecte ou se coupe et si une mise à jour a réussi.',
  never: 'Elle ne voit ni vos documents, ni vos codes, ni les sites que vous visitez.',
};

export function OrganizationVisibility({state}: {state: State}) {
  if (state.organizationSees !== 'state') return null;
  return <SettingsSection icon={<Eye/>} title="Ce que voit votre organisation" bare>
    <div className="grid gap-2 rounded-2xl bg-foreground/[0.045] p-4 text-sm">
      <p>{organizationSeesWords.state}</p>
      <p>{organizationSeesWords.refused}</p>
      <p>{organizationSeesWords.asked}</p>
      {state.secureJournal && <>
        <p>{organizationSeesWords.journal}</p>
        <p>{organizationSeesWords.security}</p>
      </>}
      <p>{organizationSeesWords.never}</p>
    </div>
  </SettingsSection>;
}
