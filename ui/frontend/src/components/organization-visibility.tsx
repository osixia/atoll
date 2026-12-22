import { Eye } from 'lucide-react';
import type { State } from '@/bridge';
import { SettingsSection } from '@/components/settings-group';

// What the organisation sees of this computer, said to the person in
// « À propos » (ARCHITECTURE.md 7.3, « Jamais »): only with an MDM, or an
// organization file that names one; nothing without one.
export const organizationSeesWords = {
  state: 'Votre organisation voit l’état de cet ordinateur, tous vos îlots et les actions importantes.',
  journal: 'Elle voit aussi le nom des fichiers envoyés d’un îlot à l’autre et les périphériques branchés.',
  never: 'Elle ne voit ni vos documents, ni vos codes, ni les sites que vous visitez.',
};

export function OrganizationVisibility({state}: {state: State}) {
  if (state.organizationSees !== 'state') return null;
  return <SettingsSection icon={<Eye/>} title="Ce que voit votre organisation" bare>
    <div className="grid gap-2 rounded-2xl bg-foreground/[0.045] p-4 text-sm">
      <p>{organizationSeesWords.state}</p>
      <p>{organizationSeesWords.journal}</p>
      <p>{organizationSeesWords.never}</p>
    </div>
  </SettingsSection>;
}
