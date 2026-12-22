import { Eye } from 'lucide-react';
import type { State } from '@/bridge';
import { SettingsSection } from '@/components/settings-group';

// What the organisation sees of this computer, said to the person in
// « À propos » (ARCHITECTURE.md 7.3, « Jamais »): only with an MDM, or an
// organization file that names one; more in Diffusion Restreinte; nothing
// without one.
export const organizationSeesWords = {
  state: 'Votre organisation voit l’état de cet ordinateur, les îlots qu’elle vous donne et les actions importantes.',
  restricted: 'Comme cet ordinateur sert à des documents Diffusion Restreinte, elle voit aussi tous vos îlots, le nom des fichiers envoyés d’un îlot à l’autre et les périphériques branchés.',
  never: 'Elle ne voit ni vos documents, ni vos codes, ni les sites que vous visitez.',
};

export function OrganizationVisibility({state}: {state: State}) {
  const sees = state.organizationSees;
  if (sees !== 'state' && sees !== 'restricted') return null;
  return <SettingsSection icon={<Eye/>} title="Ce que voit votre organisation" bare>
    <div className="grid gap-2 rounded-2xl bg-foreground/[0.045] p-4 text-sm">
      <p>{organizationSeesWords.state}</p>
      {sees === 'restricted' && <p>{organizationSeesWords.restricted}</p>}
      <p>{organizationSeesWords.never}</p>
    </div>
  </SettingsSection>;
}
