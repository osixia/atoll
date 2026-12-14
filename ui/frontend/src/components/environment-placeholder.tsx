import type { BarSnapshot } from '@/bridge';
import { EnvironmentBadge } from '@/components/osixia-atoll-bar';
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty';

// Stands for an environment under the Osixia Atoll bar, in development without VMs:
// the window a VM will occupy, maximized below the bar of its screen. It shows
// the environment of its screen, chosen in the home page.
export function EnvironmentPlaceholder({output, snapshot}: {output: string; snapshot: BarSnapshot}) {
  const environment = snapshot.connected ? snapshot.state.shown?.[output] : undefined;
  return <main className="flex h-dvh bg-muted/40">
    <Empty>
      <EmptyHeader>
        {environment && <EnvironmentBadge environment={environment}/>}
        <EmptyTitle>{environment ? `Îlot ${environment.name}` : 'Aucun îlot'}</EmptyTitle>
        <EmptyDescription>
          {environment
            ? `Fenêtre de développement : une VM de cet îlot s’affichera ici, sous la barre Osixia Atoll de l’écran ${output}.`
            : 'Choisissez un îlot dans l’accueil d’Osixia Atoll.'}
        </EmptyDescription>
      </EmptyHeader>
    </Empty>
  </main>;
}
