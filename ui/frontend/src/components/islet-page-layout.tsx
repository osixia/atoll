import { useLayoutEffect, useRef, type ReactNode } from 'react';
import { isletBackups, isletResources, isletSettings, type EnvironmentStatus, type Panel, type State } from '@/bridge';
import { accent } from '@/lib/colors';
import { EnvironmentIconChoice } from '@/components/environment-icon-choice';
import { EnvironmentActions, EnvironmentOrigin, EnvironmentStatusText } from '@/components/pages/environment';
import { PageTabs } from '@/components/page-tabs';
import { IsletName } from '@/components/islet-name';
import { cn } from '@/lib/utils';
import { showArchipelago } from '@/navigation';
import { floatIsletIcon, isletIconLeft } from '@/lib/page-motion';

// One identity and one navigation for all its views. Inactive views stay
// unmounted, especially resource measurements, which must not run in the background.
export function IsletPageLayout({environment, archipelago, panel, state, busy, run, navigate, children}: {
  environment: EnvironmentStatus; archipelago?: {group: string; name: string}; panel: Panel; state: State; busy: boolean;
  run(action: () => Promise<void>): Promise<void>; navigate(panel: Panel): void; children: ReactNode;
}) {
  const views = [
    {panel: environment.id as Panel, label: 'Vue d’ensemble'},
    {panel: isletSettings(environment.id), label: 'Autorisations'},
    ...environment.backupable && environment.state !== 'absent' ? [{panel: isletBackups(environment.id), label: 'Sauvegardes'}] : [],
    {panel: isletResources(environment.id), label: 'Ressources'},
  ];
  // Its icon floats as its page opens (lib/page-motion).
  const icon = useRef<HTMLDivElement>(null);
  const id = environment.id;
  useLayoutEffect(() => {
    floatIsletIcon(icon.current, id);
    return () => isletIconLeft(id);
  }, [id]);
  return <PageTabs tabs={views} panel={panel} navigate={navigate} label={`Pages de ${environment.name}`} style={accent(environment.color)} header={<>
    <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-4">
      <div className="flex min-w-0 items-start gap-3">
        {/* At the middle of the name and its state, one line each. */}
        <div className="flex h-15 shrink-0 items-center"><div ref={icon}><EnvironmentIconChoice key={environment.id} environment={environment} state={state} busy={busy} run={run}/></div></div>
        <div className="flex min-h-15 min-w-0 flex-col justify-center gap-1">
          <IsletName environment={environment} state={state} busy={busy}/>
          {/* Its archipelago before its state, leading to it on home, then
              where it comes from; a dot only between two of them. */}
          <div className="group/state flex flex-wrap items-center gap-x-2 text-sm">
            {archipelago && <button type="button" className="rounded-md underline-offset-4 outline-none hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50" onClick={() => showArchipelago(navigate, archipelago.group)}>{archipelago.name}</button>}
            {archipelago && <span aria-hidden="true" className="text-muted-foreground group-has-[[role=status]:empty]/state:hidden">·</span>}
            <EnvironmentStatusText id={environment.id} state={state}/>
            <EnvironmentOrigin environment={environment} dot={<span aria-hidden="true" className={cn('text-muted-foreground', !archipelago && 'group-has-[[role=status]:empty]/state:hidden')}>·</span>}/>
          </div>
        </div>
      </div>
      <EnvironmentActions id={environment.id} state={state} busy={busy} run={run} navigate={navigate}/>
    </div>
  </>}>
    {children}
  </PageTabs>;
}
