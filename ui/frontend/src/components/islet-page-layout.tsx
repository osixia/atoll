import { useLayoutEffect, useRef, type ReactNode } from 'react';
import { isletResources, isletSettings, type EnvironmentStatus, type Panel, type State } from '@/bridge';
import { accent } from '@/lib/colors';
import { EnvironmentIconChoice } from '@/components/environment-icon-choice';
import { EnvironmentActions, EnvironmentStatusText, EnvironmentUses } from '@/components/pages/environment';
import { PageTabs } from '@/components/page-tabs';
import { StartupStar } from '@/components/startup-star';
import { IsletName } from '@/components/islet-name';
import { showArchipelago } from '@/navigation';
import { floatIsletIcon, isletIconLeft } from '@/lib/page-motion';

// One identity and one navigation for all three views. Inactive views stay
// unmounted, especially resource measurements, which must not run in the background.
export function IsletPageLayout({environment, archipelago, panel, state, busy, run, navigate, children}: {
  environment: EnvironmentStatus; archipelago?: {group: string; name: string}; panel: Panel; state: State; busy: boolean;
  run(action: () => Promise<void>): Promise<void>; navigate(panel: Panel): void; children: ReactNode;
}) {
  const views = [
    {panel: environment.id as Panel, label: 'Vue d’ensemble'},
    {panel: isletSettings(environment.id), label: 'Autorisations'},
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
        <div ref={icon}><EnvironmentIconChoice key={environment.id} environment={environment} busy={busy} locked={!!state.appearanceImposed?.icons.includes(environment.id)} run={run}/></div>
        <div className="grid min-w-0 gap-1">
          <div className="flex min-w-0 items-center gap-2">
            <IsletName environment={environment} state={state} busy={busy}/>
            <StartupStar state={state} id={environment.id} className="size-5"/>
          </div>
          {/* Its archipelago before its state, leading to it on home; the dot
              only between the two. */}
          <div className="group/state flex flex-wrap items-center gap-x-2 text-sm">
            {archipelago && <button type="button" className="rounded-md underline-offset-4 outline-none hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50" onClick={() => showArchipelago(navigate, archipelago.group)}>{archipelago.name}</button>}
            {archipelago && <span aria-hidden="true" className="text-muted-foreground group-has-[[role=status]:empty]/state:hidden">·</span>}
            <EnvironmentStatusText id={environment.id} state={state}/>
          </div>
        </div>
      </div>
      <EnvironmentActions id={environment.id} state={state} busy={busy} run={run} navigate={navigate}/>
    </div>
  </>}>
    {panel === environment.id && <EnvironmentUses id={environment.id} state={state}/>}
    {children}
  </PageTabs>;
}
