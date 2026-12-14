import { Sun, SunDim } from 'lucide-react';
import { api, type State } from '@/bridge';
import { NightLightSettings } from '@/components/night-light';
import { Brightness } from '@/components/pages/screen';
import { MiniView } from '@/components/mini-view';
import { SettingsGroup, SettingsLabel, SettingsRow } from '@/components/settings-group';
import { IsletText } from '@/components/environment-label';
import { Hint } from '@/components/hint';
import { commonDisplayMode, mirrorDisplayLayout } from '@/lib/display-layout';
import { DisplayModeChoice } from '@/components/display-mode-choice';

type Run = (action: () => Promise<void>) => Promise<void>;

// Compact window opened from the display indicator of the Osixia Atoll bar: the
// same picture on all the screens, then the brightness and the night
// light. The layout of the screens stays in the full page, with its
// confirmation: its button, beside the title, says so.
export function MiniDisplay({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {brightnessError} = state.display;
  const screens = state.display.outputs.filter(o => o.enabled);
  const canMirror = screens.length > 1 && (!!commonDisplayMode(screens) || state.display.mirror);
  // Why the choice is unavailable, shown below it.
  const mirrorBlocked = screens.length < 2 ? 'Branchez un deuxième écran pour l’utiliser.'
    : state.display.confirmDeadline > 0 ? 'Conservez ou annulez d’abord la nouvelle disposition des écrans.' : '';
  const mirror = (enabled: boolean) => void run(async () => {
    const next = mirrorDisplayLayout(state.display.outputs, enabled);
    if (!next) return;
    await api().SetDisplayLayout(next);
    // The full page carries the existing confirmation and automatic fallback.
    await api().Expand('screen');
  });
  return <MiniView title="Écran" page="screen">
    <SettingsGroup>
      <SettingsRow className="flex-col items-stretch gap-2 py-3.5" aria-label="Affichage des écrans">
        {screens.length < 2
          ? <Hint label="Branchez un deuxième écran pour l’utiliser."><span tabIndex={0} className="block"><DisplayModeChoice mirror={state.display.mirror} disabled canMirror={canMirror} onChange={mirror}/></span></Hint>
          : <DisplayModeChoice mirror={state.display.mirror} disabled={busy || state.display.confirmDeadline > 0} canMirror={canMirror} mirrorHint={!canMirror ? 'Ces écrans ne peuvent pas afficher une image de la même taille.' : undefined} onChange={mirror}/>}
        {screens.length >= 2 && mirrorBlocked && <p className="text-sm text-muted-foreground"><IsletText text={mirrorBlocked} islets={state.environments}/></p>}
      </SettingsRow>
    </SettingsGroup>
    <section className="grid gap-2" aria-label="Luminosité">
      <SettingsLabel>Luminosité</SettingsLabel>
      <SettingsGroup>
        {brightnessError && <SettingsRow description={<span className="text-destructive">{brightnessError}</span>}/>}
        {state.display.brightness.present
          ? <SettingsRow className="gap-3">
            <SunDim aria-hidden="true" className="size-4 shrink-0 text-muted-foreground"/>
            <div className="min-w-0 flex-1"><Brightness state={state} busy={busy} run={run} hideLabel/></div>
            <Sun aria-hidden="true" className="size-4 shrink-0 text-muted-foreground"/>
          </SettingsRow>
          : <SettingsRow description="La luminosité d’un écran externe se règle avec ses propres boutons."/>}
      </SettingsGroup>
    </section>
    <section className="grid gap-2" aria-label="Mode nuit">
      <SettingsLabel>Mode nuit</SettingsLabel>
      <SettingsGroup><NightLightSettings state={state} busy={busy} run={run}/></SettingsGroup>
    </section>
  </MiniView>;
}
