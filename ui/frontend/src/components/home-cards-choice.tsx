import { FixLock } from '@/components/admin-rules';
import { LayoutGrid } from 'lucide-react';
import { api, type HomeCards, type State } from '@/bridge';
import { accent, onColor, themeViolet } from '@/lib/colors';
import { setBy } from '@/lib/organization';
import { CardDecor } from '@/components/card-decor';
import { EnvironmentIcon } from '@/components/environment-label';
import { SettingsChoice, SettingsChoices, SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';

const looks: {value: HomeCards; title: string; text: string}[] = [
  {value: 'atoll', title: 'Atoll', text: 'L’îlot de chaque carte sous son ciel : soleil quand il est ouvert, couchant en pause, lune quand il est fermé. Des vagues et quelques visiteurs.'},
  {value: 'sober', title: 'Sobre', text: 'Sans décor.'},
];

// The look of the cards of the home page, a row each, as the choices of
// Cohabitation: the radio, its name and its sentence, and at the right the
// card of the first islet, open, as it would look.
export function HomeCardsChoice({state, busy, run}: {state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>}) {
  const current = state.homeCards ?? 'atoll';
  const locked = !!state.appearanceImposed?.homeCards;
  return <SettingsSection bare icon={<LayoutGrid/>} title="Cartes de l’accueil"
    action={<FixLock state={state} setting="homeCards" what="ces cartes" imposed={locked} busy={busy} run={run}/>}>
    {/* In its own group above the choices, as the Wi-Fi cut by the organisation. */}
    {locked && <SettingsGroup><SettingsRow description={`Les cartes de l’accueil sont fixées ${setBy(state, 'homeCards')}.`}/></SettingsGroup>}
    <SettingsChoices value={current} disabled={busy || locked} onValueChange={value => void run(() => api().SetHomeCards(value as HomeCards))}>
      {looks.map(look => <SettingsChoice key={look.value} id={`home-cards-${look.value}`} value={look.value} className="items-center"
        title={look.title} description={look.text} aside={<PreviewTile state={state} look={look.value}/>}/>)}
    </SettingsChoices>
  </SettingsSection>;
}

// The card of the first islet of the person, or of Internet in violet, open,
// drawn as on the home page at 300 by 165 and shown at a little more than
// half its size; inert, nothing in it answers.
function PreviewTile({state, look}: {state: State; look: HomeCards}) {
  const islet = state.environments[0];
  const sample = {id: islet?.id ?? '', name: islet?.name ?? 'Internet', color: islet?.color || themeViolet, icon: islet?.icon ?? ''};
  return <div inert aria-hidden="true" className="pointer-events-none relative h-[91px] w-[165px] shrink-0 max-sm:hidden">
    <div className="absolute top-0 left-0 isolate flex h-[165px] w-[300px] origin-top-left scale-[0.55] flex-col justify-between overflow-hidden rounded-2xl border-[1.5px] px-5 pt-3.5 pb-3"
      style={{...accent(sample.color), backgroundColor: `color-mix(in oklab, ${sample.color} 13%, transparent)`, borderColor: sample.color}}>
      <CardDecor look={look} color={sample.color} phase={0} sky="day" still={state.wavesSaving || state.waves?.still || state.waves?.hidden}/>
      <div className="relative z-10 flex min-w-0 items-start gap-3">
        <span className="flex size-11 shrink-0 items-center justify-center rounded-xl" style={{backgroundColor: sample.color}}><EnvironmentIcon environment={{...sample, color: onColor(sample.color)}} className="size-5"/></span>
        <span className="grid min-w-0 gap-0.5 pt-0.5">
          <span className="truncate text-lg font-semibold tracking-tight">{sample.name}</span>
          <span className="text-[13px] text-muted-foreground">Ouvert sur cet écran</span>
        </span>
      </div>
      <span className="relative z-10 h-8 w-36 rounded-lg border border-primary"/>
    </div>
  </div>;
}
