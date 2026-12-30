import { useEffect, useMemo, useRef, useState } from 'react';
import { AlignVerticalJustifyCenter, AlignVerticalJustifyEnd, AlignVerticalJustifyStart, Check, LayoutDashboard, Locate, TriangleAlert } from 'lucide-react';
import { api, identifySeconds, sameMode, type DisplayLayout, type DisplayMode, type DisplayOutput, type DisplaySetting, type ScreenMark, type State } from '@/bridge';
import { cn } from '@/lib/utils';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { Brightness } from '@/components/brightness';
import { ScreenNumber } from '@/components/veil';
import { ScreensPreview } from '@/components/screens-preview';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';
import { commonDisplayMode, displaySetting as setting, displaySize as size, mirrorDisplayLayout, previewDisplayLayout } from '@/lib/display-layout';
import { Hint } from '@/components/hint';
import { DisplayModeChoice } from '@/components/display-mode-choice';
import { Countdown, useCountdown } from '@/components/countdown';

type Run = (action: () => Promise<void>) => Promise<void>;

const rotations = [[0, 'Normale'], [90, 'Tournée de 90°'], [180, 'Tournée de 180°'], [270, 'Tournée de 270°']] as const;

// The screens of a nested compositor have no refresh rate.
const modeLabel = (m: DisplayMode) => `${m.width} × ${m.height}${m.refresh > 0 ? ` · ${Math.round(m.refresh)} Hz` : ''}`;
const percent = (scale: number) => `${Math.round(scale * 100)} %`;
const alignments = [['top', 'En haut', 0, AlignVerticalJustifyStart], ['center', 'Au centre', 0.5, AlignVerticalJustifyCenter], ['bottom', 'En bas', 1, AlignVerticalJustifyEnd]] as const;


// Layout edits stay in a local proposal until Apply; mirroring is immediate.
// Sections of the grid of the page Écran: the arrangement, then one per
// screen, then the bar of the changes to apply.
// The backend owns confirmation and restoration even if this page disappears.
export function DisplaySections({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {outputs: actualOutputs, mirror: actualMirror, outputsError, confirmDeadline, brightness, brightnessError} = state.display;
  const baseline = useMemo<DisplayLayout>(() => ({outputs: actualOutputs.map(setting), mirror: actualMirror}), [actualOutputs, actualMirror]);
  // Physical changes invalidate the proposal immediately, including when a
  // monitor is replaced on the same connector or its modes change.
  const source = useMemo(() => JSON.stringify([actualOutputs, actualMirror]), [actualOutputs, actualMirror]);
  const [draft, setDraft] = useState<{source: string; layout: DisplayLayout} | null>(null);
  const [layoutError, setLayoutError] = useState('');
  useEffect(() => setLayoutError(''), [source]);
  const layout = draft?.source === source ? draft.layout : baseline;
  const outputs = useMemo(() => layout === baseline ? actualOutputs : previewDisplayLayout(actualOutputs, layout), [layout, baseline, actualOutputs]);
  const mirror = actualMirror;
  const pending = JSON.stringify(layout) !== JSON.stringify(baseline);
  const canApply = !busy && pending && confirmDeadline <= 0;
  const stage = (outputs: DisplaySetting[]) => setDraft({source, layout: {outputs, mirror}});
  const stagePositions = (next: DisplayOutput[]) => stage(next.map(o => ({...layout.outputs.find(s => s.name === o.name)!, y: o.y})));
  const submitLayout = async (next: DisplayLayout) => {
    setLayoutError('');
    try {
      await api().SetDisplayLayout(next);
      setDraft(null);
    } catch (cause) {
      setLayoutError(cause instanceof Error ? cause.message : String(cause));
      throw cause;
    }
  };
  const apply = () => {
    if (canApply) void run(() => submitLayout(layout));
  };
  const remaining = useCountdown(confirmDeadline);
  // « Conserver » has the focus when the question comes: Enter keeps.
  const keep = useRef<HTMLButtonElement>(null);
  const [confirmationError, setConfirmationError] = useState('');
  useEffect(() => setConfirmationError(''), [confirmDeadline]);
  const confirmLayout = (keep: boolean) => {
    if (busy) return;
    void run(async () => {
      setConfirmationError('');
      try { await (keep ? api().KeepDisplayLayout() : api().RevertDisplayLayout()); }
      catch (cause) {
        setConfirmationError(cause instanceof Error ? cause.message : String(cause));
        throw cause;
      }
    });
  };
  const on = outputs.filter(o => o.enabled);
  const tallest = Math.max(0, ...on.map(o => size(o).h));
  const selectedAlignment = alignments.find(([, , ratio]) => on.every(o => o.y === Math.round((tallest - size(o).h) * ratio)));
  const alignment = selectedAlignment?.[0] ?? '';
  const change = (name: string, update: Partial<DisplaySetting>) => stage(layout.outputs.map(o => o.name === name ? {...o, ...update} : o));
  const actualOn = actualOutputs.filter(o => o.enabled);
  const common = commonDisplayMode(actualOn);
  const differentResolutions = actualOn.some(o => o.mode.width !== actualOn[0].mode.width || o.mode.height !== actualOn[0].mode.height);
  const displayWarning = mirror || actualOn.length < 2 ? ''
    : !common ? 'Ces écrans ne peuvent pas afficher une image de la même taille.'
    : differentResolutions ? 'En dupliqué, ils prendront tous la même taille d’image.' : '';
  // While the screens are identified, this window shows the number of its
  // own screen; the veils show the others.
  const [mark, setMark] = useState<ScreenMark | null>(null);
  useEffect(() => {
    if (!mark) return;
    const timer = setTimeout(() => setMark(null), identifySeconds * 1000);
    return () => clearTimeout(timer);
  }, [mark]);
  const identify = () => void run(async () => setMark(await api().IdentifyScreens()));
  const toggleMirror = (value: boolean) => {
    if (busy || confirmDeadline > 0 || value === actualMirror) return;
    // Only use the applied outputs: pending layout edits must not be applied
    // implicitly by this separate action.
    const next = mirrorDisplayLayout(actualOutputs, value);
    if (next) void run(() => submitLayout(next));
  };
  const cancelDraft = () => { setDraft(null); setLayoutError(''); };
  const several = outputs.length > 1;
  const aligning = !mirror && on.length > 1;
  // The arrangement, over the whole width; a section per screen after it,
  // half the width each, or the whole of it for a screen alone;
  // the changes waiting to be applied in a bar kept at the bottom of the
  // window, shown only while there are some, after the rest of the page.
  return <>
  <SettingsSection bare className="lg:col-span-2" icon={<LayoutDashboard/>} title="Disposition">
    <SettingsGroup>
      {(layoutError || outputsError) && <SettingsRow description={<span className="text-destructive">{layoutError || outputsError}</span>}/>}
      {outputs.length > 0 && <SettingsRow className="flex-col items-stretch gap-3 py-4">
        {/* Above the screens, to tell them apart. */}
        {state.screens.length > 1 && <Button variant="outline" size="sm" className="self-end" disabled={busy || !!mark} onClick={identify}><Locate/>Identifier les écrans</Button>}
        <ScreensPreview outputs={outputs} movable={aligning} busy={busy} change={stagePositions}/>
        {aligning && <>
          <p className="text-center text-sm text-muted-foreground">Déplacez les écrans pour retrouver leur place sur votre bureau.</p>
          {/* Aligned in the preview, applied with the rest; none marked
              while the screens were placed by hand. */}
          <ToggleGroup type="single" variant="outline" size="sm" value={alignment} disabled={busy} aria-label="Aligner les écrans" className="mx-auto"
            onValueChange={value => {
              const next = alignments.find(([key]) => key === value);
              if (next && value !== alignment) stagePositions(outputs.map(o => ({...o, y: o.enabled ? Math.round((tallest - size(o).h) * next[2]) : o.y})));
            }}>
            {alignments.map(([key, label, , Icon]) => <Hint key={key} label={`Aligner ${label.toLowerCase()}`}>
              <ToggleGroupItem value={key} aria-label={`Aligner ${label.toLowerCase()}`}><Icon className={cn('size-4', alignment === key && 'text-primary')} aria-hidden="true"/></ToggleGroupItem>
            </Hint>)}
          </ToggleGroup>
        </>}
      </SettingsRow>}
    </SettingsGroup>
    {/* Apart from the screens, in a group of their own (asked on 18 novembre
        2026): the main screen and duplicated or extended. */}
    {(state.screens.length > 1 || several) && <SettingsGroup>
      {/* Under the screens and their alignment: the one that receives the
          bar of the computer and Atoll while nothing is shown, and screen 1
          of the islets (bar.Screens); applied at once, apart from the
          layout. Numbered as when they are identified. */}
      {state.screens.length > 1 && <SettingsRow title="Écran principal" htmlFor="primary-screen"
        description="La barre et Atoll y sont quand aucun îlot n’est affiché ; les îlots y commencent.">
        <Select value={state.screens.find(s => s.primary)?.output ?? ''} disabled={busy || confirmDeadline > 0}
          onValueChange={output => void run(() => api().SetPrimaryScreen(output))}>
          <SelectTrigger id="primary-screen" className="w-52"><SelectValue/></SelectTrigger>
          <SelectContent>{state.screens.map(s => <SelectItem key={s.output} value={s.output}>{s.number} · {s.label}</SelectItem>)}</SelectContent>
        </Select>
      </SettingsRow>}
      {/* Then duplicated or extended; a warning in words, in the colour and
          with the icon of the others (« Ne s’est pas fermé »), when the
          screens cannot share a size or would change resolution. */}
      {several && <SettingsRow title="Affichage des écrans"
        description={displayWarning ? <span className="flex items-start gap-1.5 text-warning"><TriangleAlert className="mt-0.5 size-3.5 shrink-0" aria-hidden="true"/>{displayWarning}</span>
          : mirror ? 'La même chose apparaît sur tous les écrans allumés.' : 'Les écrans forment un espace plus large.'}>
        <div className="w-60"><DisplayModeChoice mirror={mirror} disabled={busy || confirmDeadline > 0 || actualOn.length < 2} canMirror={!!common || mirror} onChange={toggleMirror}/></div>
      </SettingsRow>}
    </SettingsGroup>}
    {mark && <ScreenNumber dim number={mark.number} label={mark.label || mark.output}/>}
    <Dialog open={confirmDeadline > 0} onOpenChange={open => { if (!open) confirmLayout(false); }}>
      <DialogContent onOpenAutoFocus={e => { e.preventDefault(); keep.current?.focus(); }}>
        <DialogHeader>
          <DialogTitle>Conserver cette disposition ?</DialogTitle>
          <DialogDescription>Sans confirmation, les écrans reprendront leur disposition précédente.</DialogDescription>
        </DialogHeader>
        <Countdown remaining={remaining}/>
        {(confirmationError || outputsError) && <Alert variant="destructive"><AlertDescription>{confirmationError || outputsError}</AlertDescription></Alert>}
        <DialogFooter>
          <Button variant="ghost" disabled={busy} onClick={() => confirmLayout(false)}>Annuler</Button>
          <Button ref={keep} disabled={busy || remaining === 0} onClick={() => confirmLayout(true)}>Conserver</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </SettingsSection>
  {outputs.map(o => {
    const number = on.findIndex(output => output.name === o.name) + 1;
    return <SettingsSection key={o.name} bare className={several ? undefined : 'lg:col-span-2'} title={<><span className={cn('inline-flex h-6 min-w-6 items-center justify-center rounded-md px-1.5 text-[13px] font-bold tabular-nums',
        o.enabled ? 'bg-primary/20 text-primary' : 'bg-foreground/10 text-muted-foreground')}>{o.enabled ? number : '–'}</span>{o.label}</>}
      action={<Switch checked={o.enabled} disabled={busy || (o.enabled && on.length === 1)} aria-label={`Utiliser ${o.label}`} onCheckedChange={enabled => change(o.name, {enabled})}/>}>
      {!o.enabled && <SettingsGroup><SettingsRow description="Non utilisé."/></SettingsGroup>}
      {o.enabled && <><SettingsGroup>
        <SettingsRow title="Résolution" htmlFor={`${o.name}-mode`}>
          <Select value={String(o.modes.findIndex(m => sameMode(m, o.mode)))} disabled={busy || mirror}
            onValueChange={value => {
              const mode = o.modes[Number(value)];
              // A scale the new resolution lacks goes back to 100 %.
              change(o.name, {mode, scale: o.scales.includes(o.scale) ? o.scale : 1});
            }}>
            <SelectTrigger id={`${o.name}-mode`} className="w-52"><SelectValue/></SelectTrigger>
            <SelectContent>{o.modes.map((m, i) => <SelectItem key={i} value={String(i)}>{modeLabel(m)}</SelectItem>)}</SelectContent>
          </Select>
        </SettingsRow>
        <SettingsRow title="Taille de l’affichage" htmlFor={`${o.name}-scale`}>
          <Select value={o.autoScale ? 'auto' : String(o.scale)} disabled={busy || mirror} onValueChange={value => change(o.name, value === 'auto' ? {autoScale: true} : {autoScale: false, scale: Number(value)})}>
            <SelectTrigger id={`${o.name}-scale`} className="w-52"><SelectValue/></SelectTrigger>
            <SelectContent><SelectItem value="auto">Automatique ({percent(o.recommendedScale)})</SelectItem>{o.scales.map(scale => <SelectItem key={scale} value={String(scale)}>{percent(scale)}</SelectItem>)}</SelectContent>
          </Select>
        </SettingsRow>
        <SettingsRow title="Rotation" htmlFor={`${o.name}-rotation`}>
          <Select value={String(o.rotation)} disabled={busy || mirror} onValueChange={value => change(o.name, {rotation: Number(value)})}>
            <SelectTrigger id={`${o.name}-rotation`} className="w-52"><SelectValue/></SelectTrigger>
            <SelectContent>{rotations.map(([value, label]) => <SelectItem key={value} value={String(value)}>{label}</SelectItem>)}</SelectContent>
          </Select>
        </SettingsRow>
        {mirror && <SettingsRow description="En dupliqué, tous les écrans prennent la même image : repassez en étendu pour régler chacun."/>}
      </SettingsGroup>
      {/* Apart from the settings above, which wait for « Appliquer »: the
          brightness is applied at once. Last, as the control centre has it
          for a quick change. */}
      {(!o.builtin || brightnessError || brightness.present) && <SettingsGroup>
        {!o.builtin ? <SettingsRow title="Luminosité" description="Se règle avec les boutons de l’écran."/>
          : brightnessError ? <SettingsRow title="Luminosité" description={<span className="text-destructive">{brightnessError}</span>}/>
          : <SettingsRow className="flex-col items-stretch gap-3 py-3.5">
            <span aria-hidden="true" className="text-sm font-medium">Luminosité</span>
            <div className="flex items-center gap-3"><Brightness state={state} busy={busy} run={run}/></div>
          </SettingsRow>}
      </SettingsGroup>}
      </>}
    </SettingsSection>;
  })}
  {pending && confirmDeadline <= 0 && <div role="region" aria-label="Changements de la disposition"
    className="sticky bottom-4 z-10 order-last flex items-center gap-2 rounded-[28px] border border-foreground/12 bg-foreground/[0.06] py-2.5 pr-3 pl-5 shadow-2xl shadow-black/50 lg:col-span-2">
    <span className="flex-1 text-sm font-medium">Disposition modifiée</span>
    <Button variant="ghost" size="sm" disabled={busy} onClick={cancelDraft}>Annuler</Button>
    <Button size="sm" disabled={!canApply} onClick={apply}><Check/>Appliquer</Button>
  </div>}
  </>;
}
