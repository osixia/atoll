import { useEffect, useId, useState, type ReactNode } from 'react';
import { CircleCheck, CircleX, History, Plus, RotateCcw, Trash2, TriangleAlert } from 'lucide-react';
import { api, type BackupList, type BackupPoint, type State } from '@/bridge';
import { accent } from '@/lib/colors';
import { holding, isOpen } from '@/lib/environments';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/dialog';
import { Input } from '@/components/ui/input';
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from '@/components/ui/item';
import { Label } from '@/components/ui/label';
import { Spinner } from '@/components/ui/spinner';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';

// A button of a backup row shown only under the pointer or the keyboard,
// its place kept; always on a touch screen.
const revealed = 'opacity-0 transition-opacity group-hover/backup:opacity-100 group-focus-within/backup:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100';

type Step = {kind: 'list'} | {kind: 'save'} | {kind: 'restore' | 'delete'; point: BackupPoint};
type Run = (action: () => Promise<void>) => Promise<void>;
const date = (value: number) => new Intl.DateTimeFormat('fr-FR', {dateStyle: 'medium', timeStyle: 'short'}).format(value);
// A space in bytes as the file managers say it, in decimal units.
const space = (bytes: number) => bytes >= 1e9
  ? `${new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 1}).format(bytes / 1e9)} Go`
  : `${Math.round(bytes / 1e6)} Mo`;

// The same dialog from home or an environment's page, always for one
// islet. The capability comes from the catalog, never from an environment
// name. Confirmations replace the list in place, so there is only one dialog
// and one decision at a time; each step in the rows of a group, as the list.
// Its button never tells the age or the lack of a backup, and nothing warns
// about it: the automatic backups at closing take care of it without a
// question (ARCHITECTURE.md 11.2.5).
export function BackupsDialog({state, busy, run, environment, compact = false, triggerClassName, triggerLabel = 'Sauvegardes', triggerVariant = 'ghost', hint, inline = false}: {state: State; busy: boolean; run: Run; environment: string; compact?: boolean; triggerClassName?: string; triggerLabel?: string; triggerVariant?: 'ghost' | 'outline' | 'default'; hint?: string; inline?: boolean}) {
  const choices = state.environments.filter(e => e.backupable && e.state !== 'absent');
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<BackupList | null>(null);
  const [loading, setLoading] = useState(inline);
  const [pending, setPending] = useState(false);
  const [step, setStep] = useState<Step>({kind: 'list'});
  const [label, setLabel] = useState('');
  const [failure, setFailure] = useState('');
  const [success, setSuccess] = useState('');
  const [revision, setRevision] = useState(0);
  const field = useId();
  const current = choices.find(e => e.id === environment);
  const locked = busy || pending || !!(current && holding(state, current.id));
  const running = !!current && isOpen(current);

  useEffect(() => {
    if ((!inline && !open) || !current) return;
    let active = true;
    setData(null); setLoading(true); setFailure('');
    api().Backups(current.id).then(value => { if (active) setData(value); })
      .catch(error => { if (active) setFailure(String(error instanceof Error ? error.message : error)); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [inline, open, current?.id, revision]);

  const changeStep = (next: Step) => { setStep(next); setFailure(''); setSuccess(''); };
  const execute = async () => {
    if (!current || locked || step.kind === 'list') return;
    const action = step;
    setPending(true); setFailure(''); setSuccess('');
    try {
      await run(async () => {
        try {
          if (action.kind === 'save') await api().SaveBackup(current.id, label);
          else if (action.kind === 'restore') await api().RestoreBackup(current.id, action.point.id);
          else await api().DeleteBackup(current.id, action.point.id);
          // Refresh inside the modal too: the general snapshot does not
          // contain backups, and a failed operation may have kept a safety point.
          setData(await api().Backups(current.id));
          setStep({kind: 'list'}); setLabel('');
          setSuccess(action.kind === 'save' ? `${current.name} est sauvegardé.` : action.kind === 'restore' ? `${current.name} est restauré. Vous pouvez le rouvrir.` : 'La sauvegarde a été supprimée.');
        } catch (error) {
          setFailure(String(error instanceof Error ? error.message : error));
          await api().Backups(current.id).then(setData).catch(() => {});
        }
      });
    } finally { setPending(false); }
  };

  // A sentence alone in the row of a group; its tone, red for a failure.
  const line = (text: ReactNode, icon?: ReactNode, tone = 'text-foreground') => <SettingsGroup><SettingsRow icon={icon} description={<span className={tone}>{text}</span>}/></SettingsGroup>;
  // What a step asks, its question first and what it changes below.
  const asks = (question: ReactNode, change?: ReactNode) => <SettingsRow className="flex-col items-stretch gap-1 py-3.5">
    <p className="text-sm font-medium">{question}</p>
    {change && <p className="text-[13px] text-muted-foreground">{change}</p>}
  </SettingsRow>;
  const mustStop = current && running && <SettingsRow icon={<TriangleAlert className="text-warning"/>}
    description={<span className="text-foreground">{current.name} doit d’abord être éteint. Enregistrez vos documents avant de continuer.</span>}/>;
  const content = <div className="grid gap-4">
      {failure && line(failure, <CircleX className="text-destructive"/>, 'text-destructive')}
      {success && <div role="status">{line(success, <CircleCheck className="text-green-600 dark:text-green-400"/>)}</div>}

      {pending ? <SettingsGroup><SettingsRow className="flex-col items-center gap-3 py-7 text-center">
        <div role="status" aria-live="polite" className="grid justify-items-center gap-2">
          <Spinner className="size-7 text-primary"/>
          <p className="font-medium">{step.kind === 'save' ? 'Sauvegarde en cours…' : step.kind === 'restore' ? 'Restauration en cours…' : 'Suppression en cours…'}</p>
          <p className="text-sm text-muted-foreground">Laissez Osixia Atoll terminer. {current?.name} restera éteint.</p>
        </div>
      </SettingsRow></SettingsGroup>
      : loading ? line(<span className="flex items-center gap-2"><Spinner/>Recherche des sauvegardes…</span>, undefined, 'text-muted-foreground')
      : current && step.kind === 'list' ? <>
        {data?.available ? <>
          {data.points.length ? <SettingsGroup>
            {/* Restoring and deleting shown under the pointer, their place
                kept, as joining a Wi-Fi network. */}
            {data.points.map(point => <Item key={point.id} variant="outline" size="sm" className="group/backup">
              <ItemContent className="min-w-0">
                <ItemTitle className="max-w-full wrap-anywhere">{point.name}</ItemTitle>
                <ItemDescription>{date(point.created)}{replaced(point.name) && ' · l’état qui a été remplacé'}</ItemDescription>
              </ItemContent>
              <ItemActions className="shrink-0 gap-1">
                <Button variant="outline" size="sm" className={revealed} disabled={locked} onClick={() => changeStep({kind: 'restore', point})}><RotateCcw/>Restaurer</Button>
                <Hint label="Supprimer cette sauvegarde"><Button variant="ghost" size="icon-sm" className={revealed} disabled={locked} aria-label={`Supprimer la sauvegarde ${point.name} du ${date(point.created)}`} onClick={() => changeStep({kind: 'delete', point})}><Trash2/></Button></Hint>
              </ItemActions>
            </Item>)}
          </SettingsGroup> : line(<>Aucune sauvegarde de {current.name} pour l’instant.</>, <History/>)}
          <p className="flex justify-between gap-3 px-1 text-xs text-muted-foreground">
            <span>Conservées sur cet ordinateur : elles ne protègent pas d’une panne du disque, et leur place augmente avec vos changements.</span>
            {data.used >= 1e6 && <span className="shrink-0">Total : {space(data.used)}</span>}
          </p>
        </> : data ? line(data.reason) : <SettingsGroup><SettingsRow description={<span className="text-destructive">Les sauvegardes n’ont pas pu être lues.</span>}>
          <Button size="sm" onClick={() => setRevision(value => value + 1)}>Réessayer</Button>
        </SettingsRow></SettingsGroup>}
        {data?.simulated && <p className="px-1 text-xs text-muted-foreground">Démo : les sauvegardes sont simulées.</p>}
      </> : current && <SettingsGroup>
        {step.kind === 'save' ? <>
          <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
            <Label htmlFor={`${field}-name`}>Un nom pour la retrouver <span className="font-normal text-muted-foreground">(facultatif)</span></Label>
            <Input id={`${field}-name`} value={label} maxLength={80} placeholder="Avant mes changements" onChange={event => setLabel(event.target.value)}/>
          </SettingsRow>
          <SettingsRow description={`Les fichiers, logiciels et réglages de ${current.name} seront conservés ensemble.`}/>
        </> : step.kind === 'restore' ? <>
          {asks(<>Retrouver {current.name} comme dans « {step.point.name} », du {date(step.point.created)} ?</>,
            'Les fichiers, logiciels et réglages retrouveront leur état de ce moment. Les changements faits depuis seront remplacés.')}
          <SettingsRow description="Une sauvegarde « Avant restauration » conservera l’état actuel pour pouvoir annuler."/>
        </> : step.kind === 'delete' && asks(<>Supprimer « {step.point.name} », du {date(step.point.created)} ?</>,
          `Vous ne pourrez plus revenir à cet état. Le contenu actuel de ${current.name} sera conservé.`)}
        {mustStop}
      </SettingsGroup>}

      {!pending && <DialogFooter>
        {step.kind !== 'list' && <Button variant="ghost" onClick={() => changeStep({kind: 'list'})}>Annuler</Button>}
        {step.kind === 'list' && current && data?.available && !loading && <Button disabled={locked} onClick={() => changeStep({kind: 'save'})}><Plus/>Sauvegarder {current.name}</Button>}
        {step.kind !== 'list' && <Button variant={step.kind === 'save' ? 'default' : 'destructive'} disabled={locked || !data?.available} onClick={() => void execute()}>
          {step.kind === 'save' ? running ? 'Éteindre et sauvegarder' : 'Sauvegarder' : step.kind === 'restore' ? running ? 'Éteindre et restaurer' : 'Restaurer' : running ? 'Éteindre et supprimer' : 'Supprimer la sauvegarde'}
        </Button>}
      </DialogFooter>}
  </div>;
  if (inline) return content;

  return <Dialog open={open} onOpenChange={value => {
    if (pending) return;
    setOpen(value);
    if (value) { setStep({kind: 'list'}); setLabel(''); setFailure(''); setSuccess(''); }
  }}>
    <Hint label={compact ? hint ?? 'Sauvegardes' : undefined}>
    <DialogTrigger asChild><Button variant={triggerVariant} size={compact ? 'icon-sm' : 'sm'} className={triggerClassName} disabled={!current || locked}
      aria-label={compact ? `Sauvegardes de ${current?.name ?? ''}` : undefined}>
      <History/>{!compact && triggerLabel}
    </Button></DialogTrigger>
    </Hint>
    <DialogContent className="max-h-[85dvh] overflow-y-auto" style={accent(current?.color)} onEscapeKeyDown={event => { if (pending) event.preventDefault(); }} onPointerDownOutside={event => { if (pending) event.preventDefault(); }}>
      <DialogHeader>
        <DialogTitle className="flex items-center gap-2"><History className="size-5"/>Sauvegardes{current ? ` · ${current.name}` : ''}</DialogTitle>
        <DialogDescription>Gardez un état qui fonctionne pour pouvoir le retrouver plus tard.</DialogDescription>
      </DialogHeader>

      {content}
    </DialogContent>
  </Dialog>;
}

// The same backup workflow embedded in an islet’s page.
// The points kept before a restoration or a reset hold the state that was
// replaced (backups.BeforeRestore, backups.BeforeReset on the host).
const replaced = (name: string) => name === 'Avant restauration' || name === 'Avant réinitialisation';

export function BackupsPanel(props: {state: State; busy: boolean; run: Run; environment: string}) {
  return <BackupsDialog key={props.environment} {...props} inline/>;
}
