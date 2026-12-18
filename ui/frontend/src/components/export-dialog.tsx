import { useEffect, useId, useState } from 'react';
import { writableKey } from '@/components/usb-keys';
import { ChevronRight, LockKeyhole, Monitor, TriangleAlert, Usb, UserPlus } from 'lucide-react';
import { toast } from 'sonner';
import { api, type PolicyExport, type State, type TransferPerson, type TransferSelection } from '@/bridge';
import { CodeShown } from '@/components/code-shown';
import { DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { PasswordInput } from '@/components/password-input';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { Label } from '@/components/ui/label';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import { Spinner } from '@/components/ui/spinner';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { useAccountName } from '@/lib/account-name';
import { cn } from '@/lib/utils';

type Run = (action: () => Promise<void>) => Promise<void>;
type Mode = 'generated' | 'password' | 'clear';

// The export on a key, in four steps (ARCHITECTURE.md 8.6): what for, what
// goes, its protection, then the key. osixia-atoll-agent reads the spaces, writes
// the key and decides; the administrator code opens the closed spaces once
// for the whole export and is forgotten after it, never written in it.
export function ExportDialog(props: {state: State; busy: boolean; run: Run; done(): void}) {
  const [options, setOptions] = useState<TransferSelection | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let alive = true;
    void api().ReadExportOptions('', []).then(s => { if (alive) setOptions(s); }).catch(e => { if (alive) setError(String(e)); });
    return () => { alive = false; };
  }, []);
  if (!options) return <>
    <DialogHeader><DialogTitle>Exporter sur une clé</DialogTitle><DialogDescription role={error ? 'alert' : 'status'}>{error || 'Lecture des éléments disponibles…'}</DialogDescription></DialogHeader>
    <DialogFooter><Button variant="ghost" onClick={props.done}>Annuler</Button></DialogFooter>
  </>;
  return <ExportForm {...props} options={options}/>;
}

// The name shown, never sent: in a session added to a Linux, the account's
// (useAccountName), empty on our ISO.
const personName = (p: TransferPerson, account = '') => account || p.name || 'Personne';

export function ExportForm({state, busy, run, done, options}: {state: State; busy: boolean; run: Run; done(): void; options: TransferSelection}) {
  const id = useId();
  const [step, setStep] = useState(1);
  const [sources, setSources] = useState(options);
  const [opened, setOpened] = useState(false);
  const [opening, setOpening] = useState(false);
  const [asking, setAsking] = useState(false);
  const [openError, setOpenError] = useState('');
  const [administratorCode, setAdministratorCode] = useState('');
  const [mode, setMode] = useState<Mode>('generated');
  const [password, setPassword] = useState('');
  const [key, setKey] = useState('');
  const [exporting, setExporting] = useState(false);
  const [result, setResult] = useState<PolicyExport | null>(null);
  const account = useAccountName(state);
  const people = sources.people ?? [];
  const openPerson = (state.persons ?? []).find(p => p.open)?.id;
  const [selection, setSelection] = useState<TransferSelection>(() => ({purpose: 'restore', organization: true, computer: true, public_name: false, inventory_number: false, base_state: false,
    people: people.filter(p => p.key === openPerson).map(p => ({...p, secrets: []}))}));
  const model = selection.purpose === 'model';
  const closed = people.filter(p => p.recovery_required);
  const isClosed = (p: TransferPerson) => !!p.recovery_required && !opened;
  const recoveryRequired = selection.people.some(p => p.recovery_required && (p.settings || p.catalogs || p.secrets?.some(k => !k.startsWith('wifi:') && !k.startsWith('policy-catalog:')) || (p.islets?.length ?? 0) > 0));
  const copiesCurrent = !selection.base_state && selection.people.some(p => (p.islets?.length ?? 0) > 0);
  const keys = state.devices.filter(writableKey);
  const chosenKey = keys.find(k => k.id === key) ?? (keys.length === 1 ? keys[0] : undefined);
  const short = mode === 'password' && [...password].length < 8;
  // Each person then starts with an activation code given at the end,
  // whatever imports the export (ARCHITECTURE.md 8.6).
  const codes = !model && selection.people.length > 0 && !!selection.activation_codes;
  const chosen = (p: TransferPerson) => selection.people.find(c => c.key === p.key);
  const change = (p: TransferPerson, next: Partial<TransferPerson>) => setSelection(s => ({...s, people: s.people.map(c => c.key === p.key ? {...c, ...next} : c)}));
  // A closed space gives only its rules until it is opened.
  const fresh = (p: TransferPerson): TransferPerson => ({...p, settings: isClosed(p) ? false : p.settings, catalogs: isClosed(p) ? false : p.catalogs, islets: isClosed(p) ? [] : p.islets, secrets: []});
  const choose = (p: TransferPerson, on: boolean) => setSelection(s => ({...s, people: on ? (model ? [fresh(p)] : [...s.people, fresh(p)]) : s.people.filter(c => c.key !== p.key)}));
  const purpose = (next: string) => setSelection(s => ({...s, purpose: next as 'restore' | 'model', base_state: next === 'model', activation_codes: next === 'model' ? false : s.activation_codes, people: s.people.slice(0, next === 'model' ? 1 : undefined).map(p => ({...p, secrets: []}))}));

  const open = (event: React.FormEvent) => {
    event.preventDefault();
    if (!administratorCode || opening) return;
    setOpening(true);
    setOpenError('');
    api().ReadExportOptions(administratorCode, closed.map(p => p.key)).then(next => {
      setSources(next);
      setSelection(s => ({...s, people: s.people.map(c => { const n = next.people.find(p => p.key === c.key); return n ? {...n, policy: c.policy, settings: n.settings, catalogs: n.catalogs, secrets: []} : c; })}));
      setOpened(true);
      setAsking(false);
    }).catch(e => setOpenError(e instanceof Error ? e.message : String(e))).finally(() => setOpening(false));
  };

  const write = () => {
    if (!chosenKey) return;
    void run(async () => {
      setExporting(true);
      try {
        const exported = await api().ExportPolicy(chosenKey.id, mode === 'password' ? password : '', mode === 'clear', {...selection, activation_codes: codes}, recoveryRequired ? administratorCode : '', copiesCurrent);
        setAdministratorCode('');
        setPassword('');
        if (exported.code || exported.warning || exported.activations?.length) setResult(exported);
        else { toast.success(`Export enregistré sur ${chosenKey.name}.`); done(); }
      } finally { setExporting(false); }
    });
  };

  const header = (title: string, description?: string) => <DialogHeader>
    <span className="text-xs font-semibold text-muted-foreground">Étape {step} sur 4</span>
    <DialogTitle>{title}</DialogTitle>
    {description && <DialogDescription>{description}</DialogDescription>}
  </DialogHeader>;
  const footer = (next: React.ReactNode) => <DialogFooter className="sm:justify-between">
    {step === 1 ? <Button type="button" variant="ghost" onClick={done}>Annuler</Button> : <Button type="button" variant="ghost" disabled={busy} onClick={() => setStep(step - 1)}>Retour</Button>}
    {next}
  </DialogFooter>;

  if (result) {
    const activations = result.activations ?? [];
    const several = activations.length > 0;
    return <>
      <DialogHeader>
        <DialogTitle>Export enregistré sur la clé</DialogTitle>
        <DialogDescription>{result.code && several ? 'Gardez le code de l’export à part de la clé : il sera demandé pour l’importer. Remettez à chaque personne son code d’activation, séparément de la clé.'
          : result.code ? 'Notez ce code et gardez-le à part de la clé : il sera demandé pour l’importer.'
          : several ? 'Remettez à chaque personne son code d’activation, séparément de la clé. Elle choisira ensuite son code de déverrouillage.'
          : `Dossier ${result.path.split('/').pop()}`}</DialogDescription>
      </DialogHeader>
      {result.warning && <Alert><TriangleAlert/><AlertDescription>{result.warning}</AlertDescription></Alert>}
      <div className="grid gap-5">
        {result.code && <CodeShown code={result.code} label="Code de l’export"/>}
        {activations.map(activation => <div key={activation.person} className="grid gap-2"><p className="text-sm font-medium">{activation.name}</p><CodeShown code={activation.code} label={`Code d’activation de ${activation.name}`}/></div>)}
      </div>
      {(result.code || several) && <p className="text-sm text-muted-foreground">{result.code && !several ? 'Il ne sera plus affiché après la fermeture.' : 'Ces codes ne seront plus affichés après la fermeture.'}</p>}
      <DialogFooter><Button onClick={done}>{result.code && !several ? 'J’ai noté le code' : several ? 'J’ai noté les codes' : 'Fermer'}</Button></DialogFooter>
    </>;
  }

  if (exporting) return <>
    <DialogHeader>
      <div className="flex items-center gap-3"><Spinner className="size-6"/><DialogTitle>Export en cours…</DialogTitle></div>
      <DialogDescription role="status">Ne retirez pas la clé {chosenKey?.name}.</DialogDescription>
    </DialogHeader>
    <DialogFooter><CancelExport/></DialogFooter>
  </>;

  if (step === 1) return <>
    {header('Exporter sur une clé', 'Pour quoi faire ?')}
    <RadioGroup aria-label="Usage de l’export" value={selection.purpose} onValueChange={purpose} className="gap-2">
      {([['restore', Monitor, 'Reprendre un poste', 'Tout retrouver sur un autre ordinateur : les personnes, leurs îlots et leurs réglages.'],
        ['model', UserPlus, 'Préparer un modèle', 'Partir de l’environnement d’une personne pour en créer une nouvelle.']] as const).map(([value, Icon, title, text]) =>
        <Label key={value} htmlFor={`${id}-${value}`} className={cn('flex cursor-pointer items-center gap-3 rounded-2xl bg-foreground/[0.045] px-4 py-3 font-normal', selection.purpose === value && 'ring-1 ring-primary/60 bg-primary/10')}>
          <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-primary/15 text-primary"><Icon className="size-4"/></span>
          <span className="grid flex-1 gap-0.5"><span className="text-sm font-medium">{title}</span><span className="text-[13px] text-muted-foreground">{text}</span></span>
          <RadioGroupItem id={`${id}-${value}`} value={value}/>
        </Label>)}
    </RadioGroup>
    {footer(<Button type="button" onClick={() => setStep(2)}>Continuer</Button>)}
  </>;

  if (step === 2) {
    const nothing = !selection.organization && !selection.computer && selection.people.length === 0;
    return <>
      {header('Que voulez-vous exporter ?')}
      <div className="grid max-h-[55dvh] auto-rows-max gap-4 overflow-y-auto pr-1">
        <SettingsGroup>
          <SwitchRow id={`${id}-org`} title="Organisation" description="Nom, logo, assistance, catalogue." checked={selection.organization} onChange={organization => setSelection(s => ({...s, organization}))}/>
        </SettingsGroup>
        <SettingsGroup>
          <ComputerRows id={id} selection={selection} setSelection={setSelection}/>
        </SettingsGroup>
        {people.length > 0 && <div className="grid gap-2">
          {closed.length > 0 && !opened && <SettingsGroup>
            <SettingsRow icon={<LockKeyhole/>} title={`Espaces fermés : ${closed.map(p => personName(p, account)).join(', ')}`} description="Ouvrez-les pour choisir leurs îlots, leurs réglages et leurs accès.">
              {!asking && <Button size="sm" onClick={() => setAsking(true)}>Ouvrir</Button>}
            </SettingsRow>
            {asking && <form onSubmit={open} className="grid gap-2 px-4 pb-4 pl-12">
              <Label htmlFor={`${id}-admin`}>Code administrateur</Label>
              <div className="flex gap-2"><PasswordInput id={`${id}-admin`} autoFocus autoComplete="off" value={administratorCode} disabled={opening} onChange={e => setAdministratorCode(e.target.value)}/><Button type="submit" disabled={opening || !administratorCode}>{opening && <Spinner/>}Ouvrir</Button></div>
              <p className={cn('text-sm', openError ? 'text-destructive' : 'text-muted-foreground')} role={openError ? 'alert' : undefined}>{openError || 'Demandé une seule fois pour cet export, puis oublié ; il n’est pas enregistré dans l’export.'}</p>
            </form>}
          </SettingsGroup>}
          {/* A model starts from one person: the radio on her row, as the
              switch of an export that takes several. */}
          <RadioGroup className="contents" aria-label="Personne du modèle" value={model ? selection.people[0]?.key ?? '' : ''} onValueChange={key => { const p = people.find(c => c.key === key); if (p) choose(p, true); }}>
          <SettingsGroup>
            {people.map(p => <PersonRows key={p.key} id={`${id}-${p.key}`} person={p} account={account} chosen={chosen(p)} closed={isClosed(p)} model={model} you={p.key === openPerson}
              choose={on => choose(p, on)} change={next => change(p, next)}/>)}
            {model && selection.people.length > 0 && selection.people.some(p => (p.islets?.length ?? 0) > 0) && <SettingsRow title="Partir de">
              <ToggleGroup type="single" variant="outline" size="sm" value={selection.base_state ? 'base' : 'current'} aria-label="État des îlots" onValueChange={v => { if (v) setSelection(s => ({...s, base_state: v === 'base'})); }}>
                <ToggleGroupItem value="base">Leur état de base</ToggleGroupItem>
                <ToggleGroupItem value="current">Leur état actuel</ToggleGroupItem>
              </ToggleGroup>
            </SettingsRow>}
          </SettingsGroup>
          </RadioGroup>
        </div>}
        {copiesCurrent && <Alert><TriangleAlert/><AlertDescription>Dans leur état actuel, les îlots exportent aussi leurs documents, mots de passe et sessions ouvertes. Ils seront fermés avant la copie : enregistrez d’abord votre travail.</AlertDescription></Alert>}
      </div>
      {footer(<Button type="button" disabled={nothing || (model && selection.people.length !== 1)} onClick={() => setStep(3)}>Continuer</Button>)}
    </>;
  }

  if (step === 3) return <>
    {header('Protéger l’export')}
    <div className="grid gap-2">
      <Label id={`${id}-p`}>Protection</Label>
      <ToggleGroup type="single" variant="outline" size="sm" value={mode} aria-labelledby={`${id}-p`} className="w-fit" onValueChange={v => { if (v) { setMode(v as Mode); setPassword(''); } }}>
        <ToggleGroupItem value="generated">Générer un code</ToggleGroupItem>
        <ToggleGroupItem value="password">Choisir un mot de passe</ToggleGroupItem>
        <ToggleGroupItem value="clear">Sans protection</ToggleGroupItem>
      </ToggleGroup>
    </div>
    {mode === 'generated' && <p className="text-sm text-muted-foreground">Un code propre à cet export vous sera donné à la fin. Il sera demandé pour l’importer.</p>}
    {mode === 'password' && <div className="grid gap-2">
      <Label htmlFor={`${id}-pw`}>Mot de passe de l’export</Label>
      <PasswordInput id={`${id}-pw`} autoComplete="new-password" value={password} maxLength={256} onChange={e => setPassword(e.target.value)}/>
      <p className={cn('text-sm', password && short ? 'text-destructive' : 'text-muted-foreground')}>8 caractères au moins, différent du code administrateur et des codes de déverrouillage.</p>
    </div>}
    {!model && selection.people.length > 0 && <div className="flex items-start gap-3">
      <Checkbox id={`${id}-codes`} className="mt-0.5" checked={!!selection.activation_codes} onCheckedChange={on => setSelection(s => ({...s, activation_codes: on === true}))}/>
      <div className="grid gap-1">
        <Label htmlFor={`${id}-codes`}>Exporter avec un code d’activation</Label>
        <p className="text-sm text-muted-foreground">Chaque personne commencera par son code d’activation, donné à la fin, et ce qui est à elle restera protégé par ce code.</p>
      </div>
    </div>}
    {mode === 'clear' && <Alert><TriangleAlert/><AlertDescription>{codes ? 'Sans protection, qui trouve la clé lit les réglages et les autorisations des personnes.' : 'Sans protection, qui trouve la clé lit les réglages et peut utiliser les accès exportés.'}</AlertDescription></Alert>}
    {footer(<Button type="button" disabled={short} onClick={() => setStep(4)}>Continuer</Button>)}
  </>;

  return <>
    {header('Sur quelle clé ?', (mode === 'generated' ? 'Protégé par un code généré' : mode === 'password' ? 'Protégé par votre mot de passe' : 'Sans protection') + (codes ? ', avec un code d’activation par personne.' : '.'))}
    {keys.length === 0
      ? <p className="flex items-center gap-2 text-sm text-muted-foreground"><Usb className="size-4"/>Branchez une clé USB.</p>
      : <RadioGroup aria-label="Clé" value={chosenKey?.id ?? ''} onValueChange={setKey} className="gap-0 overflow-hidden rounded-2xl bg-foreground/[0.045]">
        {keys.map(k => <Label key={k.id} htmlFor={`${id}-${k.id}`} className="flex cursor-pointer items-center gap-3 px-4 py-3 font-normal [&+&]:border-t">
          <RadioGroupItem id={`${id}-${k.id}`} value={k.id}/><Usb className="size-4 text-muted-foreground"/><span className="text-sm font-medium">{k.name}</span>
        </Label>)}
      </RadioGroup>}
    {footer(<Button type="button" variant={mode === 'clear' ? 'outline' : 'default'} disabled={busy || !chosenKey} onClick={write}>
      {copiesCurrent ? 'Fermer les îlots et exporter' : mode === 'clear' ? 'Exporter sans protection' : 'Exporter'}
    </Button>)}
  </>;
}

// The settings of the computer, then, unfolded as a person is, its name
// and its inventory number, each chosen apart.
function ComputerRows({id, selection, setSelection}: {id: string; selection: TransferSelection; setSelection: React.Dispatch<React.SetStateAction<TransferSelection>>}) {
  const [unfolded, setUnfolded] = useState(false);
  const summary = !selection.computer ? 'Pas exportés'
    : selection.public_name && selection.inventory_number ? 'Avec son nom et son numéro d’inventaire'
    : selection.public_name ? 'Avec son nom, sans son numéro d’inventaire'
    : selection.inventory_number ? 'Avec son numéro d’inventaire, sans son nom'
    : 'Sans son nom ni son numéro d’inventaire';
  return <Collapsible open={selection.computer && unfolded} onOpenChange={setUnfolded}>
    <SettingsRow title="Réglages de l’ordinateur" description={summary}>
      {selection.computer && <CollapsibleTrigger asChild><Button type="button" size="icon" variant="ghost" aria-label="Détails des réglages de l’ordinateur"><ChevronRight className={cn('transition-transform', unfolded && 'rotate-90')}/></Button></CollapsibleTrigger>}
      <Switch aria-label="Exporter les réglages de l’ordinateur" checked={selection.computer} onCheckedChange={computer => setSelection(s => ({...s, computer, public_name: computer && s.public_name, inventory_number: computer && s.inventory_number}))}/>
    </SettingsRow>
    {selection.computer && <CollapsibleContent>
      <SwitchRow sub id={`${id}-name`} title="Reprendre le nom de l’ordinateur" checked={selection.public_name} onChange={public_name => setSelection(s => ({...s, public_name}))}/>
      <SwitchRow sub id={`${id}-inv`} title="Reprendre le numéro d’inventaire" checked={selection.inventory_number} onChange={inventory_number => setSelection(s => ({...s, inventory_number}))}/>
    </CollapsibleContent>}
  </Collapsible>;
}

// A person: chosen or not, then, unfolded, what of them goes.
function PersonRows({id, person: p, account, chosen, closed, model, you, choose, change}: {
  id: string; person: TransferPerson; account: string; chosen?: TransferPerson; closed: boolean; model: boolean; you: boolean; choose(on: boolean): void; change(next: Partial<TransferPerson>): void;
}) {
  const [unfolded, setUnfolded] = useState(false);
  const islets = p.islets ?? [];
  const secrets = p.secrets ?? [];
  const summary = !chosen ? (closed ? 'Pas exportée · espace fermé' : 'Pas exportée')
    : closed ? 'Autorisations seulement'
    : [chosen.policy && 'autorisations', chosen.settings && 'préférences', chosen.catalogs && 'catalogues d’îlots', (chosen.islets?.length ?? 0) > 0 && `${chosen.islets?.length} îlot${(chosen.islets?.length ?? 0) > 1 ? 's' : ''}`, (chosen.secrets?.length ?? 0) > 0 ? `${chosen.secrets?.length} accès` : secrets.length > 0 && 'sans accès'].filter(Boolean).join(', ') || 'Rien';
  return <Collapsible open={!!chosen && unfolded} onOpenChange={setUnfolded}>
    <SettingsRow title={<span className="flex items-center gap-2">{personName(p, account)}{you && <Badge variant="secondary">Session en cours</Badge>}</span>} description={summary}>
      {chosen && <CollapsibleTrigger asChild><Button type="button" size="icon" variant="ghost" aria-label={`Détails de ${personName(p, account)}`}><ChevronRight className={cn('transition-transform', unfolded && 'rotate-90')}/></Button></CollapsibleTrigger>}
      {model ? <RadioGroupItem value={p.key} aria-label={`Partir de ${personName(p, account)}`}/> : <Switch aria-label={`Exporter ${personName(p, account)}`} checked={!!chosen} onCheckedChange={choose}/>}
    </SettingsRow>
    {chosen && <CollapsibleContent>
      <SwitchRow sub id={`${id}-policy`} title="Autorisations" checked={!!chosen.policy} onChange={policy => change({policy})}/>
      {!closed && p.settings && <SwitchRow sub id={`${id}-settings`} title="Préférences" checked={!!chosen.settings} onChange={settings => change({settings})}/>}
      {!closed && p.catalogs && <SwitchRow sub id={`${id}-catalogs`} title="Catalogues d’îlots" checked={!!chosen.catalogs} onChange={catalogs => change({catalogs})}/>}
      {!closed && islets.length > 0 && <SettingsRow className="pl-11" description="Les documents sont dans les îlots : ils partent avec un îlot dans son état actuel."/>}
      {!closed && islets.map(islet => <SwitchRow sub key={islet} id={`${id}-${islet}`} title={p.islet_names?.[islet] || 'Îlot'} checked={!!chosen.islets?.includes(islet)}
        onChange={on => change({islets: on ? [...(chosen.islets ?? []), islet] : (chosen.islets ?? []).filter(v => v !== islet)})}/>)}
      {!closed && secrets.length > 0 && <SettingsRow className="pl-11" description="Accès à transmettre : les connexions et les jetons non choisis ne seront pas copiés."/>}
      {!closed && secrets.map(secret => <SwitchRow sub key={secret} id={`${id}-${secret}`} title={p.secret_names?.[secret] || 'Accès enregistré'} checked={!!chosen.secrets?.includes(secret)}
        onChange={on => change({secrets: on ? [...(chosen.secrets ?? []), secret] : (chosen.secrets ?? []).filter(v => v !== secret)})}/>)}
    </CollapsibleContent>}
  </Collapsible>;
}

function SwitchRow({id, title, description, checked, onChange, sub = false}: {id: string; title: React.ReactNode; description?: string; checked: boolean; onChange(on: boolean): void; sub?: boolean}) {
  return <SettingsRow whole htmlFor={id} title={title} description={description} className={sub ? 'pl-11' : undefined}>
    <Switch id={id} checked={checked} onCheckedChange={onChange}/>
  </SettingsRow>;
}

function CancelExport() {
  const [requested, setRequested] = useState(false);
  return <Button type="button" variant="ghost" disabled={requested} onClick={() => { setRequested(true); void api().CancelPolicyTransfer().catch(error => { setRequested(false); toast.error(String(error)); }); }}>
    {requested ? 'Annulation en cours…' : 'Annuler l’export'}
  </Button>;
}
