import { useEffect, useId, useState, type ReactNode } from 'react';
import { BadgeCheck, Building2, CircleX, FileDown, Plus, ShieldAlert, Usb, WandSparkles } from 'lucide-react';
import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';
import { api, onIsletProgress, type CatalogCandidate, type CatalogIslet, type CatalogIslets, type IsletFile, type IsletPreview, type IsletProgress, type IsletSources, type State } from '@/bridge';
import { Button } from '@/components/ui/button';
import { useReserved } from '@/components/admin';
import { Dialog, DialogChoice, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/dialog';
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from '@/components/ui/item';
import { SettingsChoice, SettingsChoices, SettingsGroup, SettingsLabel, SettingsRow } from '@/components/settings-group';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { Spinner } from '@/components/ui/spinner';
import { IsletGlyph } from '@/components/islet-glyph';
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty';

type Step = {kind: 'fallback'; islet: CatalogIslet} | {kind: 'source'} | {kind: 'catalog'} | {kind: 'choose'} | {kind: 'preview'; preview: IsletPreview} | {kind: 'adding'; from: 'catalog' | 'choose'}
  | {kind: 'trust'} | {kind: 'trust-confirm'; candidate: CatalogCandidate};

// The keys are searched again while the list shows: a key plugged in shows its
// files without anything to click.
const searchEvery = 3000;

export const size = (bytes: number) => bytes >= 1e9
  ? `${new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 1}).format(bytes / 1e9)} Go`
  : `${Math.max(1, Math.round(bytes / 1e6))} Mo`;

const phases: Record<IsletProgress['phase'], string> = {downloading: 'Téléchargement…', copying: 'Copie…', checking: 'Vérification…', finishing: 'Dernières préparations…'};

// What the file of an islet keeps the person from doing, told before it is
// added (ARCHITECTURE.md 11.2): only the administrator can lift it then.
const limitsText = ({noReset, noRemoval}: {noReset?: boolean; noRemoval?: boolean}) => noReset || noRemoval
  ? `Une fois ajouté, seul l’administrateur pourra ${noReset && noRemoval ? 'retirer ou réinitialiser' : noRemoval ? 'retirer' : 'réinitialiser'} cet îlot.` : '';

const sameFile = (a: IsletFile | null, b: IsletFile) => !!a && a.local === b.local && a.busId === b.busId && a.path === b.path;

// Asked from the view « Afficher » of the bar, too small for the dialog: the
// full window opens on home, and the first dialog drawn there opens with it.
// Forgotten if the full window does not open.
let addAsked = false;
export async function addIsletInFullWindow() {
  addAsked = true;
  try { await api().Expand('home'); } catch { addAsked = false; }
}

// What shows where the islets would be, before the first: home, and the view
// « Afficher » of the bar, which gives its own action (action) since the
// dialog needs the full window (addIsletInFullWindow). Nothing to do when the administrator forbids
// adding one.
export function FirstIslet({state, action}: {state: State; action?: ReactNode}) {
  return <Empty className="border">
    <EmptyHeader>
      <EmptyMedia variant="icon"><IsletGlyph state={state} sober="add" gradient/></EmptyMedia>
      <EmptyTitle>Ajoutez votre premier îlot</EmptyTitle>
      <EmptyDescription>Un îlot garde à part ce que vous y faites : le perso, le travail, Internet, chacun de son côté.</EmptyDescription>
    </EmptyHeader>
    {!state.isletChangesRefused && <EmptyContent>{action ?? <AddIsletDialog state={state} prominent/>}</EmptyContent>}
  </Empty>;
}

// Adds an islet, from those proposed or from a file, on a key or waiting on this
// computer. A source the policy closes stays in sight, greyed. What the file
// says of itself shows before anything is copied; one nobody we trust vouches for
// says so at this moment, when the answer changes something.
// trigger replaces the button that opens it, such as the entry of the menu
// while there is no islet.
export function AddIsletDialog({state, prominent = false, trigger}: {state: State; prominent?: boolean; trigger?: ReactNode}) {
  const [open, setOpen] = useState(false);
  // Adding an islet is reserved: the code first, when the mode is closed.
  const reserved = useReserved(state);
  const [step, setStep] = useState<Step>({kind: 'source'});
  const [sources, setSources] = useState<IsletSources | null>(null);
  const [files, setFiles] = useState<IsletFile[] | null>(null);
  const [available, setAvailable] = useState(true);
  const [unreadable, setUnreadable] = useState<string[]>([]);
  const [file, setFile] = useState<IsletFile | null>(null);
  const [failure, setFailure] = useState('');
  const [reading, setReading] = useState(false);
  const [progress, setProgress] = useState<IsletProgress | null>(null);
  const [proposed, setProposed] = useState<CatalogIslets | null>(null);
  // The tag chosen for an islet of a catalog, by source/id: latest without.
  const [chosen, setChosen] = useState<Record<string, string>>({});
  const [reload, setReload] = useState(0);
  const [address, setAddress] = useState('');
  const [token, setToken] = useState('');
  const id = useId();
  // Nothing to propose: no catalog has an islet, and the first that could not
  // be read says why.
  const nothing = !!proposed && proposed.catalogs.every(group => !group.islets.length) && !proposed.catalogs.some(group => group.removable);
  const catalogFailure = proposed?.catalogs.find(group => group.failure)?.failure ?? failure;

  useEffect(() => {
    if (!open) return;
    api().IsletSources().then(setSources).catch(cause => setFailure(cause instanceof Error ? cause.message : String(cause)));
  }, [open]);
  useEffect(() => {
    if (!open || step.kind !== 'choose') return;
    let stopped = false;
    let timer = 0;
    const search = async () => {
      try {
        const found = await api().IsletFiles();
        if (stopped) return;
        setFiles(found.files); setUnreadable(found.unreadable); setAvailable(found.available);
      } catch (cause) {
        if (stopped) return;
        setFiles(current => current ?? []);
        setFailure(cause instanceof Error ? cause.message : String(cause));
      }
      if (!stopped) timer = window.setTimeout(() => void search(), searchEvery);
    };
    void search();
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [open, step.kind]);
  // The catalogs are read when the person looks, never in the background.
  useEffect(() => {
    if (!open || step.kind !== 'catalog') return;
    let stopped = false;
    setProposed(null);
    api().CatalogIslets()
      .then(found => { if (!stopped) setProposed(found); })
      .catch(cause => { if (!stopped) { setProposed({available: true, canTrust: false, catalogs: []}); setFailure(cause instanceof Error ? cause.message : String(cause)); } });
    return () => { stopped = true; };
  }, [open, step.kind, reload]);
  useEffect(() => { if (files && file && !files.some(f => sameFile(file, f))) setFile(null); }, [files, file]);
  useEffect(() => onIsletProgress(setProgress), []);

  const reset = () => { setStep({kind: 'source'}); setFiles(null); setFile(null); setFailure(''); setProgress(null); setProposed(null); setChosen({}); setAddress(''); setToken(''); };
  const change = (next: boolean) => {
    // An islet being added stops by its own button: closing would hide it.
    if (step.kind === 'adding' || (reading && (step.kind === 'trust' || step.kind === 'trust-confirm'))) return;
    if (next && !open) { reserved.guard(() => show(true)); return; }
    show(next);
  };
  const show = (next: boolean) => {
    setOpen(next);
    if (!next) reset();
  };
  // Through change, the code asked first when adding is reserved.
  useEffect(() => {
    if (!addAsked) return;
    addAsked = false;
    change(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once, at its drawing
  }, []);
  const preview = async () => {
    if (!file) return;
    setReading(true); setFailure('');
    try { setStep({kind: 'preview', preview: await api().PreviewIslet(file)}); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); }
    finally { setReading(false); }
  };
  const add = async () => {
    if (!file) return;
    setStep({kind: 'adding', from: 'choose'}); setFailure(''); setProgress(null);
    try {
      await api().AddIslet(file);
      setOpen(false);
      reset();
    } catch (cause) {
      setStep({kind: 'choose'});
      setFailure(cause instanceof Error ? cause.message : String(cause));
    }
  };
  const addProposed = async (islet: CatalogIslet, confirmed = false) => {
    if (islet.emulated && !confirmed) { setStep({kind: 'fallback', islet}); return; }
    setStep({kind: 'adding', from: 'catalog'}); setFailure(''); setProgress(null);
    const tagged = islet.tags.find(t => t.tag === chosen[`${islet.source}/${islet.id}`]);
    try {
      await api().AddCatalogIslet(islet.source, islet.id, tagged?.version ?? islet.version, tagged?.tag ?? '');
      setOpen(false);
      reset();
    } catch (cause) {
      setStep({kind: 'catalog'});
      setFailure(cause instanceof Error ? cause.message : String(cause));
    }
  };
  // A private server must be shown before it receives any credentials.
  const readCatalog = async (challenge = '') => {
    setReading(true); setFailure('');
    try { setStep({kind: 'trust-confirm', candidate: await api().PreviewCatalog(address.trim(), challenge, challenge ? token.trim() : '')}); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); }
    finally { setReading(false); }
  };
  const trust = async (id: string) => {
    setReading(true); setFailure('');
    try { await api().TrustCatalog(id, token.trim()); setAddress(''); setToken(''); setStep({kind: 'catalog'}); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); }
    finally { setReading(false); }
  };
  const forget = async (url: string) => {
    setReading(true); setFailure('');
    try { await api().ForgetCatalog(url); setReload(n => n + 1); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); }
    finally { setReading(false); }
  };
  const create = async () => {
    setReading(true); setFailure('');
    try { await api().StartIsletCreator(); change(false); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); }
    finally { setReading(false); }
  };
  // A sentence alone in the row of a group, in its tone.
  const line = (text: ReactNode, icon?: ReactNode, tone = 'text-foreground') => <SettingsGroup><SettingsRow icon={icon} description={<span className={tone}>{text}</span>}/></SettingsGroup>;
  const percent = progress && progress.total > 0 ? Math.min(100, Math.round(progress.done / progress.total * 100)) : 0;

  return <>{reserved.dialog}<Dialog open={open} onOpenChange={change}>
    <DialogTrigger asChild>
      {/* Prominent alone, for the first islet; else a band in dashes under
          the archipelagos, as the target « Nouvel archipel », and lit as it is under a card, outside the
          cards being moved (a dashed tile at the end of each archipelago
          was tried and given up: it disturbed moving the cards). */}
      {trigger ?? (prominent
        ? <Button><Plus/>Ajouter</Button>
        : <Button variant="ghost" className="h-auto min-h-24 w-full gap-2 rounded-2xl border-2 border-dashed font-normal text-muted-foreground hover:border-primary hover:bg-primary/5 hover:text-foreground focus-visible:border-primary dark:hover:bg-primary/5"><IsletGlyph state={state} sober="add" gradient/>Ajouter un îlot</Button>)}
    </DialogTrigger>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Ajouter un îlot</DialogTitle>
        <DialogDescription>
          {step.kind === 'source' && 'D’où vient-il ?'}
          {step.kind === 'catalog' && (proposed && proposed.catalogs.length > 1 ? 'Les îlots proposés par vos catalogues.' : `Les îlots proposés par ${sources?.catalog ?? 'vos catalogues'}.`)}
          {step.kind === 'trust' && 'Collez l’adresse du catalogue pour voir ce qu’il propose.'}
          {step.kind === 'trust-confirm' && (step.candidate.private ? 'Ce catalogue demande un jeton d’accès.' : 'Voici ce que ce catalogue annonce.')}
          {step.kind === 'choose' && 'Choisissez le fichier de l’îlot.'}
          {step.kind === 'preview' && 'Voici ce que ce fichier annonce.'}
          {step.kind === 'fallback' && 'Un fonctionnement plus lent sur cet ordinateur.'}
          {step.kind === 'adding' && 'Vous pouvez continuer à travailler pendant ce temps.'}
        </DialogDescription>
      </DialogHeader>

      {/* Each step in the rows of a group, as the pages. */}
      {step.kind === 'source' && <SettingsGroup>
        <DialogChoice icon={reading ? <Spinner/> : <WandSparkles/>} title="Créer un îlot" disabled={!sources || sources.filesDisabled || reading} onClick={() => void create()}
          text={sources?.filesDisabled ? 'Désactivé.' : reading ? 'Ouverture de l’outil de création…' : 'Préparer le vôtre avec l’outil de création.'}/>
        <DialogChoice icon={sources?.managed ? <Building2/> : <OsixiaAtollLogo/>} title={<span className="break-words">Depuis {sources?.catalog ?? 'un catalogue'}</span>} disabled={!sources}
          text="Des îlots prêts à l’emploi." onClick={() => setStep({kind: 'catalog'})}/>
        <DialogChoice icon={<FileDown/>} title="Depuis un fichier" disabled={!sources} onClick={() => setStep({kind: 'choose'})}
          text={<span className="break-words">{sources?.filesDisabled ? (sources.managed ? `Seulement un îlot de ${sources.catalog}.` : 'Seulement un îlot vérifié.') : 'Sur une clé USB ou cet ordinateur.'}</span>}/>
      </SettingsGroup>}

      {step.kind === 'catalog' && proposed === null && line(<span className="flex items-center gap-2"><Spinner/>Lecture des îlots proposés…</span>, undefined, 'text-muted-foreground')}
      {step.kind === 'catalog' && proposed !== null && nothing && <SettingsGroup><SettingsRow icon={sources?.managed ? <Building2/> : <OsixiaAtollLogo/>}
        title={catalogFailure ? 'Liste indisponible' : 'Rien à ajouter pour le moment'} description={catalogFailure || 'Les îlots proposés s’afficheront ici dès qu’il y en aura.'}/></SettingsGroup>}
      {step.kind === 'catalog' && proposed !== null && !nothing && <div className="grid max-h-80 gap-3 overflow-y-auto">
        {proposed.catalogs.filter(group => group.islets.length || group.failure || group.removable).map(group => <section key={group.source} className="grid gap-2">
          {(group.removable || proposed.catalogs.length > 1) && <SettingsLabel className="flex items-center justify-between gap-2">
            <span className="break-words">{group.name}</span>
            {group.removable && <Button variant="outline" size="sm" disabled={reading} onClick={() => void forget(group.url)}>Ne plus utiliser</Button>}
          </SettingsLabel>}
          {(group.failure || !group.islets.length) && line(group.failure || 'Rien à ajouter pour le moment.', undefined, 'text-muted-foreground')}
          {!!group.islets.length && <SettingsGroup>
            {/* « Ajouter » shown under the pointer, its place kept. */}
            {group.islets.map(islet => {
              // The version its tag names: what it takes and follows after.
              const key = `${islet.source}/${islet.id}`;
              const tagged = islet.tags.find(t => t.tag === chosen[key]);
              const shown = tagged ?? islet;
              return <Item key={`${key}/${islet.version}`} variant="outline" size="sm" className="group/proposed">
              <ItemContent className="min-w-0">
                <ItemTitle className="break-words">{islet.name}</ItemTitle>
                {islet.description && <ItemDescription className="line-clamp-none break-words">{islet.description}</ItemDescription>}
                <ItemDescription>{islet.system === 'windows' ? 'Windows' : 'Linux'} · {size(shown.size)} {shown.here ? 'déjà téléchargé' : group.computer && !shown.download ? 'à copier' : 'à télécharger'}</ItemDescription>
                {limitsText(shown) && <ItemDescription className="line-clamp-none text-foreground">{limitsText(shown)}</ItemDescription>}
              </ItemContent>
              <ItemActions>
                {!!islet.tags.length && <Select value={tagged?.tag ?? 'latest'} onValueChange={tag => setChosen(was => ({...was, [key]: tag}))}>
                  <SelectTrigger aria-label={`Version de ${islet.name}`} className="h-8 w-40"><SelectValue/></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="latest">La plus récente</SelectItem>
                    {islet.tags.map(t => <SelectItem key={t.tag} value={t.tag}>Version {t.tag}</SelectItem>)}
                  </SelectContent>
                </Select>}
                {/* Already here, one islet more of it, nothing downloaded. */}
                <Button size="sm" className="opacity-0 transition-opacity group-hover/proposed:opacity-100 group-focus-within/proposed:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100" onClick={() => void addProposed(islet)}>Ajouter</Button>
              </ItemActions>
            </Item>;
            })}
          </SettingsGroup>}
        </section>)}
      </div>}

      {step.kind === 'trust' && <SettingsGroup><SettingsRow className="flex-col items-stretch gap-3 py-3.5">
        <div className="grid gap-1.5">
          <Label htmlFor={`${id}-address`}>Adresse du catalogue</Label>
          <Input id={`${id}-address`} value={address} disabled={reading} onChange={event => setAddress(event.target.value)} placeholder="islets.exemple.fr" autoComplete="off" spellCheck={false}/>
        </div>
      </SettingsRow></SettingsGroup>}

      {step.kind === 'trust-confirm' && <SettingsGroup>
        <SettingsRow title={<bdi className="break-all">{step.candidate.host}</bdi>}
          description="C’est votre première connexion. Vérifiez l’adresse auprès de l’éditeur."/>
        {step.candidate.private ? <SettingsRow className="flex-col items-stretch gap-2 py-3.5">
          <Label htmlFor={`${id}-token`}>Jeton d’accès</Label>
          <Input id={`${id}-token`} type="password" value={token} disabled={reading} onChange={event => setToken(event.target.value)} autoComplete="off" spellCheck={false}/>
          <p className="text-sm text-muted-foreground">Ce serveur recevra votre jeton pour vous montrer le catalogue.</p>
        </SettingsRow> : <>
          <SettingsRow title={<bdi className="break-words">{step.candidate.name}</bdi>}
            description={`${step.candidate.islets === 0 ? 'Aucun îlot proposé pour le moment' : step.candidate.islets === 1 ? '1 îlot proposé' : `${step.candidate.islets} îlots proposés`} · éditeur « ${step.candidate.publisher} »`}/>
          {step.candidate.examples.length > 0 && <SettingsRow description={<bdi className="break-words">{step.candidate.examples.join(' · ')}</bdi>}/>}
          <SettingsRow icon={<ShieldAlert className="text-warning"/>} title="Connaissez-vous cet éditeur ?"
            description="En ajoutant ce catalogue, vous lui faites confiance pour ses îlots et leurs mises à jour."/>
        </>}
      </SettingsGroup>}

      {step.kind === 'choose' && <div className="grid gap-3">
        {!available && line('L’ajout d’un îlot n’est pas disponible ici.', undefined, 'text-muted-foreground')}
        {available && files === null && line(<span className="flex items-center gap-2"><Spinner/>Recherche des fichiers…</span>, undefined, 'text-muted-foreground')}
        {available && files?.length === 0 && <SettingsGroup><SettingsRow icon={<Usb/>} title="Aucun fichier trouvé"
          description="Branchez la clé USB qui contient votre îlot. Un îlot se prépare sur un autre ordinateur, puis se copie sur une clé."/></SettingsGroup>}
        {(!!files?.length || unreadable.length > 0) && <SettingsChoices value={file && files ? files.findIndex(f => sameFile(file, f)).toString() : ''} onValueChange={value => files && setFile(files[Number(value)])}>
          {files?.map((f, index) => <SettingsChoice key={`${f.busId}/${f.path}`} id={`${id}-${index}`} value={index.toString()}
            title={<span className="break-all">{f.name}</span>} description={<span className="break-all">Sur {f.device} · {size(f.size)}</span>}/>)}
          {unreadable.map(name => <SettingsRow key={name} description={`${name} ne peut pas être lu ici : son format n’est pas reconnu.`}/>)}
        </SettingsChoices>}
      </div>}

      {step.kind === 'fallback' && <SettingsGroup><SettingsRow title={step.islet.name} description="Mode de dépannage : cet îlot est prévu pour un autre type d’ordinateur. Son ouverture et ses applications peuvent être beaucoup plus lentes."/></SettingsGroup>}
      {step.kind === 'preview' && <SettingsGroup>
        <SettingsRow title={<span className="break-words">{step.preview.name}</span>} description={<>
          {step.preview.description && <span className="block break-words">{step.preview.description}</span>}
          <span className="block">{step.preview.system === 'windows' ? 'Windows' : 'Linux'} · {size(step.preview.size)} à copier</span>
        </>}/>
        {step.preview.emulated && <SettingsRow title="Mode de dépannage" description="Cet îlot est prévu pour un autre type d’ordinateur. Son ouverture et ses applications peuvent être beaucoup plus lentes."/>}
        {limitsText(step.preview) && <SettingsRow icon={<ShieldAlert className="text-warning"/>} description={<span className="text-foreground">{limitsText(step.preview)}</span>}/>}
        {step.preview.verified
          ? <SettingsRow icon={<BadgeCheck className="text-primary"/>} description={<span className="text-foreground">Vérifié par {step.preview.publisherName || step.preview.publisher}</span>}/>
          : <SettingsRow icon={<ShieldAlert className="text-warning"/>} title="Non vérifié"
            description="Personne ne garantit ce que ce fichier contient. N’ajoutez que des fichiers venant d’une personne de confiance."/>}
      </SettingsGroup>}

      {step.kind === 'adding' && <SettingsGroup><SettingsRow className="flex-col items-stretch gap-2.5 py-4">
        <div role="status" className="flex items-baseline justify-between gap-3 text-sm">
          <span className="font-medium">{progress ? phases[progress.phase] : step.from === 'catalog' ? 'Préparation du téléchargement…' : 'Lecture du fichier…'}</span>
          {progress?.phase === 'downloading' && progress.total > 0 && <span className="text-muted-foreground tabular-nums">{size(progress.done)} sur {size(progress.total)}</span>}
        </div>
        <Progress value={percent} aria-label="Progression de l’ajout"/>
      </SettingsRow></SettingsGroup>}

      {failure && !(step.kind === 'catalog' && nothing) && <div role="alert">{line(failure, <CircleX className="text-destructive"/>, 'text-destructive')}</div>}

      <DialogFooter>
        {step.kind === 'source' && <Button variant="ghost" onClick={() => change(false)}>Annuler</Button>}
        {step.kind === 'catalog' && <>
          <Button variant="ghost" onClick={() => { setStep({kind: 'source'}); setFailure(''); }}>Retour</Button>
          {proposed?.canTrust && <Button variant="ghost" disabled={reading} onClick={() => { setStep({kind: 'trust'}); setToken(''); setFailure(''); }}>Ajouter un catalogue</Button>}
          {nothing && catalogFailure && <Button onClick={() => { setFailure(''); setReload(n => n + 1); }}>Réessayer</Button>}
        </>}
        {step.kind === 'trust' && <>
          <Button variant="ghost" disabled={reading} onClick={() => { setStep({kind: 'catalog'}); setFailure(''); }}>Annuler</Button>
          <Button disabled={!address.trim() || reading} onClick={() => void readCatalog()}>{reading && <Spinner/>}Continuer</Button>
        </>}
        {step.kind === 'trust-confirm' && <>
          <Button variant="ghost" disabled={reading} onClick={() => { setStep({kind: 'trust'}); setToken(''); setFailure(''); }}>Annuler</Button>
          {step.candidate.private
            ? <Button disabled={reading || !token.trim()} onClick={() => void readCatalog(step.candidate.id)}>{reading && <Spinner/>}Envoyer le jeton</Button>
            : <Button disabled={reading} onClick={() => void trust(step.candidate.id)}>{reading && <Spinner/>}Faire confiance et ajouter</Button>}
        </>}
        {step.kind === 'choose' && <>
          <Button variant="ghost" onClick={() => { setStep({kind: 'source'}); setFile(null); setFailure(''); }}>Retour</Button>
          <Button disabled={!file || reading} onClick={() => void preview()}>{reading && <Spinner/>}Continuer</Button>
        </>}
        {step.kind === 'fallback' && <><Button variant="ghost" onClick={() => setStep({kind: 'catalog'})}>Annuler</Button><Button onClick={() => void addProposed(step.islet, true)}>Ajouter quand même</Button></>}
        {step.kind === 'preview' && <>
          <Button variant="ghost" onClick={() => { setStep({kind: 'choose'}); setFailure(''); }}>Annuler</Button>
          <Button onClick={() => void add()}>Ajouter</Button>
        </>}
        {step.kind === 'adding' && <Button variant="ghost" onClick={() => void api().CancelAddIslet()}>Annuler</Button>}
      </DialogFooter>
    </DialogContent>
  </Dialog></>;
}
