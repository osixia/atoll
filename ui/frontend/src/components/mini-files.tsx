import { Fragment, useId, useState, type ReactNode } from 'react';
import { File, ShieldCheck } from 'lucide-react';
import { api, type FileOffer, type State } from '@/bridge';
import { EnvironmentIcon, IsletText } from '@/components/environment-label';
import { ReleaseIcon } from '@/components/release';
import { Button } from '@/components/ui/button';
import { MiniSection, MiniView } from '@/components/mini-view';
import { SettingsGroup, SettingsLabel, SettingsRow } from '@/components/settings-group';
import { Spinner } from '@/components/ui/spinner';
import { Switch } from '@/components/ui/switch';
import { FilesCrossing, FilesRoute, type RouteStep } from '@/components/files-crossing';
import { IsletDestinations } from '@/components/islet-destinations';
import { accent } from '@/lib/colors';
import { cn } from '@/lib/utils';
import { setBy } from '@/lib/organization';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

const number = new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 1});

// A size in the units of everyday life: ko, Mo, Go.
export function formatSize(bytes: number): string {
  if (bytes < 1000) return `${bytes} octet${bytes > 1 ? 's' : ''}`;
  const units = ['ko', 'Mo', 'Go', 'To'];
  let value = bytes / 1000;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) { value /= 1000; unit++; }
  return `${number.format(value)} ${units[unit]}`;
}

function plural(n: number, one: string, many: string): string { return `${n} ${n > 1 ? many : one}`; }

// The title of a send, what the person chose, the others counted:
// « rapport.pdf et 2 autres ».
function titleOf(o: FileOffer): string {
  return `${o.name}${o.items > 1 ? ` et ${plural(o.items - 1, 'autre', 'autres')}` : ''}`;
}

// How many files, when it is not plain, and how big.
function howMuch(o: FileOffer): string {
  const files = o.items > 1 || o.folders > 0 ? `${plural(o.files, 'fichier', 'fichiers')} · ` : '';
  return `${files}${formatSize(o.size)}`;
}

// The folder the files arrive in, in Downloads: a path, whose « Reçu de
// <islet> » is the name of a folder, not the islet.
const arrivedFolder = (from: string) => `« Téléchargements › Osixia Atoll › Reçu de ${from} »`;

// What « Rendre sûr » does, in everyday words (ARCHITECTURE.md 11.7).
const makeSafeText = 'Le document est ouvert à part ; seules ses pages arrivent, sous forme d’images.';

// The outcome of an ended send, in a sentence.
function outcomeText(o: FileOffer, destination: string, from: string): string {
  switch (o.outcome) {
  case 'sent': {
    const renamed = o.renamed > 0 ? ' Un nom était déjà pris : un numéro a été ajouté.' : '';
    const images = o.makeSafe ? ' Ses pages sont arrivées sous forme d’images.' : '';
    const leftOut = o.leftOut ? ` ${plural(o.leftOut, 'fichier n’a pas pu être rendu sûr : il n’est pas parti.', 'fichiers n’ont pas pu être rendus sûrs : ils ne sont pas partis.')}` : '';
    return `Arrivé dans ${destination}, dans ${arrivedFolder(from)}.${images}${renamed}${leftOut}`;
  }
  case 'conversionFailed': return `L’envoi n’a pas pu être rendu sûr. Rien n’a été gardé dans ${destination}. Réessayez.`;
  case 'noSpace': return `${destination} n’a pas assez de place pour le recevoir.`;
  case 'busy': return `${destination} reçoit déjà un autre envoi. Réessayez dans un moment.`;
  case 'sourceCanceled': return 'L’envoi s’est arrêté : un fichier a changé ou disparu pendant l’envoi. Rien n’a été gardé.';
  case 'canceled': return 'Envoi annulé. Rien n’a été gardé.';
  case 'sourceFailed': return `${from} n’a pas pu lire les fichiers jusqu’au bout. Rien n’a été gardé dans ${destination}. Réessayez.`;
  case 'destinationFailed': return `${destination} n’a pas pu enregistrer les fichiers. Rien n’a été gardé. Réessayez.`;
  default: return `L’envoi n’a pas abouti. Rien n’a été gardé dans ${destination}.`;
  }
}

// One offer of an islet: its destinations while it waits, its progress while
// it runs, its outcome once ended (ARCHITECTURE.md 11.7).
function OfferSection({offer, state, busy, run, alone}: {offer: FileOffer; state: State; busy: boolean; run: Run; alone: boolean}) {
  const env = (id: string) => state.environments.find(e => e.id === id);
  const name = (id: string) => env(id)?.name ?? id;
  const source = name(offer.source);
  const rules = state.fileSending;
  // « Rendre sûr », chosen before the destination; osixia-atoll-agent makes
  // safe anyway what goes to an islet whose rules want it.
  const [makeSafe, setMakeSafe] = useState(false);
  const makeSafeId = useId();
  const destinations = state.environments.filter(e => e.id !== offer.source && !rules.noReceive.includes(e.id) && e.state !== 'absent');
  // Nothing can leave: the view only says why, and closing it declines.
  const decline = (label = 'Fermer') => <Button variant="ghost" disabled={busy} onClick={() => void run(() => api().DeclineFiles(offer.source, offer.revision))}>{label}</Button>;
  // Once a destination is chosen, the send runs free of its view:
  // « Fermer » only hides it, its icon in the bar shows it again, and
  // « Arrêter l’envoi », outlined as what stops, stops it.
  const hide = <Button key="hide" variant="ghost" disabled={busy} onClick={() => void run(() => api().Close())}>Fermer</Button>;
  const stop = (action: () => Promise<void>) => <Button key="stop" variant="outline" disabled={busy} onClick={() => void run(action)}>Arrêter l’envoi</Button>;
  const stopOpening = stop(() => api().DeclineFiles(offer.source, offer.revision));
  // Covered on this screen by « Afficher », the source can come back to it,
  // on the screens it had: until it shows there again, while the send stays.
  const back = state.filesBack?.includes(offer.source) && <Button key="back" style={accent(env(offer.source)?.color)} onClick={() => void run(() => api().ReturnToFilesSource(offer.source), {free: true})}><ReleaseIcon release="none"/>Revenir à {source}</Button>;
  const buttons = (children: ReactNode) => <div className="flex flex-wrap justify-end gap-2">{children}</div>;
  // What is sent, its name and how much, first row of its group. The name
  // comes from the islet: plain text, outside IsletText.
  const what = <SettingsRow icon={<File/>} title={<span className="wrap-anywhere">{titleOf(offer)}</span>} description={howMuch(offer)}/>;
  // The way of the send, from the islet of the offer to to, as the home
  // cards look: Atoll, the crossing of the ship and the monkey over the
  // lagoon; Sober, the route between the two islets. How much has gone
  // under it, right under the bar of the route, between its two ends.
  const atoll = state.homeCards !== 'sober';
  const still = !!state.waves?.still || !!state.waves?.hidden || !!state.wavesSaving;
  const route = (to: string, progress: number, step: RouteStep, label: string, gone?: ReactNode) => {
    const outcome = step === 'arrived' || step === 'stopped' ? step : undefined;
    return <SettingsRow className="flex-col items-stretch gap-1 py-3">
      {atoll
        ? <FilesCrossing quickDeparture key={outcome ?? 'transfer'} from={env(offer.source)?.color ?? ''} to={env(to)?.color ?? ''} fromName={source} toName={name(to)}
          progress={progress} outcome={outcome} still={still || step === 'arrived'} label={label}/>
        : <FilesRoute from={env(offer.source)} to={env(to)} progress={progress} step={step} label={label}/>}
      {gone}
    </SettingsRow>;
  };
  const gone = (percent: number, bytes: number) => <div className={cn('flex justify-between text-[13px] tabular-nums', atoll ? 'px-1' : '-mt-5 px-[4.5rem]')}>
    <span className="font-semibold">{percent} %</span>
    {offer.size > 0 && <span className="text-muted-foreground">{formatSize(bytes)} sur {formatSize(offer.size)}</span>}
  </div>;
  // A send made safe draws each page apart: which one, while it runs.
  const converting = offer.makeSafe && <p className="px-1 text-center text-sm text-balance tabular-nums">
    <Spinner className="mr-2 inline-block align-[-3px]"/>
    {offer.pages ? `Rendu sûr : page ${offer.page} sur ${offer.pages}` : 'Ouverture à part du document…'}
  </p>;
  // What is awaited, under its group: a spinner before the text.
  const awaiting = (text: string) => <p className="px-1 text-center text-sm text-balance"><Spinner className="mr-2 inline-block align-[-3px]"/><IsletText text={text} islets={state.environments}/></p>;
  const named = <span className="wrap-anywhere">{titleOf(offer)}</span>;
  // Why nothing leaves, alone in its group, and the button that closes.
  const cannot = (text: ReactNode) => <>
    <SettingsGroup><SettingsRow description={text}/></SettingsGroup>
    {buttons(decline())}
  </>;

  let body;
  if (offer.arrivalPending) {
    body = <>
      <SettingsGroup>{what}{route(offer.destination, 1, 'sending', `Arrivé dans ${name(offer.destination)}`, gone(100, offer.size))}</SettingsGroup>
      {/* Its row of buttons stays, so the window does not shrink before the
          outcome; nothing is left to stop, only to hide. */}
      {buttons(<>{hide}{back}</>)}
    </>;
  } else if (offer.outcome) {
    const destination = name(offer.destination);
    body = <>
      <SettingsGroup>
        {what}
        {offer.destination && route(offer.destination, offer.outcome === 'sent' ? 1 : 0, offer.outcome === 'sent' ? 'arrived' : 'stopped', offer.outcome === 'sent' ? `Arrivé dans ${destination}` : `Pas arrivé dans ${destination}`)}
        {/* The islets it names have their icon, but not the folder of the path. */}
        <SettingsRow description={<span className="text-foreground">{outcomeText(offer, destination, source).split(arrivedFolder(source)).map((part, i) => <Fragment key={i}>{i > 0 && arrivedFolder(source)}<IsletText text={part} islets={state.environments}/></Fragment>)}</span>}/>
      </SettingsGroup>
      {/* Arrived, a click elsewhere only hides the view: its icon in the bar
          shows it again. « Fermer » forgets it, as « Ouvrir » does, only for
          a destination shown on no screen. */}
      {offer.outcome === 'sent' && buttons(<>
        <Button key="close" variant="ghost" disabled={busy} onClick={() => void run(() => api().DismissFiles(offer.source))}>Fermer</Button>
        {back}
        {!env(offer.destination)?.shown && <Button key="open" style={accent(env(offer.destination)?.color)} disabled={busy} onClick={() => void run(async () => {
          await api().OpenFileDestination(offer.destination);
        })}><ReleaseIcon release="none"/>Ouvrir {destination}</Button>}
      </>)}
      {/* Not arrived, the view stays when the focus goes: « Fermer » forgets
          it, and the send may leave again to the same destination when it
          can (retry). Keys of their own: these buttons never reuse the
          coloured one before. */}
      {offer.outcome !== 'sent' && buttons(<>
        <Button key="close" variant="ghost" disabled={busy} onClick={() => void run(() => api().DismissFiles(offer.source))}>{offer.retry ? 'Annuler' : 'Fermer'}</Button>
        {back}
        {offer.retry && <Button key="retry" disabled={busy} onClick={() => void run(() => api().RetryFiles(offer.source, offer.revision), {free: true})}>Réessayer</Button>}
      </>)}
    </>;
  } else if (offer.opening) {
    // Opening a closed islet, or waiting for it to be ready, takes a while;
    // the send runs free of the interface, so that it can be declined. Its
    // service starts once someone is logged in there: after a while, the
    // question comes, and the files leave by themselves once logged in.
    const opening = name(offer.opening);
    // Already shown on another screen, it is not moved: the text says where.
    const elsewhere = !!env(offer.opening)?.shown && !!state.output && !(state.environmentScreens?.[offer.opening] ?? []).includes(state.output);
    body = <>
      <SettingsGroup>{what}{route(offer.opening, 0, 'waiting', `En attente de ${opening}`)}</SettingsGroup>
      {awaiting(offer.waiting ? `Pour recevoir les fichiers, connectez-vous dans ${opening}${elsewhere ? ', sur un autre écran' : ''}. Ils partiront aussitôt.` : `Ouverture de ${opening}…`)}
      {buttons(<>
        {hide}
        {stopOpening}
        {back}
        {offer.waiting && !env(offer.opening)?.shown && <Button key="show" style={accent(env(offer.opening)?.color)} onClick={() => void run(() => api().ShowFilesDestination(offer.source), {free: true})}><ReleaseIcon release="none"/>Afficher {opening}</Button>}
      </>)}
    </>;
  } else if (offer.destination) {
    const total = offer.files + offer.folders;
    const percent = offer.size > 0 ? Math.round(100 * offer.bytes / offer.size) : total > 0 ? Math.round(100 * offer.entries / total) : 0;
    body = <>
      <SettingsGroup>{what}{route(offer.destination, percent / 100, 'sending', `Envoi vers ${name(offer.destination)}`, gone(percent, offer.bytes))}</SettingsGroup>
      {converting}
      {buttons(<>{hide}{stop(() => api().CancelFiles(offer.source))}{back}</>)}
    </>;
  } else if (!rules.available) {
    body = cannot(<>{source} ne peut pas encore envoyer de fichiers vers un autre îlot.</>);
  } else if (offer.tooLarge) {
    body = cannot(<>Impossible d’envoyer {named} en une seule fois : 4 Go et 10 000 fichiers au plus.</>);
  } else if (!rules.enabled) {
    body = cannot('L’envoi de fichiers est désactivé.');
  } else if (rules.noSend.includes(offer.source)) {
    body = cannot(<IsletText text={`${source} n’envoie pas de fichiers : c’est réglé dans sa page.`} islets={state.environments}/>);
  } else if (destinations.length === 0) {
    body = cannot(<>Aucun autre îlot ne peut recevoir {named}.</>);
  } else {
    // Closing this choice abandons the offer, as « Annuler » says; active
    // sends keep their explicit cancellation control. « Rendre sûr » shows
    // only where it can happen: this computer has its conversion, or the
    // rules of a destination want it; imposed for every destination, it
    // shows on and locked, with who decided.
    const imposed = destinations.filter(e => rules.makeSafe?.includes(e.id));
    const allImposed = imposed.length === destinations.length;
    const safeRow = (rules.makeSafeAvailable || imposed.length > 0) && <SettingsGroup>
      <SettingsRow icon={<ShieldCheck/>} title="Rendre sûr" htmlFor={makeSafeId} whole description={<>
        {makeSafeText}
        {imposed.length > 0 && <> {allImposed ? `Imposé ${setBy(state, 'islets')}.` : <IsletText text={`Toujours vers ${imposed.map(e => e.name).join(', ')}, ${setBy(state, 'islets')}.`} islets={state.environments}/>}</>}
      </>}>
        <Switch id={makeSafeId} aria-label="Rendre sûr" checked={makeSafe || allImposed} disabled={busy || allImposed || !rules.makeSafeAvailable} onCheckedChange={setMakeSafe}/>
      </SettingsRow>
    </SettingsGroup>;
    body = <>
      <SettingsGroup>
        {what}
        {offer.problem && <SettingsRow description={<span className="text-destructive">{offer.problem}</span>}/>}
        {offer.skipped > 0 && <SettingsRow description={`${plural(offer.skipped, 'élément ne partira pas', 'éléments ne partiront pas')} : raccourcis, liens ou fichiers illisibles.`}/>}
      </SettingsGroup>
      {safeRow}
      <MiniSection title="Envoyer vers">
        <IsletDestinations state={state} source={{id: offer.source, name: source}} destinations={destinations} actions={e =>
          <Button size="sm" className="bg-brand text-white hover:bg-brand/90" aria-label={`Envoyer vers ${e.name}`} disabled={busy}
            onClick={() => void run(() => api().SendFiles(offer.source, e.id, offer.revision, makeSafe), {free: true})}>Envoyer</Button>}/>
      </MiniSection>
      {buttons(decline('Annuler'))}
    </>;
  }
  return <section className="grid gap-3" aria-label={`Envoi depuis ${source}`}>
    {/* Several sends each name their source above them. */}
    {!alone && <SettingsLabel className="flex items-center gap-1.5">{env(offer.source) && <EnvironmentIcon environment={env(offer.source)!} className="size-3.5"/>}{source}</SettingsLabel>}
    {body}
  </section>;
}

// Only the offer opened from the bar may show a destination chooser.
export function MiniFiles({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const offers = state.fileOffers.filter(o => o.source === state.filesSource && o.revision === state.filesRevision);
  const source = offers.length === 1 ? state.environments.find(e => e.id === offers[0].source) : undefined;
  return <MiniView title="Envoi de fichiers" islet={source}>
    {offers.length === 0 && <SettingsGroup><SettingsRow description="Aucun envoi en cours. Pour envoyer des fichiers, faites un clic droit dessus dans un îlot, puis « Envoyer vers… »."/></SettingsGroup>}
    {offers.map(o => <OfferSection key={o.revision} offer={o} state={state} busy={busy} run={run} alone={offers.length === 1}/>)}
  </MiniView>;
}
