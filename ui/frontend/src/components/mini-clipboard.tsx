import { setBy } from '@/lib/organization';
import { ForbidLock } from '@/components/admin-rules';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Check, Clipboard } from 'lucide-react';
import { api, onBlank, onView, type State, type EnvironmentStatus } from '@/bridge';
import { canCohabit, onThisScreen, screenSentences } from '@/lib/environments';
import { accent } from '@/lib/colors';
import { IsletDestinations, revealedIslet } from '@/components/islet-destinations';
import { MiniView } from '@/components/mini-view';
import { IsletText } from '@/components/environment-label';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;
type Props = {state: State; busy: boolean; run: Run};

export function MiniClipboard({state, busy, run}: Props) {
  const [waiting, setWaiting] = useState('');
  const [showSending, setShowSending] = useState(false);
  useEffect(() => {
    if (!waiting) { setShowSending(false); return; }
    const timer = setTimeout(() => setShowSending(true), 180);
    return () => clearTimeout(timer);
  }, [waiting]);
  const [showing, setShowing] = useState(false);
  const [displayProblem, setDisplayProblem] = useState('');
  const [sent, setSent] = useState('');
  const [expired, setExpired] = useState(false);
  const [problem, setProblem] = useState('');
  const [asked, setAsked] = useState<EnvironmentStatus | null>(null);
  const [openURL, setOpenURL] = useState(false);
  const [isURL, setIsURL] = useState(false);
  const [checking, setChecking] = useState(false);
  const [checkAgain, setCheckAgain] = useState(0);
  const [originalSource, setOriginalSource] = useState('');
  const [lastSend, setLastSend] = useState<{id: string; name: string; url: boolean} | null>(null);
  const transferring = useRef(false);
  const freshOpening = useRef(false);
  // A deliberate reopening starts from the currently displayed islet. The
  // backend also reopens this view during a transfer: retain its source then.
  useEffect(() => {
    const offBlank = onBlank(() => { if (!transferring.current) freshOpening.current = true; });
    const offView = onView((view, _panel, device) => {
      if (view === 'mini' && device === 'clipboard' && freshOpening.current && !transferring.current) {
        freshOpening.current = false;
        setOriginalSource(''); setSent(''); setExpired(false); setProblem(''); setDisplayProblem(''); setAsked(null); setLastSend(null);
      }
    });
    return () => { offBlank(); offView(); };
  }, []);
  useEffect(() => {
    if (!sent) return;
    const timer = setTimeout(() => setExpired(true), 60_000);
    return () => clearTimeout(timer);
  }, [sent]);
  const rules = state.clipboardSending;
  // environment is a display name ("Debian"), not the stable identifier
  // ("debian"). Resolve the actual occupant of the clicked bar's screen,
  // without relying on names, which can be renamed or shared.
  const source = originalSource ? state.environments.find(e => e.id === originalSource)
    : state.environments.find(e => state.output ? onThisScreen(state, e) : e.shown);
  const sourceID = source?.id;
  const mayInspect = !waiting && !sent && !asked && !(problem && lastSend) && rules.available && rules.enabled && !!source?.shown && !!sourceID && !rules.noSend.includes(sourceID)
    && state.environments.some(e => e.id !== sourceID && e.state !== 'absent' && rules.openURLs?.includes(e.id) && !rules.noReceive.includes(e.id) && canCohabit(state,sourceID,e.id));
  // One explicit panel opening (or refresh), no polling and no copy watcher.
  // Discard late answers when the source changes or this panel closes.
  useEffect(() => {
    let current = true;
    setIsURL(false); setChecking(mayInspect);
    if (mayInspect && sourceID) void api().InspectClipboardURL(sourceID)
      .then(value => { if (current) setIsURL(value); })
      .catch(error => { if (current) setProblem(error instanceof Error ? error.message : 'Le lien n’a pas pu être vérifié.'); })
      .finally(() => { if (current) setChecking(false); });
    return () => { current = false; };
  }, [sourceID, mayInspect, checkAgain]);
  const destinations = state.environments.filter(e => e.id !== source?.id && e.state !== 'absent' && !rules.noReceive.includes(e.id));
  const consequences = (e: EnvironmentStatus) => screenSentences(state,e.id,state.environmentScreens[e.id] ?? [state.output]);
  const choose = (e: EnvironmentStatus, url = false) => { setOriginalSource(source?.id ?? ''); setOpenURL(url); void send(e.id,e.name,url); };
  const displayDestination = async (e: EnvironmentStatus) => {
    setShowing(true); setDisplayProblem('');
    try { await api().ShowClipboardDestination(e.id); }
    catch (error) { setDisplayProblem(error instanceof Error ? error.message : 'La destination n’a pas pu être affichée.'); }
    finally { setShowing(false); }
  };
  const showDestination = (e: EnvironmentStatus) => { if (consequences(e).lost) setAsked(e); else void displayDestination(e); };
  const destination = state.environments.find(e => e.id === lastSend?.id);
  const awaitingDestination = state.clipboardProgress?.phase === 'waiting' && state.clipboardProgress.destination === lastSend?.id;
  const showButton = destination && !destination.shown && <div className="flex justify-end"><Button style={accent(destination.color)} disabled={showing} onClick={() => showDestination(destination)}>{showing && <Spinner/>}Afficher {destination.name}</Button></div>;
  const send = async (id: string, name: string, url = false, retry = false) => {
    if (!source || transferring.current) return;
    transferring.current = true;
    setOriginalSource(source.id);
    setLastSend({id, name, url});
    setShowSending(false); setWaiting(name); setSent(''); setExpired(false); setDisplayProblem('');
    try {
      // Reopen the original source explicitly before capturing again. The
      // agent still rejects a hidden source and rechecks every permission.
      if (retry && !source.shown) { await api().UseEnvironment(source.id); await api().OpenMini('clipboard'); }
      await (url ? api().OpenClipboardURL : api().SendClipboard)(source.id, id); setProblem(''); setSent(name);
    }
    catch (error) { setProblem(error instanceof Error ? error.message : 'Le texte n’a pas pu être envoyé.'); }
    finally { transferring.current = false; setWaiting(''); }
  };
  // A sentence alone in its group, in the grey of the messages of the
  // other views; an error in red.
  const line = (text: ReactNode, tone?: string) => <SettingsGroup><SettingsRow description={tone ? <span className={tone}>{text}</span> : text}/></SettingsGroup>;
  const says = (text: string) => <IsletText text={text} islets={state.environments}/>;
  return <MiniView title="Copier-coller" islet={source}>
    <div className="grid gap-3" aria-live="polite">
      {asked ? <SettingsGroup><SettingsRow className="flex-col items-stretch gap-2 py-3.5">
        <p className="font-medium">Afficher {asked.name} ?</p>
        <div className="grid gap-1 text-sm text-muted-foreground">{consequences(asked).texts.map(t => <p key={t}>{says(t)}</p>)}</div>
        <div className="flex justify-end gap-2"><Button variant="ghost" onClick={() => setAsked(null)}>Annuler</Button><Button disabled={busy} style={accent(asked.color)} onClick={() => { const e=asked;setAsked(null);void displayDestination(e); }}>Confirmer</Button></div>
      </SettingsRow></SettingsGroup>
      : waiting && showSending ? <>
        {line(<><Spinner className="mr-2 inline-block align-[-3px]"/>{says(state.clipboardProgress?.phase === 'opening' ? `Ouverture de ${waiting}…` : awaitingDestination ? (destination?.shown ? `Préparation de la réception dans ${waiting}…` : `Affichez ${waiting} pour recevoir le texte. Connectez-vous si nécessaire.`) : `Envoi vers ${waiting}…`)}</>)}
        {awaitingDestination && showButton}
      </>
      : problem && lastSend && source ? <>
        {line(<span role="alert">{problem}</span>, 'text-destructive')}
        <div className="flex flex-wrap justify-end gap-2">
          <Button key="cancel" variant="ghost" disabled={busy || !!waiting} onClick={() => void run(() => api().Close())}>Annuler</Button>
          <Button key="retry" disabled={busy || !!waiting} onClick={() => void send(lastSend.id, lastSend.name, lastSend.url, true)}>Réessayer</Button>
        </div>
      </>
      : sent ? openURL ? line(says(`L’ouverture du lien a été demandée au navigateur de ${sent}.`))
        : expired ? line(says(`Le texte envoyé dans ${sent} a expiré. Faites une nouvelle copie pour le renvoyer.`))
        // Ready: a row with its tick in the colour of the destination.
        : <SettingsGroup><SettingsRow icon={<span className="flex size-8 items-center justify-center rounded-lg text-white" style={{backgroundColor: destination?.color}}><Check className="size-4"/></span>}
          title={says(`Prêt à coller dans ${sent}`)} description="Collez-le avec Ctrl+V. Il reste disponible une minute, ou jusqu’à la prochaine copie."/></SettingsGroup>
      : <>
        <p className="px-1 text-sm text-muted-foreground">Copiez du texte avec Ctrl+C, puis choisissez où l’envoyer.</p>
        {checking && line(<span className="flex items-center gap-2"><Spinner/>Vérification du lien copié…</span>)}
        {mayInspect && !checking && <Button variant="ghost" size="sm" className="justify-self-start" disabled={busy || !!waiting} onClick={() => { setProblem(''); setCheckAgain(v => v+1); }}>Vérifier le lien copié</Button>}
        {!rules.available ? line('Indisponible pour le moment. Si cela dure, redémarrez cet ordinateur.')
        : !rules.enabled ? line('L’envoi de texte est désactivé.')
        : !source ? line('Ouvrez d’abord la fenêtre où vous avez copié le texte.')
        : rules.noSend.includes(source.id) ? line(says(`${source.name} n’envoie pas de texte : c’est réglé dans sa page.`))
        : destinations.length === 0 ? line('Aucune destination ne peut recevoir de texte.')
        : <IsletDestinations state={state} source={source} destinations={destinations} actions={e => <>
            {isURL && rules.openURLs?.includes(e.id) && <Button size="sm" variant="outline" className={revealedIslet} aria-label={`Ouvrir le lien dans ${e.name}`} disabled={busy || !!waiting || checking || !source.shown} onClick={() => choose(e,true)}>Ouvrir le lien</Button>}
            <Button size="sm" className={revealedIslet} style={accent(e.color)} aria-label={`Envoyer vers ${e.name}`} disabled={busy || !!waiting || checking || !source.shown} onClick={() => choose(e)}>Envoyer</Button>
          </>}/>}
      </>}
      {sent && !expired && showButton}
      {displayProblem && line(<span role="alert">{displayProblem}</span>, 'text-destructive')}
      {problem && !lastSend && line(<span role="alert">{problem}</span>, 'text-destructive')}
    </div>
  </MiniView>;
}

export function ClipboardSendingSection({state,busy,run}: Props) {
  if (state.environments.length < 2) return null;
  const r=state.clipboardSending;
  return <SettingsSection icon={<Clipboard/>} title="Copier-coller du texte"
    action={<div className="flex items-center gap-2">
      <ForbidLock state={state} rule="clipboardSending" what="le copier-coller du texte" forbidden={!!state.policyImposed?.clipboardSendingOff} busy={busy} run={run}/>
      <Switch aria-label="Copier-coller du texte entre les îlots" checked={r.enabled} disabled={busy || !r.available || !!state.policyImposed?.clipboardSendingOff} onCheckedChange={value => void run(() => api().SetClipboardSending(value))}/>
    </div>}>
    <SettingsRow description={!r.available ? 'Indisponible pour le moment. Si cela dure, redémarrez cet ordinateur.' : r.enabled ? 'Après une copie, choisissez la destination dans la barre. Le texte y reste disponible une minute.' : `Le texte copié reste dans la fenêtre où vous l’avez copié${state.policyImposed?.clipboardSendingOff ? ` : réglé ${setBy(state, 'clipboardSending')}` : ''}.`}/>
  </SettingsSection>;
}

