import { useId, useState } from 'react';
import { Send } from 'lucide-react';
import { api, type State } from '@/bridge';
import { helpWords } from '@/components/about';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { OpenQuestion } from '@/lib/open-questions';
import { Label } from '@/components/ui/label';
import { Spinner } from '@/components/ui/spinner';
import { Textarea } from '@/components/ui/textarea';

// That of osixia-atoll-agent, in characters (mdmexchange.MaxAssistanceText).
const maxText = 1000;
const moment = new Intl.DateTimeFormat('fr-FR', {day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit'});

// Where the request of the person is, in her words.
function progress(state: State): {title: string; text?: string} {
  const {waiting, received} = state.organizationAssistance ?? {waiting: false, received: 0};
  const link = state.organizationLink, help = helpWords(state);
  if (!waiting) return received
    ? {title: 'Votre organisation a reçu votre demande.', text: `C’était le ${moment.format(received)}.`}
    : {title: 'Quelque chose ne va pas ?', text: 'Dites-le à votre organisation.'};
  if (link?.problem === 'removed') return {title: 'Votre demande ne peut pas partir.', text: `Votre organisation ne gère plus cet ordinateur. Pour avoir de l’aide, ${help}.`};
  if (link?.running) return {title: 'Envoi de votre demande…'};
  return {title: 'Votre demande n’est pas encore partie.',
    text: `Elle partira toute seule dès que cet ordinateur pourra joindre votre organisation, votre espace ouvert. Si c’est urgent, ${help}.`};
}

// The help asked of the organisation that manages the computer
// (ARCHITECTURE.md 7.3, « Demande d’assistance »), in the tile « Votre
// assistance » of « À propos »: nothing without an MDM (canAskAssistance).
export const canAskAssistance = ({organizationLink: link, organizationAssistance}: State) => !!link && (link.problem !== 'removed' || !!organizationAssistance?.waiting);
export function AssistanceRequest({state, busy}: {state: State; busy: boolean}) {
  const [asking, setAsking] = useState(false);
  const link = state.organizationLink, waiting = !!state.organizationAssistance?.waiting;
  if (!link || !canAskAssistance(state)) return null;
  const {title, text} = progress(state);
  return <div className="grid gap-3 text-sm">
    <div className="grid gap-0.5">
      <p className="flex items-center gap-2 font-medium"><span role="status">{title}</span>{waiting && link.running && <Spinner role={undefined} aria-label={undefined} aria-hidden="true"/>}</p>
      {text && <p className="text-pretty text-muted-foreground">{text}</p>}
    </div>
    {!waiting && <Button className="justify-self-start" disabled={busy} onClick={() => setAsking(true)}>Demander de l’aide</Button>}
    {asking && <AskDialog onClose={() => setAsking(false)}/>}
  </div>;
}

function AskDialog({onClose}: {onClose(): void}) {
  const id = useId();
  const [text, setText] = useState('');
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const send = async () => {
    setPending(true);
    setFailure('');
    try { await api().AskAssistance(text); onClose(); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); setPending(false); }
  };
  return <Dialog open onOpenChange={open => { if (!open && !pending) onClose(); }}>
    <DialogContent className="max-h-[85dvh] overflow-y-auto">
      <OpenQuestion/>
      <form className="grid gap-4" onSubmit={event => { event.preventDefault(); if (!pending) void send(); }}>
        <DialogHeader>
          <DialogTitle>Demander de l’aide</DialogTitle>
          <DialogDescription>Votre organisation recevra votre message, le nom de cet ordinateur, sa version d’Osixia Atoll et son état. Le contenu de vos fichiers et de vos îlots ne part pas.</DialogDescription>
        </DialogHeader>
        <div className="grid gap-1.5">
          <Label htmlFor={id}>Que se passe-t-il ? (facultatif)</Label>
          <Textarea id={id} autoFocus maxLength={maxText} aria-describedby={`${id}-help`} className="max-h-60 min-h-28" value={text} onChange={event => setText(event.target.value)}/>
          <p id={`${id}-help`} className="text-xs text-muted-foreground">N’écrivez ni code ni mot de passe.{text.length >= maxText - 100 && ` Encore ${maxText - text.length} caractères possibles.`}</p>
        </div>
        {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={pending} onClick={onClose}>Annuler</Button>
          <Button type="submit" disabled={pending} aria-busy={pending}>{pending ? <Spinner role={undefined} aria-label={undefined} aria-hidden="true"/> : <Send/>}Envoyer</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}
