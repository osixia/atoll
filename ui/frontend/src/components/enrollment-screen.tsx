import { useEffect, useState, type ReactNode } from 'react';
import { Building2, CircleCheck, FileCheck, Hourglass, Power, Usb } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import { Actions, Bare, Heading, StartPanel, useScreenMotion, type SetView, type StartCall, type VaultView } from '@/components/vault-page';
import { cn } from '@/lib/utils';

// Where the enrollment by a key is, as osixia-atoll-agent says it
// (cmd/osixia-atoll-ui EnrollmentView): the request to write, its response
// awaited, being applied, or the computer ready; the code of the request,
// to compare; the last error, in everyday words; reading: a response found
// on a key is being read, checked and applied.
export interface Enrollment { step: 'write' | 'response' | 'applying' | 'ready'; code: string; error: string; reading: boolean }

// The screens, in order: the request written on the key of the
// organization, the key carried to the service of the organization, which
// compares the code, the key brought back with the response, then the
// computer ready.
type Screen = 'write' | 'carry' | 'read' | 'applying' | 'ready';
const order: Screen[] = ['write', 'carry', 'read', 'applying', 'ready'];

// The code in two groups of four, easier to compare aloud.
export const spacedCode = (code: string) => code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;

// The enrollment of a new computer by a key (ARCHITECTURE.md 6.0,
// « Inscription hors ligne par clé USB »), in place of its first start: one
// screen that follows the steps. The window designates neither key nor
// file: osixia-atoll-agent writes the request on the key of the
// organization, reads the responses of the keys as soon as one is plugged
// in, and keeps the one of this computer, checked, then applies it; the
// window follows it by the changes of the agent. otherFile: « Utiliser un
// fichier d’organisation », while the response is awaited.
export function EnrollmentScreen({view, setView, call, otherFile}: {view: VaultView; setView: SetView; call: StartCall; otherFile?: ReactNode}) {
  const enrollment = view.enrollment!;
  // Between carrying the key and bringing it back, the page alone: for
  // osixia-atoll-agent, the response is awaited in both. A reading that
  // failed shows where it failed.
  const [back, setBack] = useState(!!enrollment.error && enrollment.step === 'response');
  const [busy, setBusy] = useState(false);
  // Something under way: asked by the window, or a key read by itself.
  const underWay = busy || enrollment.reading;
  // A key plugged in is read without asking: its reading, then what
  // failed, shown where the response is brought back.
  useEffect(() => {
    if (enrollment.step === 'response' && (enrollment.reading || enrollment.error)) setBack(true);
  }, [enrollment.step, enrollment.reading, enrollment.error]);
  const screen: Screen = enrollment.step === 'response' ? (back || enrollment.reading ? 'read' : 'carry') : enrollment.step;
  const motion = useScreenMotion(screen, order, true);
  const ask = (method: string) => {
    setBusy(true);
    void call<VaultView>(method).then(next => {
      setView(next);
      setBusy(false);
      // Written: on to carrying the key.
      if (method === 'WriteEnrollmentRequest') setBack(false);
    });
  };
  const at = screen === 'write' ? 0 : screen === 'carry' ? 1 : 2;
  const steps = <div className="flex items-center gap-2" aria-hidden>
    {[0, 1, 2].map(i => <span key={i} className={cn('h-1.5 w-7 rounded-full', i === at ? 'bg-primary' : i < at ? 'bg-primary/45' : 'bg-foreground/15')}/>)}
    <span className="ml-2 text-sm text-muted-foreground">Étape {at + 1} sur 3</span>
  </div>;
  const error = enrollment.error && !underWay && <p role="alert" className="mt-6 text-center text-sm text-destructive">{enrollment.error}</p>;
  const working = (words: string) => underWay && <p role="status" className="mt-6 flex items-center justify-center gap-2 text-sm text-muted-foreground"><Spinner/>{words}</p>;
  return <Bare view={view} organization={view.organization} background={view.background} shutdown={!underWay} setView={setView} center={screen !== 'ready' && screen !== 'applying' && steps}>
    <main className="relative flex min-h-0 flex-1 flex-col items-center overflow-auto px-10 pb-16">
      <StartPanel ref={motion} className="my-auto max-w-4xl">
        {screen === 'write' ? <>
          <Heading icon={Usb} title="Branchez la clé de votre organisation">Celle où se trouve son fichier. Cet ordinateur y écrit sa demande d’inscription.</Heading>
          {working('Écriture de la demande sur la clé…')}{error}
          <Actions aside={otherFile}>
            <Button autoFocus size="lg" className="px-8" disabled={busy} onClick={() => ask('WriteEnrollmentRequest')}>{busy && <Spinner/>}Écrire la demande</Button>
          </Actions>
        </> : screen === 'carry' ? <>
          <Heading icon={Building2} title="Portez la clé à votre service informatique">La demande est sur la clé : vous pouvez la retirer. Votre service informatique vérifie que ce code est bien celui de la demande, puis enregistre la réponse sur la clé.</Heading>
          <div className="mt-9 flex flex-col items-center gap-2">
            <span className="text-sm text-muted-foreground">Code de la demande</span>
            <span className="font-mono text-4xl font-semibold tracking-[0.2em]">{spacedCode(enrollment.code)}</span>
          </div>
          {working('Écriture de la demande sur la clé…')}
          <Actions aside={<>
            <Button variant="ghost" disabled={busy} onClick={() => ask('WriteEnrollmentRequest')}>Écrire de nouveau la demande</Button>
            {otherFile}
          </>}>
            <Button autoFocus size="lg" className="px-8" disabled={busy} onClick={() => setBack(true)}>J’ai la réponse</Button>
          </Actions>
        </> : screen === 'read' ? <>
          <Heading icon={FileCheck} title="Rebranchez la clé avec la réponse">Cet ordinateur la lit, vérifie qu’elle est bien pour lui, puis l’applique.</Heading>
          {working('Lecture et vérification de la réponse…')}{error}
          <Actions>
            <Button variant="ghost" size="lg" disabled={underWay} onClick={() => setBack(false)}>Retour</Button>
            {enrollment.error && !underWay && <Button autoFocus size="lg" className="px-8" onClick={() => ask('ReadEnrollmentResponse')}>Réessayer</Button>}
          </Actions>
        </> : screen === 'applying' ? <>
          <Heading icon={Hourglass} title="Cet ordinateur termine son inscription">Laissez-le allumé. Si rien ne change dans quelques minutes, redémarrez-le.</Heading>
          <p role="status" className="mt-6 flex items-center justify-center gap-2 text-sm text-muted-foreground"><Spinner/>Un instant…</p>
        </> : <>
          <Heading icon={CircleCheck} title="Cet ordinateur est prêt">Il est inscrit auprès de votre organisation. Éteignez-le, puis remettez-le à la personne qui va s’en servir.</Heading>
          <Actions>
            <Button autoFocus size="lg" className="px-8" disabled={busy} onClick={() => { setBusy(true); void call<VaultView>('Shutdown', false).then(next => { setView(next); setBusy(false); }); }}>{busy ? <Spinner/> : <Power/>}Éteindre</Button>
          </Actions>
        </>}
      </StartPanel>
    </main>
  </Bare>;
}
