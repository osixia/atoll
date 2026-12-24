import { useState } from 'react';
import { CircleAlert } from 'lucide-react';
import { api, type NetworkCertificate, type State, type USBFile } from '@/bridge';
import { useReserved } from '@/components/admin';
import { settingRules } from '@/components/admin-rules';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { SettingsSection } from '@/components/settings-group';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { CertificateEnd, CertificateFile, CertificateHeld, RequestToKey } from '@/components/vpn-management';

// The certificate of this computer for the enterprise networks that ask for
// one instead of an account, Wi-Fi or cable (ARCHITECTURE.md 9.5), in the
// administrator mode, once a network asks for it or its key is made: its
// request on a USB key, the certificate back from one, its key changed. Not
// a setting: also where the organisation imposes the network, and where it
// gives the certificate itself, the one that ends last serving.

type Run = (action: () => Promise<void>) => Promise<void>;

export function NetworkCertificateSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const own = state.networkCertificate;
  if (!own || !settingRules(state)) return null;
  return <SettingsSection title="Certificat de cet ordinateur" description="Pour les réseaux d’entreprise, Wi-Fi ou câble, qui reconnaissent l’ordinateur au lieu de demander un identifiant.">
    <div className="grid gap-3 p-4"><Enrol own={own} state={state} busy={busy} run={run}/></div>
  </SettingsSection>;
}

const waits: Partial<Record<NetworkCertificate['state'], string>> = {
  early: 'Le certificat de cet ordinateur n’est pas encore valable : vérifiez sa date.',
  otherKey: 'Le certificat donné n’est pas celui de cet ordinateur : il a peut-être été demandé avec une ancienne clé.',
};

function Enrol({own, state, busy, run}: {own: NetworkCertificate; state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const [file, setFile] = useState<USBFile | null>(null);
  const [renew, setRenew] = useState(false);
  if (own.state === 'unsupported') return <Alert><CircleAlert/><AlertDescription>Cet ordinateur n’a pas de puce de sécurité utilisable : il ne peut pas se connecter à ces réseaux.</AlertDescription></Alert>;
  const install = () => reserved.guard(() => void run(async () => { await api().InstallNetworkCertificate(file!); setFile(null); setRenew(false); }));
  const lost = own.state === 'keyLost';
  const asking = !lost && (own.state !== 'ready' || renew);
  return <>
    {reserved.dialog}
    <CertificateEnd until={own.until} state={state} lost="il ne se connecte plus à ces réseaux" losing="il ne se connectera plus à ces réseaux après"/>
    {lost && <Alert variant="destructive"><CircleAlert/><AlertDescription>La clé de cet ordinateur est perdue avec son ancienne puce de sécurité. Changez-la, puis demandez un nouveau certificat.</AlertDescription></Alert>}
    {!asking && !lost && <CertificateHeld until={own.until} busy={busy} onRenew={() => setRenew(true)}/>}
    {waits[own.state] && <p className="text-sm">{waits[own.state]}</p>}
    {asking && !own.request && <p className="text-sm">La demande de cet ordinateur n’est pas encore prête. Si elle n’apparaît pas dans une minute, redémarrez-le.</p>}
    {asking && own.request && <>
      <p className="text-sm">Enregistrez la demande de cet ordinateur sur une clé USB, donnez-la à la personne qui gère ces réseaux, puis choisissez le certificat qu’elle vous rend.</p>
      <RequestToKey write={device => api().SaveNetworkRequest(device)} state={state} busy={busy} run={run} guard={reserved.guard}/>
      <CertificateFile file={file} state={state} busy={busy} run={run} onChange={setFile}/>
      <div className="flex gap-2">
        <Button disabled={busy || !file} onClick={install}>Enregistrer</Button>
        {renew && <Button variant="ghost" disabled={busy} onClick={() => { setRenew(false); setFile(null); }}>Annuler</Button>}
      </div>
    </>}
    {(own.request || lost) && <ChangeKey state={state} busy={busy} run={run}/>}
  </>;
}

// Another key, as when this computer changes hands: asked first, the
// networks waiting for another certificate.
function ChangeKey({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const [asking, setAsking] = useState(false);
  const reserved = useReserved(state);
  const change = () => { setAsking(false); reserved.guard(() => void run(() => api().ChangeNetworkKey())); };
  return <>
    {reserved.dialog}
    <Button variant="outline" size="sm" className="w-fit" disabled={busy} onClick={() => reserved.guard(() => setAsking(true))}>Changer la clé</Button>
    <Dialog open={asking} onOpenChange={setAsking}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Changer la clé de cet ordinateur ?</DialogTitle>
          <DialogDescription>Cet ordinateur ne se connectera plus aux réseaux qui demandent son certificat tant qu’il n’en aura pas reçu un nouveau.</DialogDescription>
        </DialogHeader>
        <p className="text-sm">Faites aussi annuler l’ancien certificat par la personne qui gère ces réseaux.</p>
        <DialogFooter>
          <Button variant="ghost" onClick={() => setAsking(false)}>Annuler</Button>
          <Button variant="destructive" disabled={busy} onClick={change}>Changer la clé</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}
