import { useId, useState } from 'react';
import { api, type CableAccount, type CableAccountInput, type EnterpriseMethod, type OrgWiFi, type OrgWiFiInput, type OrgWiFiSecurity, type ServerAuthority, type ServerInput, type State } from '@/bridge';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { PasswordInput } from '@/components/password-input';
import { SettingsRow } from '@/components/settings-group';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { USBFileChooser } from '@/components/usb-file-chooser';

// The Wi-Fi networks and the cable of the policy, changed in the
// administrator mode from the network itself (« Modifier pour la
// politique… »), proposed or imposed (ARCHITECTURE.md 9.5): a network goes into the
// policy and comes out of it from its own menu (Inclure dans la politique).
// The password of a network never comes back here: osixia-atoll-agent keeps it.

const methods: {id: EnterpriseMethod; name: string}[] = [{id: 'peap', name: 'PEAP (MSCHAPv2)'}, {id: 'ttls', name: 'TTLS (PAP)'}, {id: 'tls', name: 'Certificat de cet ordinateur'}];
type Run = (action: () => Promise<void>) => Promise<void>;
const day = (seconds: number) => new Date(seconds * 1000).toLocaleDateString('fr-FR', {day: 'numeric', month: 'long', year: 'numeric'});
// authority is the certificate the policy has, kept while no other is chosen.
const serverComplete = (server: ServerInput, authority?: ServerAuthority) => !!server.domain && (!server.ownAuthority || !!server.certificate || !!authority);

function ServerFields({id, server, authority, state, busy, run, edit}: {id: string; server: ServerInput; authority?: ServerAuthority; state: State; busy: boolean; run: Run; edit(change: Partial<ServerInput>): void}) {
  const {method, domain} = server;
  return <>
    <div className="grid gap-1.5">
      <Label htmlFor={`${id}-domain`}>Domaine du serveur</Label>
      <Input id={`${id}-domain`} placeholder="radius.exemple.fr" autoCapitalize="off" spellCheck={false} value={domain} onChange={event => edit({domain: event.target.value.trim()})}/>
      <p className="text-xs text-muted-foreground">{method === 'tls' ? 'Cet ordinateur ne se connecte qu’au serveur de ce domaine.' : 'Le mot de passe de chaque personne n’est envoyé qu’au serveur de ce domaine.'}</p>
    </div>
    <div className="grid gap-1.5">
      <Label htmlFor={`${id}-authority`}>Certificat du serveur</Label>
      <ToggleGroup id={`${id}-authority`} type="single" variant="outline" value={server.ownAuthority ? 'own' : 'usual'} onValueChange={v => { if (v) edit({ownAuthority: v === 'own', certificate: null}); }} className="w-full">
        <ToggleGroupItem value="usual" className="flex-1">Reconnu partout</ToggleGroupItem>
        <ToggleGroupItem value="own" className="flex-1">Propre à l’organisation</ToggleGroupItem>
      </ToggleGroup>
      {server.ownAuthority && <>
        {authority && <p className="text-sm text-muted-foreground">{authority.name || 'Certificat enregistré'}{authority.until * 1000 < Date.now() ? ', plus valable depuis le ' : ', valable jusqu’au '}{day(authority.until)}. Sans nouveau certificat, il est gardé.</p>}
        <USBFileChooser kind="certificate" contents="le certificat racine de l’organisation (.pem, .crt ou .cer)" value={server.certificate} state={state} busy={busy} run={run} onChange={certificate => edit({certificate})}/>
        {method !== 'tls' && <p className="text-xs text-muted-foreground">Si ce certificat change, chaque personne saisit de nouveau son mot de passe.</p>}
      </>}
    </div>
    <div className="grid gap-1.5">
      <Label htmlFor={`${id}-method`}>Méthode</Label>
      <Select value={method} onValueChange={m => edit({method: m as EnterpriseMethod})}>
        <SelectTrigger id={`${id}-method`}><SelectValue/></SelectTrigger>
        <SelectContent>{methods.map(m => <SelectItem key={m.id} value={m.id}>{m.name}</SelectItem>)}</SelectContent>
      </Select>
      {method === 'tls' && <p className="text-xs text-muted-foreground">Rien à saisir pour les personnes. Le certificat se demande ensuite dans la page Réseau, « Certificat de cet ordinateur ».</p>}
    </div>
  </>;
}

// A dialog that saves through osixia-atoll-agent and shows its refusal in place.
function useSave(onClose: () => void) {
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const save = async (action: () => Promise<unknown>) => {
    setPending(true); setFailure('');
    try { await action(); onClose(); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); }
    finally { setPending(false); }
  };
  return {pending, failure, save};
}

// A network not in the policy yet, joined by the certificate of this
// computer: only the policy gives one, there being no account to adopt.
export const certificateWiFi = (id: string, ssid: string, hidden: boolean): OrgWiFi => ({id, key: '', ssid, hidden, security: 'enterprise', method: 'tls'});
export const certificateCable: CableAccount = {method: 'tls', domain: ''};

export function WiFiDialog({wifi, state, busy, run, onClose}: {wifi: OrgWiFi; state: State; busy: boolean; run: Run; onClose(): void}) {
  const id = useId();
  const [form, setForm] = useState<OrgWiFiInput>({imposed: wifi.imposed, ssid: wifi.ssid, hidden: wifi.hidden, security: wifi.security, password: '',
    method: wifi.method ?? 'peap', domain: wifi.domain ?? '', ownAuthority: !!wifi.authority, certificate: null});
  const edit = (change: Partial<OrgWiFiInput>) => setForm(current => ({...current, ...change}));
  const {pending, failure, save} = useSave(onClose);
  // The password kept by osixia-atoll-agent stays while the network keeps its name
  // and its kind; another name or kind asks for it again.
  const kept = wifi.security === 'personal' && form.security === 'personal' && form.ssid.trim() === wifi.ssid;
  const complete = !!form.ssid.trim() && (form.security !== 'personal' || kept || !!form.password) && (form.security !== 'enterprise' || serverComplete(form, wifi.authority));
  return <Dialog open onOpenChange={open => { if (!open && !pending) onClose(); }}>
    <DialogContent className="max-h-[85dvh] overflow-y-auto">
      <form className="grid gap-4" onSubmit={event => { event.preventDefault(); void save(() => api().SetOrgWiFi(wifi.key, form)); }}>
        <DialogHeader>
          <DialogTitle>{wifi.ssid || 'Wi-Fi d’entreprise'}</DialogTitle>
          <DialogDescription>Chaque personne reçoit les mises à jour de ce Wi-Fi tant qu’elle ne l’a pas modifié ou oublié.</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-ssid`}>Nom du réseau</Label>
            <Input id={`${id}-ssid`} autoFocus spellCheck={false} maxLength={32} value={form.ssid} onChange={event => edit({ssid: event.target.value})}/>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-security`}>Protection</Label>
            <ToggleGroup id={`${id}-security`} type="single" variant="outline" value={form.security} onValueChange={v => { if (v) edit({security: v as OrgWiFiSecurity}); }} className="w-full">
              <ToggleGroupItem value="personal" className="flex-1">Mot de passe</ToggleGroupItem>
              <ToggleGroupItem value="enterprise" className="flex-1">{form.method === 'tls' ? 'Certificat' : 'Identifiant'}</ToggleGroupItem>
              <ToggleGroupItem value="open" className="flex-1">Aucune</ToggleGroupItem>
            </ToggleGroup>
          </div>
          {form.security === 'personal' && <div className="grid gap-1.5">
            <Label htmlFor={`${id}-password`}>Mot de passe</Label>
            <PasswordInput id={`${id}-password`} autoComplete="new-password" placeholder={kept ? 'Inchangé' : undefined} value={form.password} onChange={event => edit({password: event.target.value})}/>
            <p className="text-xs text-muted-foreground">Gardé par cet ordinateur, il ne s’affiche plus ensuite. Il est exporté avec les réglages de l’organisation.</p>
          </div>}
          {form.security === 'enterprise' && <>
            {form.method !== 'tls' && <p className="text-sm text-muted-foreground">Chaque personne saisit son identifiant et son mot de passe la première fois.</p>}
            <ServerFields id={id} server={form} authority={wifi.authority} state={state} busy={busy || pending} run={run} edit={edit}/>
          </>}
          <SettingsRow className="px-0" title="Réseau masqué" description="Il ne diffuse pas son nom." htmlFor={`${id}-hidden`} whole>
            <Switch id={`${id}-hidden`} checked={form.hidden} onCheckedChange={hidden => edit({hidden})}/>
          </SettingsRow>
          <SettingsRow className="px-0" title="Imposer ces réglages" description="Seul un administrateur pourra les modifier." htmlFor={`${id}-imposed`} whole>
            <Switch id={`${id}-imposed`} checked={!!form.imposed} onCheckedChange={imposed => edit({imposed})}/>
          </SettingsRow>
          {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={pending} onClick={onClose}>Annuler</Button>
          <Button type="submit" disabled={busy || pending || !complete}>Enregistrer</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}

export function CableDialog({cable, state, busy, run, onClose}: {cable: CableAccount; state: State; busy: boolean; run: Run; onClose(): void}) {
  const id = useId();
  const [form, setForm] = useState<CableAccountInput>({imposed: cable.imposed, method: cable.method, domain: cable.domain, ownAuthority: !!cable.authority, certificate: null});
  const edit = (change: Partial<CableAccountInput>) => setForm(current => ({...current, ...change}));
  const {pending, failure, save} = useSave(onClose);
  return <Dialog open onOpenChange={open => { if (!open && !pending) onClose(); }}>
    <DialogContent className="max-h-[85dvh] overflow-y-auto">
      <form className="grid gap-4" onSubmit={event => { event.preventDefault(); void save(() => api().SetCableAccount(form)); }}>
        <DialogHeader>
          <DialogTitle>{form.method === 'tls' ? 'Câble avec certificat' : 'Câble avec identifiant'}</DialogTitle>
          <DialogDescription>{form.method === 'tls' ? 'Dans les réglages de l’organisation, pour les prises qui demandent à l’ordinateur de se faire reconnaître.' : 'Dans les réglages de l’organisation, pour les prises qui demandent un identifiant. Chaque personne saisit le sien la première fois.'}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <ServerFields id={id} server={form} authority={cable.authority} state={state} busy={busy || pending} run={run} edit={edit}/>
          <SettingsRow className="px-0" title="Imposer ces réglages" description="Seul un administrateur pourra les modifier." htmlFor={`${id}-imposed`} whole>
            <Switch id={`${id}-imposed`} checked={!!form.imposed} onCheckedChange={imposed => edit({imposed})}/>
          </SettingsRow>
          {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={pending} onClick={onClose}>Annuler</Button>
          <Button type="submit" disabled={busy || pending || !serverComplete(form, cable.authority)}>Enregistrer</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}
