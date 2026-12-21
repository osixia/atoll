import { useId, useState } from 'react';
import { api, type CableAccount, type EnterpriseMethod, type OrgWiFi, type OrgWiFiInput, type OrgWiFiSecurity } from '@/bridge';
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

// The Wi-Fi networks and the cable of the policy, changed in the
// administrator mode from the network itself (« Modifier pour la
// politique… »), proposed or imposed (ARCHITECTURE.md 9.5): a network goes into the
// policy and comes out of it from its own menu (Inclure dans la politique).
// The password of a network never comes back here: osixia-atoll-agent keeps it.

const methods: {id: EnterpriseMethod; name: string}[] = [{id: 'peap', name: 'PEAP (MSCHAPv2)'}, {id: 'ttls', name: 'TTLS (PAP)'}];
function ServerFields({id, method, domain, edit}: {id: string; method: EnterpriseMethod; domain: string; edit(change: {method?: EnterpriseMethod; domain?: string}): void}) {
  return <>
    <div className="grid gap-1.5">
      <Label htmlFor={`${id}-domain`}>Domaine du serveur</Label>
      <Input id={`${id}-domain`} placeholder="radius.exemple.fr" autoCapitalize="off" spellCheck={false} value={domain} onChange={event => edit({domain: event.target.value.trim()})}/>
      <p className="text-xs text-muted-foreground">Le mot de passe de chaque personne n’est envoyé qu’au serveur de ce domaine.</p>
    </div>
    <div className="grid gap-1.5">
      <Label htmlFor={`${id}-method`}>Méthode</Label>
      <Select value={method} onValueChange={m => edit({method: m as EnterpriseMethod})}>
        <SelectTrigger id={`${id}-method`}><SelectValue/></SelectTrigger>
        <SelectContent>{methods.map(m => <SelectItem key={m.id} value={m.id}>{m.name}</SelectItem>)}</SelectContent>
      </Select>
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

export function WiFiDialog({wifi, busy, onClose}: {wifi: OrgWiFi; busy: boolean; onClose(): void}) {
  const id = useId();
  const [form, setForm] = useState<OrgWiFiInput>({imposed: wifi.imposed, ssid: wifi.ssid, hidden: wifi.hidden, security: wifi.security, password: '',
    method: wifi.method ?? 'peap', domain: wifi.domain ?? ''});
  const edit = (change: Partial<OrgWiFiInput>) => setForm(current => ({...current, ...change}));
  const {pending, failure, save} = useSave(onClose);
  // The password kept by osixia-atoll-agent stays while the network keeps its name
  // and its kind; another name or kind asks for it again.
  const kept = wifi.security === 'personal' && form.security === 'personal' && form.ssid.trim() === wifi.ssid;
  const complete = !!form.ssid.trim() && (form.security !== 'personal' || kept || !!form.password) && (form.security !== 'enterprise' || !!form.domain);
  return <Dialog open onOpenChange={open => { if (!open && !pending) onClose(); }}>
    <DialogContent className="max-h-[85dvh] overflow-y-auto">
      <form className="grid gap-4" onSubmit={event => { event.preventDefault(); void save(() => api().SetOrgWiFi(wifi.key, form)); }}>
        <DialogHeader>
          <DialogTitle>{wifi.ssid}</DialogTitle>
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
              <ToggleGroupItem value="enterprise" className="flex-1">Identifiant</ToggleGroupItem>
              <ToggleGroupItem value="open" className="flex-1">Aucune</ToggleGroupItem>
            </ToggleGroup>
          </div>
          {form.security === 'personal' && <div className="grid gap-1.5">
            <Label htmlFor={`${id}-password`}>Mot de passe</Label>
            <PasswordInput id={`${id}-password`} autoComplete="new-password" placeholder={kept ? 'Inchangé' : undefined} value={form.password} onChange={event => edit({password: event.target.value})}/>
            <p className="text-xs text-muted-foreground">Gardé par cet ordinateur, il ne s’affiche plus ensuite. Il est exporté avec les réglages de l’organisation.</p>
          </div>}
          {form.security === 'enterprise' && <>
            <p className="text-sm text-muted-foreground">Chaque personne saisit son identifiant et son mot de passe la première fois.</p>
            <ServerFields id={id} method={form.method} domain={form.domain} edit={edit}/>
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

export function CableDialog({cable, busy, onClose}: {cable: CableAccount; busy: boolean; onClose(): void}) {
  const id = useId();
  const [form, setForm] = useState<CableAccount>(cable);
  const edit = (change: Partial<CableAccount>) => setForm(current => ({...current, ...change}));
  const {pending, failure, save} = useSave(onClose);
  return <Dialog open onOpenChange={open => { if (!open && !pending) onClose(); }}>
    <DialogContent>
      <form className="grid gap-4" onSubmit={event => { event.preventDefault(); void save(() => api().SetCableAccount(form)); }}>
        <DialogHeader>
          <DialogTitle>Câble avec identifiant</DialogTitle>
          <DialogDescription>Dans les réglages de l’organisation, pour les prises qui demandent un identifiant. Chaque personne saisit le sien la première fois.</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <ServerFields id={id} method={form.method} domain={form.domain} edit={edit}/>
          <SettingsRow className="px-0" title="Imposer ces réglages" description="Seul un administrateur pourra les modifier." htmlFor={`${id}-imposed`} whole>
            <Switch id={`${id}-imposed`} checked={!!form.imposed} onCheckedChange={imposed => edit({imposed})}/>
          </SettingsRow>
          {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={pending} onClick={onClose}>Annuler</Button>
          <Button type="submit" disabled={busy || pending || !form.domain}>Enregistrer</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}
