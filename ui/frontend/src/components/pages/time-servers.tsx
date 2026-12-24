import { useState } from 'react';
import { Clock } from 'lucide-react';
import { api, type State, type USBFile } from '@/bridge';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { USBFileChooser } from '@/components/usb-file-chooser';
import { administrationShown } from '@/lib/admin';
import { lockedForAll, setBy } from '@/lib/organization';

type Props = {state: State; busy: boolean; run: (action: () => Promise<void>) => Promise<void>};

export function TimeServersSection({state, busy, run}: Props) {
  const sources = state.timeServers;
  const [draft, setDraft] = useState<string[] | null>(null);
  const [fixed, setFixed] = useState(false);
  const [own, setOwn] = useState(false);
  const [certificate, setCertificate] = useState<USBFile | null>(null);
  if (!sources) return null;
  const admin = administrationShown(state);
  const locked = lockedForAll(state, 'timeServers') || (!admin && sources.imposed);
  const same = (names: string[]) => names.length === sources.defaults.length && names.every((n, i) => n === sources.defaults[i]);
  const summary = same(sources.names) && !sources.authority ? 'Serveurs par défaut' : sources.names.join(', ');
  const names = draft?.map(n => n.trim()).filter(Boolean) ?? [];
  return <SettingsSection title="Mise à l’heure automatique" icon={<Clock/>}>
    <SettingsRow title="Serveurs d’heure" description={sources.imposed ? `${summary}. Choix fixé ${setBy(state, 'timeServers')}.` : summary}>
      {!locked && <Button variant="outline" disabled={busy} onClick={() => {setDraft(sources.names); setFixed(sources.imposed); setOwn(!!sources.authority); setCertificate(null);}}>Modifier</Button>}
    </SettingsRow>
    <Dialog open={draft !== null && !locked} onOpenChange={open => {if (!open) setDraft(null);}}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Serveurs d’heure</DialogTitle>
          <DialogDescription>Ces serveurs donnent l’heure à cet ordinateur pour toutes les personnes qui l’utilisent. Indiquez un à quatre noms.</DialogDescription>
        </DialogHeader>
        {Array.from({length: 4}, (_, i) => <div key={i} className="grid gap-1">
          <Label htmlFor={`time-server-${i}`}>Serveur {i + 1}</Label>
          <Input id={`time-server-${i}`} value={draft?.[i] ?? ''} maxLength={253} spellCheck={false} autoComplete="off" disabled={busy}
            onChange={event => {const next = [...(draft ?? [])]; next[i] = event.target.value; setDraft(next);}}/>
        </div>)}
        <Button variant="ghost" disabled={busy || (same(names) && !own)} onClick={() => {setDraft(sources.defaults); setOwn(false); setCertificate(null);}}>Reprendre les serveurs par défaut</Button>
        <div className="grid gap-1.5">
          <Label htmlFor="time-authority">Certificat des serveurs</Label>
          <ToggleGroup id="time-authority" type="single" variant="outline" value={own ? 'own' : 'usual'} disabled={busy} onValueChange={v => {if (v) {setOwn(v === 'own'); setCertificate(null);}}} className="w-full">
            <ToggleGroupItem value="usual" className="flex-1">Fourni par Atoll</ToggleGroupItem>
            <ToggleGroupItem value="own" className="flex-1">Propre à l’organisation</ToggleGroupItem>
          </ToggleGroup>
          {!own && <p className="text-xs text-muted-foreground">Pour les serveurs par défaut et ceux que certifie Let’s Encrypt.</p>}
          {own && sources.authority && <p className="text-sm text-muted-foreground">{sources.authority.name || 'Certificat enregistré'}. Sans nouveau certificat, il est gardé.</p>}
          {own && <USBFileChooser kind="certificate" contents="le certificat racine de l’organisation (.pem, .crt ou .cer)" value={certificate} state={state} busy={busy} run={run} onChange={setCertificate}/>}
        </div>
        {admin && <SettingsRow title="Empêcher les autres personnes de modifier cette liste" htmlFor="fixed-time-servers" whole>
          <Switch id="fixed-time-servers" checked={fixed} onCheckedChange={setFixed} disabled={busy}/>
        </SettingsRow>}
        <DialogFooter>
          <Button variant="ghost" disabled={busy} onClick={() => setDraft(null)}>Annuler</Button>
          <Button disabled={busy || !names.length || locked || (own && !certificate && !sources.authority)} onClick={() => void run(async () => {
            await api().SetTimeServers({names: same(names) && !own ? [] : names, ownAuthority: own, certificate}, admin && fixed, admin);
            setDraft(null);
          })}>Enregistrer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </SettingsSection>;
}
