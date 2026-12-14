import { Archive, Boxes } from 'lucide-react';
import { RenewIsletButton } from '@/components/renew-islet-dialog';
import { setBy } from '@/lib/organization';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { useState } from 'react';
import { api, type State } from '@/bridge';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import { listWords } from '@/lib/environments';
import { size } from '@/components/add-islet-dialog';

type Run = (action: () => Promise<void>) => Promise<void>;

const count = (what: string, n: number) => n === 1 ? `${what} · 1 mise à jour` : `${what} · ${n} mises à jour`;

export const daysLabel = (days: number) => days === 0 ? 'Jamais' : days === 1 ? '1 jour' : `${days} jours`;

// What waits: the islets to update, their download and its date; the page Mises à jour shows it first, the view of the icon of the
// bar alone (MiniUpdates).
export function PendingUpdates({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const updates = state.isletUpdates;
  const plan = updates?.plan;
  const available = updates?.updates ?? [];
  const used = updates?.used ?? [];
  const hasError = updates?.error;
  const hasPending = available.length > 0;
  const checked = updates?.checked;
  const scheduled = plan?.deferredUntil ?? 0;
  // An islet by its name, as everywhere else.
  const nameOf = (id: string) => available.find(u => u.id === id)?.name || state.environments.find(e => e.id === id)?.name || 'Îlot';
  const date = new Date(scheduled).toLocaleString('fr-FR', {dateStyle: 'long', timeStyle: 'short'});
  return <SettingsSection>
    {hasError && <SettingsRow description={hasError}>
      <Button disabled={busy} onClick={() => void run(() => api().CheckIsletUpdates())}>Réessayer</Button>
    </SettingsRow>}
    {!hasError && available.length === 0 && used.length === 0 && <SettingsRow icon={updates?.checking ? <Spinner/> : undefined} description={updates?.checking ? 'Recherche des nouvelles versions des îlots…' : checked ? 'Aucune mise à jour trouvée.' : 'Vérification en attente.'}/>}
    {available.length > 0 && <SettingsRow icon={updates?.downloading ? <Spinner/> : <Boxes/>}
      title={count('Îlots', available.length)}
      description={`${updates?.downloading ? `Téléchargement de ${nameOf(updates.downloading)}…` : listWords(available.map(u => nameOf(u.id)))} · ${size(available.reduce((sum, u) => sum + u.size, 0))}`}/>}
    {used.map(u => {
      const environment = state.environments.find(e => e.id === u.id);
      return <SettingsRow key={u.id} icon={<Boxes/>} title={`${nameOf(u.id)}, version ${u.version}`}
        description={u.renewImposed
          ? `Sera remis à neuf à sa prochaine fermeture, ${setBy(state)} : ce qui est enregistré dedans sera effacé. Mettez vos documents à l’abri avant.`
          : 'Pas mise à jour automatiquement : vous avez travaillé dans cet îlot, et sa mise à jour le remet à neuf.'}>
        {environment && <RenewIsletButton environment={environment} version={u.version} backupFixed={u.backupFixed} state={state} busy={busy} run={run}/>}
      </SettingsRow>;
    })}
    {hasPending && !updates?.downloading && (plan?.decision === 'ask' || plan?.decision === 'deferred') &&
      <SettingsRow description={scheduled > 0 && (updates?.reminder
        ? <strong role="status">Le report prend fin le {date}. Le téléchargement reprendra automatiquement.</strong>
        : `Téléchargement prévu le ${date}.`)}>
        <div className="flex gap-2">
          {plan.deferrable && <Button variant="ghost" disabled={busy} onClick={() => void run(() => api().DeferIsletUpdates())}>Plus tard</Button>}
          <Button disabled={busy} onClick={() => void run(() => api().DownloadUpdatesNow())}>Télécharger maintenant</Button>
        </div>
      </SettingsRow>}
  </SettingsSection>;
}

// The new versions of the islets, and whether to download them
// automatically (ARCHITECTURE.md 12.9 and 13.3); their delays are those of
// the computer, in the administration. osixia-atoll-agent keeps and applies them.
export function UpdatesPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const updates = state.isletUpdates;
  const available = updates?.updates ?? [];
  const previous = updates?.previous ?? [];
  const [confirm, setConfirm] = useState<{id: string; action: 'revert' | 'drop'} | null>(null);
  // An islet by its name, as everywhere else.
  const nameOf = (id: string) => available.find(u => u.id === id)?.name || state.environments.find(e => e.id === id)?.name || 'Îlot';
  return <div className="grid max-w-3xl gap-8">
    <PendingUpdates state={state} busy={busy} run={run}/>
    {previous.length > 0 && <SettingsSection icon={<Archive/>} title="Anciennes versions gardées"
      description={`${previous.length === 1 ? '1 ancienne version' : `${previous.length} anciennes versions`} · ${size(previous.reduce((sum, p) => sum + p.size, 0))}. Supprimez celles dont vous n’avez plus besoin pour libérer de la place.`}>
      {previous.map(p => <SettingsRow key={p.id} icon={<Boxes/>} title={`${nameOf(p.id)}, version ${p.version}`}
        description={`Gardée le ${new Date(p.keptAt).toLocaleDateString('fr-FR', {dateStyle: 'long'})}${p.size > 0 ? ` · ${size(p.size)}` : ''}`}>
        <div className="flex gap-2">
          <Button variant="ghost" disabled={busy} onClick={() => setConfirm({id: p.id, action: 'revert'})}>Revenir à cette version…</Button>
          <Button variant="ghost" disabled={busy} onClick={() => setConfirm({id: p.id, action: 'drop'})}>Supprimer…</Button>
        </div>
      </SettingsRow>)}
    </SettingsSection>}
    <Dialog open={!!confirm} onOpenChange={value => { if (!value) setConfirm(null); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{confirm?.action === 'revert' ? `Revenir à l’ancienne version de ${nameOf(confirm?.id ?? '')} ?` : `Supprimer l’ancienne version de ${nameOf(confirm?.id ?? '')} ?`}</DialogTitle>
          <DialogDescription>{confirm?.action === 'revert'
            ? 'L’îlot reprendra tel qu’il était avant sa mise à jour : ce qui a été fait depuis dedans sera effacé. Il sera d’abord fermé.'
            : 'Elle sera effacée pour libérer sa place : vous ne pourrez plus y revenir.'}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" disabled={busy} onClick={() => setConfirm(null)}>Annuler</Button>
          <Button variant="destructive" disabled={busy} onClick={() => {
            const c = confirm;
            if (!c) return;
            void run(async () => {
              await (c.action === 'revert' ? api().RevertIslet(c.id) : api().DropPreviousIslet(c.id));
              setConfirm(null);
            });
          }}>{confirm?.action === 'revert' ? 'Revenir à cette version' : 'Supprimer'}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>;
}
