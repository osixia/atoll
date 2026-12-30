import { RefreshButton } from '@/components/refresh-button';
import { UpdateSourceSection } from '@/components/update-source';
import { transferStatus, UpdateKeys } from '@/components/updates-from-key';
import { Archive, Boxes, HardDrive, History, Monitor, Clock, Check } from 'lucide-react';
import { administrationShown } from '@/lib/admin';
import { PolicyRules } from '@/components/admin-rules';
import { RenewIsletButton } from '@/components/renew-islet-dialog';
import { setBy } from '@/lib/organization';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { useEffect, useState } from 'react';
import { api, type State } from '@/bridge';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { EnvironmentIcon } from '@/components/environment-label';
import { StuckNotice } from '@/components/environment-controls';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import { listWords } from '@/lib/environments';
import { readyText, RestartButton } from '@/components/restart-update';
import { cn } from '@/lib/utils';
import { size } from '@/components/add-islet-dialog';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

type Props = {state: State; busy: boolean; run: Run};

const count = (n: number) => n === 1 ? '1 mise à jour' : `${n} mises à jour`;
const dateTime = (ms: number) => new Date(ms).toLocaleString('fr-FR', {dateStyle: 'long', timeStyle: 'short'});

export function UpdateSearch({state, busy, run}: Props) {
  const system = state.systemUpdate;
  const searching = !!(state.isletUpdates?.checking || system?.checking);
  return <div className="ml-auto flex items-center gap-2 text-sm text-muted-foreground">
    <span role="status">{searching ? 'Recherche en cours…' : system?.checkedAt ? `Dernière recherche le ${dateTime(system.checkedAt)}` : ''}</span>
    <RefreshButton searching={searching} label="Chercher les mises à jour" busyLabel="Recherche en cours…" ariaLabel="Chercher les mises à jour"
      disabled={busy || searching || system?.downloading || system?.writing || !!state.isletUpdates?.downloading} large onClick={() => void run(() => api().CheckIsletUpdates())}/>
  </div>;
}

export const daysLabel = (days: number) => days === 0 ? 'Jamais' : days === 1 ? '1 jour' : `${days} jours`;

// What the updates ask of the person, in a few words, the most pressing
// first: work about to be erased, a restart, a failure, then what waits
// (waits: something the person may download).
export function updatesNotice(state: State): {text: string; alert?: 'warning' | 'restart'; waits?: boolean} {
  const system = state.systemUpdate;
  const updates = state.isletUpdates;
  const used = updates?.used ?? [];
  if (used.some(u => u.renewImposed)) return {text: 'Îlot bientôt remis à neuf', alert: 'warning'};
  if (system?.restartNeeded) return {text: 'Redémarrer pour mettre à jour', alert: 'restart'};
  if (system?.error || updates?.error || system?.failed) return {text: 'Problème de mise à jour', alert: 'warning'};
  if (system?.returning) return {text: 'Redémarrer pour changer de version', alert: 'restart'};
  if (system?.ready || system?.prepared) return {text: 'Redémarrer pour mettre à jour', alert: 'restart'};
  if (system?.downloading || updates?.downloading) return {text: 'Téléchargement en cours…'};
  // An islet worked in counts while the person may still renew it.
  const waiting = (updates?.updates ?? []).length + Number(!!system?.version)
    + used.filter(u => !state.isletChangesRefused && !state.resetRefused?.includes(u.id)).length;
  if (waiting) return {text: `${count(waiting)} ${waiting === 1 ? 'disponible' : 'disponibles'}`, waits: true};
  if (system?.checking || updates?.checking) return {text: 'Recherche des mises à jour…'};
  return {text: updates?.checked || system?.checkedAt ? 'Aucune mise à jour trouvée' : 'Vérification en attente'};
}

// The summary and the detail share one decision for all pending downloads.
export function PendingUpdates({state, busy, run, detail = false}: Props & {detail?: boolean}) {
  const updates = state.isletUpdates;
  const system = state.systemUpdate;
  const plan = updates?.plan;
  const available = updates?.updates ?? [];
  const used = updates?.used ?? [];
  const offered = !!system?.version && !system.ready;
  const total = available.length + Number(offered);
  const bytes = available.reduce((sum, u) => sum + u.size, 0);
  const volume = bytes > 0 ? ` · ${size(bytes)}` : '';
  const checking = !!(updates?.checking || system?.checking);
  const downloading = updates?.downloading || system?.downloading;
  const disabled = busy || checking || !!downloading || !!system?.writing;
  const scheduled = plan?.deferredUntil ?? 0;
  const nameOf = (id: string) => available.find(u => u.id === id)?.name || used.find(u => u.id === id)?.name || state.environments.find(e => e.id === id)?.name || 'Îlot';
  const names = available.map(u => nameOf(u.id));
  // A failed search can coexist with an older offer. Retrying that search
  // must not override a deferral or the person's pending choice.
  const retryDownload = !!system?.error && offered && plan?.decision === 'download';
  const choice = total > 0 && !downloading && (plan?.decision === 'ask' || plan?.decision === 'deferred');
  const buttons = choice && <div className="flex flex-wrap gap-2">
    {plan.deferrable && <Button variant="ghost" disabled={disabled} onClick={() => void run(() => api().DeferIsletUpdates())}>Plus tard</Button>}
    <Button disabled={disabled} onClick={() => void run(() => api().DownloadUpdatesNow())}>Télécharger maintenant</Button>
  </div>;
  const schedule = scheduled > 0 && (updates?.reminder
    ? <strong role="status">Le report prend fin le {dateTime(scheduled)}. Le téléchargement reprendra automatiquement.</strong>
    : `${plan?.decision === 'deferred' ? 'Téléchargement reporté au' : 'Téléchargement prévu le'} ${dateTime(scheduled)}.`);
  // A single row to download carries the choice; else it has its own, on the
  // right as every button.
  const inline = detail && !schedule && offered !== !!available.length;
  const only = available.length === 1 ? state.environments.find(e => e.id === available[0].id) : undefined;
  return <SettingsSection>
    {system?.error && <SettingsRow description={system.error}>
      <Button disabled={disabled} onClick={() => void run(() => retryDownload ? api().DownloadUpdatesNow() : api().CheckIsletUpdates())}>Réessayer</Button>
    </SettingsRow>}
    {updates?.error && updates.error !== system?.error && <SettingsRow description={updates.error}>
      <Button disabled={disabled} onClick={() => void run(() => api().CheckIsletUpdates())}>Réessayer</Button>
    </SettingsRow>}
    {!updates?.error && !system?.error && !total && !used.length && !system?.ready && !system?.failed && !system?.returning && !system?.left && !downloading && <SettingsRow icon={checking ? <Spinner/> : undefined}
      description={checking ? 'Recherche des mises à jour…' : updates?.checked || system?.checkedAt ? 'Aucune mise à jour trouvée.' : 'Vérification en attente.'}/>}
    {system?.failed && system.returnFailed && <SettingsRow title="Osixia Atoll garde sa version actuelle" description={`Cet ordinateur n’a pas pu démarrer avec la version ${system.failed}. Vous pouvez continuer à l’utiliser.`}/>}
    {system?.failed && !system.returnFailed && <SettingsRow title="Retour à la version précédente" description={`Osixia Atoll n’a pas pu démarrer avec la version ${system.failed}. Vous pouvez continuer à utiliser cet ordinateur.`}/>}
    {(system?.ready || system?.prepared) && <SettingsRow icon={<Check/>} title="Mise à jour d’Osixia Atoll prête" description={readyText(system)}>
      {!!system.restartUntil && <RestartButton state={state} busy={busy} run={run}/>}
    </SettingsRow>}
    {system?.returning && <SettingsRow role="status" icon={<History/>} title="Retour à la version précédente" description={`Osixia Atoll revient à la version ${system.returning} au prochain démarrage.`}>
      <RestartButton state={state} busy={busy} run={run}/>
    </SettingsRow>}
    {system?.left && !system.version && !system.returning && !system.downloading && <SettingsRow icon={<Monitor/>} title={`Osixia Atoll, version ${system.left}`}
      description="Cette mise à jour a été laissée de côté sur cet ordinateur. La suivante s’installera normalement."/>}
    {detail && offered && <SettingsRow icon={<Monitor/>} title="Osixia Atoll" description={`Version ${system.version}${system.usb ? ' · Depuis une clé USB' : ''}`}>{inline && buttons}</SettingsRow>}
    {detail && !!available.length && <SettingsRow icon={only ? <EnvironmentIcon environment={only}/> : <Boxes/>} title={listWords(names)} description={count(available.length) + volume}>{inline && buttons}</SettingsRow>}
    {!detail && !!total && !downloading && <SettingsRow icon={offered ? <Monitor/> : <Boxes/>}
      title={`${count(total)} ${total === 1 ? 'disponible' : 'disponibles'}`}
      description={offered ? listWords(['Osixia Atoll', ...names]) : listWords(names) + volume}>{buttons}</SettingsRow>}
    {system?.downloading && <SettingsRow role="status" icon={<Spinner/>} title="Préparation de la mise à jour d’Osixia Atoll…"
      description={transferStatus(system)}/>}
    {updates?.downloading && <SettingsRow role="status" icon={<Spinner/>} title={`Téléchargement de ${nameOf(updates.downloading)}…`}/>}
    {choice && (detail && !inline || schedule) && <SettingsRow className={cn(!schedule && 'justify-end')} icon={schedule ? <Clock/> : undefined} description={schedule}>{detail && buttons}</SettingsRow>}
    {used.map(u => {
      const environment = state.environments.find(e => e.id === u.id);
      // Its update empties it, as a reset: refused with it, unless imposed.
      const refused = !u.renewImposed && (state.isletChangesRefused || !!state.resetRefused?.includes(u.id));
      return <SettingsRow key={u.id} icon={<Boxes/>} title={`${nameOf(u.id)}, version ${u.version}`}
        description={u.renewImposed
          ? `Sera remis à neuf à sa prochaine fermeture, ${setBy(state, 'islets')} : ce qui est enregistré dedans sera effacé. Mettez vos documents à l’abri avant.`
          : refused ? 'Pas mise à jour : cet îlot devrait être remis à neuf, et le réinitialiser est interdit.'
          : 'Pas mise à jour automatiquement : vous avez travaillé dans cet îlot, et sa mise à jour le remet à neuf.'}>
        {environment && !refused && <RenewIsletButton environment={environment} version={u.version} backupFixed={u.backupFixed} state={state} busy={busy} run={run}/>}
      </SettingsRow>;
    })}
  </SettingsSection>;
}

type Cleanup =
  | {step: 'checking' | 'cleaning'}
  | {step: 'ready'; bytes: number; token: string}
  | {step: 'failed'; message: string}
  | {step: 'done'; bytes: number};

// Check on entry and on explicit retry. The agent rechecks the selection
// when confirmed, including dependencies belonging to other people.
function IsletCleanup({busy, run}: Pick<Props, 'busy' | 'run'>) {
  const [cleanup, setCleanup] = useState<Cleanup>({step: 'checking'});
  const [confirm, setConfirm] = useState(false);
  const fail = (error: unknown) => setCleanup({step: 'failed', message: error instanceof Error ? error.message : String(error)});
  useEffect(() => {
    if (cleanup.step !== 'checking') return;
    let active = true;
    api().PreviewIsletCleanup().then(({bytes, token}) => {
      if (active) setCleanup({step: 'ready', bytes, token});
    }).catch(error => { if (active) fail(error); });
    return () => { active = false; };
  }, [cleanup.step]);

  const clean = () => {
    if (cleanup.step !== 'ready') return;
    void run(async () => {
      setConfirm(false);
      setCleanup({step: 'cleaning'});
      try {
        const bytes = await api().CleanIsletImages(cleanup.token);
        setCleanup({step: 'done', bytes});
      } catch (error) { fail(error); }
    });
  };
  return <SettingsSection icon={<HardDrive/>} title="Libérer de la place">
    {cleanup.step === 'checking' && <SettingsRow role="status" icon={<Spinner/>} description="Calcul de l’espace à libérer…"/>}
    {cleanup.step === 'cleaning' && <SettingsRow role="status" icon={<Spinner/>} description="Nettoyage en cours…"/>}
    {cleanup.step === 'failed' && <SettingsRow role="alert" description={cleanup.message}>
      <Button disabled={busy} onClick={() => setCleanup({step: 'checking'})}>Réessayer</Button>
    </SettingsRow>}
    {cleanup.step === 'done' && <SettingsRow role="status" icon={<Check/>} description={cleanup.bytes > 0
      ? `Nettoyage terminé · ${size(cleanup.bytes)} libérés.` : 'Aucun fichier à supprimer.'}/>}
    {cleanup.step === 'ready' && (cleanup.bytes > 0 ? <>
      <SettingsRow title={`Environ ${size(cleanup.bytes)} à libérer`}
        description="Ces fichiers permettent de réinstaller des îlots sans les télécharger à nouveau.">
        <Button variant="outline" disabled={busy} onClick={() => setConfirm(true)}>Nettoyer…</Button>
      </SettingsRow>
      <Dialog open={confirm} onOpenChange={setConfirm}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Libérer environ {size(cleanup.bytes)} sur cet ordinateur ?</DialogTitle>
            <DialogDescription>Les fichiers d’installation inutilisés seront supprimés pour tout le monde. Pour réinstaller ces îlots, il faudra les télécharger à nouveau ou les apporter sur une clé USB.</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setConfirm(false)}>Annuler</Button>
            <Button variant="destructive" disabled={busy} onClick={clean}>Nettoyer</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </> : <SettingsRow role="status" description="Aucun fichier d’installation à supprimer."/>)}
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
  return <div className="grid gap-8">
    <PendingUpdates detail state={state} busy={busy} run={run}/>
    <UpdateKeys state={state} busy={busy} run={run}/>
    <UpdateSourceSection state={state}/>
    {state.systemUpdate && <PolicyRules state={state} busy={busy} run={run} title="Clés de mise à jour" rules={[
      {rule: 'prepareUpdateKey', title: 'Autoriser la préparation de clés de mise à jour', description: 'Pour que cette personne mette à jour d’autres ordinateurs sans Internet.', forbidden: !state.systemUpdate.prepareAllowed},
    ]}/>}
    {administrationShown(state) && <IsletCleanup busy={busy} run={run}/>}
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
        <StuckNotice environment={state.environments.find(e => e.id === confirm?.id)} run={run}/>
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
