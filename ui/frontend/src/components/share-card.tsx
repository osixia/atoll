import { useId, type ReactNode } from 'react';
import { ClipboardCopy, ClipboardPaste, FileDown, FileUp, Globe, Share2, ShieldCheck } from 'lucide-react';
import { api, type IsletRule, type State } from '@/bridge';
import { IsletForbidLock, isletForbidden, settingRules } from '@/components/admin-rules';
import { setBy } from '@/lib/organization';
import { SettingsGroup, SettingsLabel, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// One permission of the islet: its icon, what it does, where it happens for
// the person, and its switch, as the lines of the Sound card.
// rule: what the policy may forbid to the islet, the switch then off and
// greyed for everyone, its lock beside it.
function Permission({icon, title, description, label, checked, disabled, onChange, id, rule, what, state, busy, run}: {
  icon: ReactNode; title: string; description: string; label: string; checked: boolean; disabled: boolean; onChange(next: boolean): void;
  id: string; rule: IsletRule; what: string; state: State; busy: boolean; run: Run;
}) {
  const switchId = useId();
  const forbidden = isletForbidden(state, id, rule);
  return <SettingsRow icon={icon} title={title} description={forbidden ? `Interdit ${setBy(state, 'islets')}.` : description} htmlFor={switchId} whole>
    <IsletForbidLock state={state} id={id} rule={rule} what={what} busy={busy} run={run}/>
    <Switch id={switchId} aria-label={label} checked={checked && !forbidden} disabled={disabled || forbidden} onCheckedChange={onChange}/>
  </SettingsRow>;
}

// What the lock of the section forbids at once: every share, both ways.
const allShares: IsletRule[] = ['sendFiles', 'receiveFiles', 'sendText', 'receiveText', 'openUrls'];

// One section, as Sound: its switch and its lock beside its title cut or
// forbid every share; under it, files and copied text under their small
// titles, each way with its own switch and lock. Global availability and
// osixia-atoll-agent authorization remain unchanged.
export function IsletShareCard({id, state, busy, run}: {id: string; state: State; busy: boolean; run: Run}) {
  if (state.environments.length < 2) return null;
  const files = state.fileSending, text = state.clipboardSending;
  const withFiles = files.available && files.enabled, withText = text.available && text.enabled;
  if (!withFiles && !withText) return null;
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const no = (rule: IsletRule) => isletForbidden(state, id, rule);
  const sendFiles = !files.noSend.includes(id) && !no('sendFiles'), receiveFiles = !files.noReceive.includes(id) && !no('receiveFiles');
  const sendText = !text.noSend.includes(id) && !no('sendText'), receiveText = !text.noReceive.includes(id) && !no('receiveText');
  const on = withFiles && (sendFiles || receiveFiles) || withText && (sendText || receiveText);
  // All forbidden by its lock, as the network: nothing else below; part of
  // it, what is forbidden stays in reach of the administrator.
  const closed = allShares.every(no);
  const shown = !closed && (on || settingRules(state) && allShares.some(no));
  const setFiles = (send: boolean, receive: boolean) => run(() => api().SetIsletFiles(id, send && !no('sendFiles'), receive && !no('receiveFiles')));
  const setText = (send: boolean, receive: boolean) => run(() => api().SetIsletClipboard(id, send && !no('sendText'), receive && !no('receiveText')));
  const setAll = (next: boolean) => void run(async () => {
    if (withFiles) await api().SetIsletFiles(id, next && !no('sendFiles'), next && !no('receiveFiles'));
    if (withText) await api().SetIsletClipboard(id, next && !no('sendText'), next && !no('receiveText'));
  });
  const rule = {id, state, busy, run};
  return <SettingsSection bare icon={<Share2 aria-hidden="true"/>} title="Partages"
    action={<div className="flex items-center gap-2">
      <IsletForbidLock state={state} id={id} rule={allShares} what="tous les partages" busy={busy} run={run}/>
      <Switch id={`share-${id}`} aria-label={`Partages pour ${name}`} checked={on} disabled={busy || closed} onCheckedChange={setAll}/>
    </div>}>
    {!shown && <SettingsGroup><SettingsRow description={closed ? `Partages interdits pour ${name} ${setBy(state, 'islets')}.` : `${name} n’envoie et ne reçoit ni fichier ni texte copié.`}/></SettingsGroup>}
    {shown && withFiles && <section className="grid gap-2" aria-label="Fichiers">
      <SettingsLabel>Fichiers</SettingsLabel>
      <SettingsGroup>
        <Permission {...rule} rule="sendFiles" what="l’envoi de fichiers" icon={<FileUp/>} title="Envoyer des fichiers" description="Par un clic droit sur un fichier, puis « Envoyer vers… »."
          label={`Envoyer des fichiers depuis ${name}`} checked={sendFiles} disabled={busy} onChange={next => void setFiles(next, receiveFiles)}/>
        <Permission {...rule} rule="receiveFiles" what="la réception de fichiers" icon={<FileDown/>} title="Recevoir des fichiers" description="Dans Téléchargements › Osixia Atoll."
          label={`Recevoir des fichiers dans ${name}`} checked={receiveFiles} disabled={busy} onChange={next => void setFiles(sendFiles, next)}/>
        {/* « Rendre sûr » (ARCHITECTURE.md 11.7): chosen at each send, unless
            receiving files as they are is forbidden to this islet; then
            osixia-atoll-agent makes safe all it receives. Only a lock: the
            person has nothing to set here. */}
        {receiveFiles && (no('receiveAsIs') || settingRules(state)) && <SettingsRow icon={<ShieldCheck/>} title="Recevoir les fichiers tels quels"
          description={no('receiveAsIs') ? `Interdit ${setBy(state, 'islets')} : tout ce qu’il reçoit est rendu sûr.` : 'Chacun choisit, à chaque envoi, de les rendre sûrs ou non.'}>
          <IsletForbidLock state={state} id={id} rule="receiveAsIs" what="la réception des fichiers tels quels" busy={busy} run={run}/>
        </SettingsRow>}
      </SettingsGroup>
    </section>}
    {shown && withText && <section className="grid gap-2" aria-label="Texte copié">
      <SettingsLabel>Texte copié</SettingsLabel>
      <SettingsGroup>
        <Permission {...rule} rule="sendText" what="l’envoi du texte copié" icon={<ClipboardCopy/>} title="Envoyer le texte copié" description="Depuis la barre, après une copie."
          label={`Envoyer le texte copié depuis ${name}`} checked={sendText} disabled={busy} onChange={next => void setText(next, receiveText)}/>
        <Permission {...rule} rule="receiveText" what="la réception de texte" icon={<ClipboardPaste/>} title="Recevoir du texte" description="À coller avec Ctrl+V."
          label={`Recevoir du texte dans ${name}`} checked={receiveText} disabled={busy} onChange={next => void setText(sendText, next)}/>
        {/* A link opens in its usual browser; only for an islet that receives text. */}
        <Permission {...rule} rule="openUrls" what="l’ouverture des liens reçus" icon={<Globe/>} title="Ouvrir les liens reçus" description="Dans son navigateur habituel."
          label={`Ouvrir dans ${name} les liens reçus`} checked={text.openURLs?.includes(id) ?? false} disabled={busy || !receiveText}
          onChange={next => void run(() => api().SetIsletOpenURLs(id, next))}/>
      </SettingsGroup>
    </section>}
  </SettingsSection>;
}
