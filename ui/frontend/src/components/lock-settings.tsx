import { useState } from 'react';
import { Lock } from 'lucide-react';
import { api, type LockDelayKey, type LockDelayName, type PublicPolicy, type State } from '@/bridge';
import { lockedForAll, setBy } from '@/lib/organization';
import { FixLock, settingRules } from '@/components/admin-rules';
import { AdvancedSection } from '@/components/advanced-settings';
import { SettingsGroup, SettingsRow, SettingsSection } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';

type Run = (action: () => Promise<void>) => Promise<void>;

// A delay of the lock, in minutes, in words: by hours from one hour.
const lockDelay = (minutes: number) => minutes < 60 ? `${minutes} minutes` : minutes === 60 ? '1 heure' : `${minutes / 60} heures`;

type Props = {state: State; busy: boolean; run: Run};

const lockDescription = 'Verrouillé, l’ordinateur garde vos îlots en pause. Sans retour de votre part, il les ferme et s’éteint.';

// The lid only on a computer that has one, its switch found by osixia-atoll-agent.
const delayNames = (state: State) => (state.lock?.delays ?? []).map(d => d.name).filter(name => name !== 'lidLock' || !!state.lock?.hasLid);

// The delays of the lock (ARCHITECTURE.md 11.1.3, « Délais du verrouillage,
// habituels et en lieu public ») as the administrator sets them, on the page
// Protection in the administrator mode: the policy, each with its lock, and
// when it puts the person in a public place. osixia-atoll-agent checks them and
// applies, in a public place, the shorter of the two.
export function LockSettings({state, busy, run}: Props) {
  if (!state.lock?.delays?.length || !settingRules(state)) return null;
  return <AdvancedSection className="lg:col-span-2" description={lockDescription}>
    <LockRows state={state} busy={busy} run={run} admin/>
  </AdvancedSection>;
}

// The lock as the person sets it, within their policy, on « Mon espace »,
// the administrator mode open or not: the public place and the delay in
// use without activity at hand, the rest folded.
export function PersonalLockSection({state, busy, run}: Props) {
  const lock = state.lock;
  if (!lock?.delays?.length) return null;
  return <SettingsSection icon={<Lock/>} title="Verrouillage" description={lockDescription} bare>
    <SettingsGroup>
      <PublicPlaceRow state={state} busy={busy} run={run}/>
      <LockDelayRow state={state} busy={busy} run={run} name="idleLock" isPublic={!!lock.public} admin={false}/>
    </SettingsGroup>
    <AdvancedSection><LockRows state={state} busy={busy} run={run} admin={false}/></AdvancedSection>
  </SettingsSection>;
}

function PublicPlaceRow({state, busy, run}: Props) {
  const lock = state.lock;
  return <SettingsRow title="Lieu public" htmlFor="public-place"
    description={lock.publicForced ? `Fixé ${setBy(state, 'publicPlace')}` : lock.publicAutomatic ? 'Activé automatiquement.' : 'Des délais plus courts, quand d’autres personnes passent près de cet ordinateur.'}>
    <Switch id="public-place" checked={!!lock.public} disabled={busy || !!lock.publicForced || !!lock.publicAutomatic}
      onCheckedChange={on => void run(() => api().SetPublicPlace(on))}/>
  </SettingsRow>;
}

// When the public place comes on by itself, then the delays, usual or for a
// public place, the choice on top showing first the place the person is in.
// Theirs, but the one without activity in use, already above; those of the
// policy, each with its lock, for the administrator (admin).
function LockRows({state, busy, run, admin}: Props & {admin: boolean}) {
  const lock = state.lock;
  const [place, setPlace] = useState<'usual' | 'public'>(lock.public ? 'public' : 'usual');
  const imposed = !!lock.publicImposed || !!state.locked?.publicPlace;
  const fixed = lockedForAll(state, 'publicPlace') || (!admin && imposed);
  const isPublic = place === 'public';
  const names = delayNames(state).filter(name => admin || name !== 'idleLock' || isPublic !== !!lock.public);
  return <>
    {lock.publicMode && <SettingsRow title={admin ? 'Activation automatique par défaut' : 'Activation automatique'} htmlFor="public-policy"
      description={fixed ? `Réglée ${setBy(state, 'publicPlace')}.` : admin ? undefined : 'Vous pouvez aussi activer le lieu public vous-même.'}>
      <div className="flex items-center gap-1">
        {admin && <FixLock state={state} setting="publicPlace" what="ce choix" imposed={imposed} busy={busy} run={run}/>}
        <Select value={admin ? lock.publicPolicy : lock.publicMode} disabled={busy || fixed}
          onValueChange={value => void run(() => (admin ? api().SetPolicyPublicPlace : api().SetPublicMode)(value as PublicPolicy))}>
          <SelectTrigger id="public-policy" className="w-56"><SelectValue/></SelectTrigger>
          <SelectContent>
            <SelectItem value="never">Jamais</SelectItem>
            <SelectItem value="offsite">Hors du réseau de l’organisation</SelectItem>
            <SelectItem value="always">Toujours</SelectItem>
          </SelectContent>
        </Select>
      </div>
    </SettingsRow>}
    <SettingsRow className="py-3.5">
      <ToggleGroup type="single" variant="outline" value={place} onValueChange={value => value && setPlace(value as 'usual' | 'public')}
        className="grid w-full grid-cols-2" aria-label="Délais">
        <ToggleGroupItem value="usual">Habituel</ToggleGroupItem>
        <ToggleGroupItem value="public">Lieu public</ToggleGroupItem>
      </ToggleGroup>
    </SettingsRow>
    {names.map(name => <LockDelayRow key={name + place} state={state} busy={busy} run={run} name={name} isPublic={isPublic} admin={admin}/>)}
  </>;
}

const lockDelayTitles: Record<LockDelayName, string> = {
  lidLock: 'Verrouiller une fois le capot fermé',
  idleLock: 'Verrouiller en cas d’inactivité',
  lockOff: 'Éteindre l’ordinateur verrouillé',
  stayAwake: '« Rester allumé », au plus',
};

// A choice of a delay of the lock, in words.
function lockDelayLabel(name: LockDelayName, minutes: number): string {
  if (minutes === 0) return name === 'lidLock' ? 'Aussitôt' : 'Jamais';
  if (name === 'stayAwake') return lockDelay(minutes);
  return minutes === 1 ? 'Après 1 minute' : `Après ${lockDelay(minutes)}`;
}

// A delay of the lock, usual or for a public place (isPublic): theirs,
// within their policy, whose longest delay leaves them the shorter ones; in
// the administrator mode, the policy, its lock beside it (admin). osixia-atoll-agent
// checks it.
function LockDelayRow({state, busy, run, name, isPublic, admin}: Props & {name: LockDelayName; isPublic: boolean; admin: boolean}) {
  const delay = state.lock?.delays?.find(d => d.name === name);
  if (!delay?.choices?.length) return null;
  const [personal, most, limited] = isPublic ? [delay.publicMinutes, delay.publicMost, delay.publicLimited] : [delay.minutes, delay.most, delay.limited];
  const minutes = admin ? (isPublic ? delay.publicPolicyMinutes : delay.policyMinutes) : personal;
  const choices = delay.choices.includes(minutes) ? delay.choices : [...delay.choices, minutes].sort((a, b) => a - b);
  const id = `lock-delay-${name}${isPublic ? '-public' : ''}`;
  const key: LockDelayKey = isPublic ? `${name}Public` : name;
  const fixed = admin && lockedForAll(state, key);
  return <SettingsRow title={lockDelayTitles[name]} htmlFor={id}
    description={fixed ? `Réglé ${setBy(state, key)}.` : limited && !admin ? `${lockDelayLabel(name, most)} au plus, fixé ${setBy(state, key)}` : undefined}>
    <div className="flex items-center gap-1">
      {admin && <FixLock state={state} setting={key} what="ce délai" most imposed={limited} busy={busy} run={run}/>}
      <Select value={String(minutes)} disabled={busy || fixed}
        onValueChange={value => void run(() => (admin ? api().SetPolicyLockDelay : api().SetLockDelay)(name, isPublic, Number(value)))}>
        <SelectTrigger id={id} className="w-44"><SelectValue/></SelectTrigger>
        <SelectContent>{choices.map(m => <SelectItem key={m} value={String(m)} disabled={!admin && limited && m > most}>{lockDelayLabel(name, m)}</SelectItem>)}</SelectContent>
      </Select>
    </div>
  </SettingsRow>;
}
