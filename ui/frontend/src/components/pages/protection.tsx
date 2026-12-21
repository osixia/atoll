import { FixLock, settingRules } from '@/components/admin-rules';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { lockedForAll, setBy } from '@/lib/organization';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Bluetooth, Cable, Cpu, FolderLock, Monitor, Network, TriangleAlert, Usb, Waypoints, Wifi } from 'lucide-react';
import { DeviceItem, LendItem, lending, UseHereButton, useBorrowed } from '@/components/device-control';
import { api, isletName, onVaultRemovalProgress, type DockMode, type EnvironmentStatus, type HeldFunction, type Holder, type Firmware, type FirmwareState, type Holding, type Peripheral, type ProtectionGroup, type RememberedDock, type State } from '@/bridge';
import { useReserved } from '@/components/admin';
import { LockSettings } from '@/components/lock-settings';
import { administrationShown } from '@/lib/admin';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Spinner } from '@/components/ui/spinner';
import { isOpen, listNames } from '@/lib/environments';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { Hint } from '@/components/hint';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item';
import { Countdown, useCountdown } from '@/components/countdown';
import { CodeKindChoice, KeyPlug, keyMinCode, keyUnavailable, keyReady, useKeyCheck, type KeyCheck } from '@/components/code-kind-choice';

type Run = (action: () => Promise<void>) => Promise<void>;

// Each function in everyday words: what it is, said of it held by the
// computer or kept apart by Atoll (ARCHITECTURE.md 11.6.5).
const functions: Record<HeldFunction, {title: string; icon: ReactNode; computer: string; vm: string; plural: boolean}> = {
  network: {title: 'Wi-Fi et câble', icon: <Wifi/>, computer: 'Gérés par cet ordinateur.', vm: 'Isolés de cet ordinateur.', plural: true},
  usb: {title: 'Périphériques USB', icon: <Usb/>, computer: 'Gérés par cet ordinateur.', vm: 'Isolés de cet ordinateur.', plural: true},
  bluetooth: {title: 'Bluetooth', icon: <Bluetooth/>, computer: 'Géré par cet ordinateur.', vm: 'Isolé de cet ordinateur.', plural: false},
};

// One switch per group (one action per intention): on, everything of the
// group this computer can isolate is; off, the computer drives it all, the
// basic protection. osixia-atoll-agent finds what each needs and in what order
// (holders.StartGroup); the rows under the switch only say where each
// function is, and why one cannot be isolated. always are what the group
// keeps isolated whatever the switch: the private networks and the network
// of the islets, always in their VM (ARCHITECTURE.md 11.6.5).
const groups: {group: ProtectionGroup; title: string; icon: ReactNode; label: string; vm: string; computer: string; functions: HeldFunction[]; always?: {title: string; icon: ReactNode; description: string}[]}[] = [
  {group: 'network', title: 'Protection du réseau', icon: <Network/>, label: 'Isoler le Wi-Fi et le câble',
    vm: 'Ce qui vient du réseau n’atteint pas cet ordinateur.', computer: 'Protection de base : cet ordinateur gère lui-même le Wi-Fi et le câble.', functions: ['network'],
    always: [
      {title: 'Réseaux privés', icon: <Waypoints/>, description: 'Toujours isolés de cet ordinateur.'},
      {title: 'Réseau des îlots', icon: <Network/>, description: 'Toujours isolé de cet ordinateur.'},
    ]},
  {group: 'devices', title: 'Protection des périphériques', icon: <Cable/>, label: 'Isoler les périphériques',
    vm: 'Ce que vous branchez ou jumelez n’atteint pas cet ordinateur.', computer: 'Protection de base : cet ordinateur gère lui-même ce que vous branchez.', functions: ['usb', 'bluetooth']},
];


// Who keeps the functions that read what comes from outside: the computer
// itself, or Atoll apart from it. Isolating the USB is tried, then kept
// only once the person says all works, within 30 s; otherwise it comes back
// by itself, as the layout of the screens. osixia-atoll-agent checks and decides.
// What is not isolated from this computer: the groups it holds, the
// devices lent to it, the docks it remembers, the sockets it keeps. The page
// Protection shows it first, the view of the icon of the bar alone
// (MiniProtection).
function notIsolated(state: State) {
  const list = state.holdings ?? [];
  const exceptions = state.devices.filter(d => d.connected && lending(d));
  // The docks lent without question that are not lent now: unplugged, or
  // left unused; forgotten here without having them at hand.
  const remembered = (state.rememberedDocks ?? []).filter(r => !exceptions.some(d => d.lendIdentity === r.identity));
  const usb = list.find(h => h.function === 'usb');
  const apart = usb?.holder === 'vm' && usb.unprotectedKinds?.length && usb.unprotectedReason ? usb : null;
  // The groups the computer holds, wholly or in part, isolated being the
  // normal state, never said (ARCHITECTURE.md 11.6.5).
  const reduced = groups.map(group => ({group, rows: group.functions.map(f => list.find(h => h.function === f)).filter((h): h is Holding => !!h && h.holder === 'computer')}))
    .filter(g => g.rows.length > 0);
  return {reduced, exceptions, remembered, apart, any: reduced.length > 0 || exceptions.length > 0 || remembered.length > 0 || !!apart};
}

export function NotIsolatedItems({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {reduced, exceptions, remembered, apart} = notIsolated(state);
  return <>
    {reduced.map(({group, rows}) => <ReducedItem key={group.group} group={group} rows={rows} state={state} busy={busy} run={run}/>)}
    {exceptions.map(d => <LendItem key={d.id} device={d} state={state} busy={busy} run={run}/>)}
    {remembered.map(r => <RememberedDockItem key={r.identity} dock={r} busy={busy} run={run}/>)}
    {apart && <UnprotectedItem holding={apart}/>}
  </>;
}

export function ProtectionPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const list = state.holdings ?? [];
  const trial = list.find(h => h.trialUntil > 0);
  const {any} = notIsolated(state);
  // No title of its own, the tab says it: only what is not isolated, then
  // the space of the person, the delays of the lock in the advanced
  // settings; a sentence when there is nothing to show.
  return <div className="grid items-start gap-x-6 gap-y-8 lg:grid-cols-2">
    {(!list.length || (!any && !state.vault?.available)) && <p className="px-1 text-sm text-muted-foreground lg:col-span-2">Le service Osixia Atoll ne répond pas.</p>}
    {/* What the computer drives itself, with the basic protection: first,
        over the whole width, and only while there is some (ARCHITECTURE.md
        11.6.1 and 11.6.5). */}
    {any && <SettingsSection icon={<TriangleAlert className="text-amber-600 dark:text-amber-400"/>} title="Pas isolés de cet ordinateur" className="lg:col-span-2"
      description="Gérés par cet ordinateur lui-même, avec la protection de base.">
      <NotIsolatedItems state={state} busy={busy} run={run}/>
    </SettingsSection>}
    {/* A trial started in the administration, then left: answered here. */}
    {trial && !administrationShown(state) && <TrialDialog holding={trial} busy={busy} run={run}/>}
    <SpaceSection state={state} busy={busy} run={run}/>
    <DockSettings state={state} busy={busy} run={run}/>
    <LockSettings state={state} busy={busy} run={run}/>
    {administrationShown(state) && state.firmware && <FirmwareSection firmware={state.firmware}/>}
  </div>;
}

export function DockSettings({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const reserved = useReserved(state);
  const dock = state.dockSetting;
  if (!dock) return null;
  const admin = settingRules(state);
  const locked = lockedForAll(state, 'lend') || (!admin && dock.imposed);
  const mode = admin ? dock.default : dock.mode;
  const choose = (next: DockMode) => {
    const save = () => void run(() => api().SetDockMode(next, admin));
    if (next === 'always') reserved.guard(save);
    else save();
  };
  return <SettingsSection title="Stations d’accueil" icon={<Monitor/>}
    description="Pour afficher l’image sur les écrans reliés à une station DisplayLink, cet ordinateur doit gérer la station lui-même, avec la protection de base.">
    <SettingsRow title={admin ? 'Utilisation par défaut' : 'Au branchement'} htmlFor="dock-mode"
      description={locked ? `Réglé ${setBy(state, 'lend')}.` : mode === 'ask' ? 'Les stations déjà autorisées restent reconnues.' : undefined}>
      <div className="flex items-center gap-1">
        <FixLock state={state} setting="lend" what="ce choix" imposed={dock.imposed} busy={busy} run={run}/>
        <Select value={mode} disabled={busy || locked} onValueChange={value => choose(value as DockMode)}>
          <SelectTrigger id="dock-mode" className="w-40"><SelectValue/></SelectTrigger>
          <SelectContent>
            <SelectItem value="never">Jamais</SelectItem>
            <SelectItem value="ask">Demander</SelectItem>
            <SelectItem value="always">Toujours</SelectItem>
          </SelectContent>
        </Select>
      </div>
    </SettingsRow>
    {reserved.dialog}
  </SettingsSection>;
}

// The protections the firmware and the processor of this computer give,
// as osixia-atoll-agent read them at its start (ARCHITECTURE.md 11.1.3):
// for the administrator, read only; nothing is blocked by them.
const firmwareRows: {key: keyof Firmware; title: string; description: string; off: string; absent: string}[] = [
  {key: 'secureBoot', title: 'Démarrage vérifié', description: 'Seul un système reconnu peut démarrer cet ordinateur.',
    off: 'Se règle dans les réglages de démarrage de cet ordinateur.', absent: 'Cet ordinateur ne le permet pas.'},
  {key: 'memoryErased', title: 'Mémoire effacée au redémarrage', description: 'Redémarré sur un autre système, cet ordinateur ne laisse rien relire de ce qui était ouvert.',
    off: 'Se règle dans les réglages de démarrage de cet ordinateur.', absent: 'Cet ordinateur ne le permet pas.'},
  {key: 'memoryEncrypted', title: 'Mémoire chiffrée', description: 'Ce qui est ouvert reste illisible, même pour qui démonte cet ordinateur.',
    off: 'Se règle dans les réglages de démarrage de cet ordinateur, s’il le permet.', absent: 'Cet ordinateur ne le permet pas.'},
  {key: 'dma', title: 'Ports protégés contre la lecture de la mémoire', description: 'Un périphérique branché ne peut pas lire ce qui est ouvert.',
    off: 'Se règle dans les réglages de démarrage de cet ordinateur.', absent: 'Cet ordinateur ne le permet pas.'},
  {key: 'tpm', title: 'Puce de sécurité', description: 'Garde les clés qui protègent les données de cet ordinateur.',
    off: 'Trop ancienne pour servir.', absent: 'Cet ordinateur n’en a pas.'},
];

const firmwareValue: Record<FirmwareState, string> = {on: 'Oui', off: 'Non', absent: 'Non', unknown: 'Inconnu'};

function FirmwareSection({firmware}: {firmware: Firmware}) {
  return <SettingsSection icon={<Cpu/>} title="Protections de cet ordinateur" description="Assurées par cet ordinateur lui-même, contre qui l’aurait en main.">
    {firmwareRows.map(row => {
      const value = firmware[row.key];
      const more = value === 'off' ? row.off : value === 'absent' ? row.absent : '';
      return <SettingsRow key={row.key} title={row.title} description={more ? `${row.description} ${more}` : row.description}>
        {value === 'unknown'
          ? <Hint label="Cet ordinateur ne permet pas de le savoir."><span tabIndex={0} className="text-sm text-muted-foreground">{firmwareValue[value]}</span></Hint>
          : <span className={value === 'on' ? 'text-sm' : 'text-sm text-warning'}>{firmwareValue[value]}</span>}
      </SettingsRow>;
    })}
  </SettingsSection>;
}

// A group the computer holds, wholly or in part: what it lets through, and
// why; a protection that stopped, its retry.
const reducedWords: Record<ProtectionGroup, {title: string; risk: string}> = {
  network: {title: 'Le réseau', risk: 'Ce qui vient du réseau peut atteindre cet ordinateur.'},
  devices: {title: 'Les périphériques', risk: 'Ce que vous branchez ou jumelez peut atteindre cet ordinateur.'},
};

function ReducedItem({group, rows, state, busy, run}: {group: typeof groups[number]; rows: Holding[]; state: State; busy: boolean; run: Run}) {
  const [retrying, setRetrying] = useState(false);
  const words = reducedWords[group.group];
  // The whole group, or the functions of it the computer holds.
  const title = rows.length === group.functions.length ? words.title : wordsList(rows.map(h => functions[h.function].title));
  const fallen = rows.filter(h => h.fallen);
  const cannot = rows.find(h => !h.vmPossible);
  const imposed = state.isolation?.[group.group] !== undefined || lockedForAll(state, 'isolation');
  // The person who can change it is sent to the administration; the others
  // are told who decided.
  const settable = !imposed && (administrationShown(state) || (!!state.admin?.available && !state.admin.protected));
  let why: ReactNode;
  if (rows.some(h => h.changing || h.trialUntil > 0)) why = 'Changement en cours…';
  else if (fallen.length) why = <span className="text-warning">La protection s’est arrêtée : cet ordinateur a repris le relais.</span>;
  else if (cannot) why = cannot.whyNotVM || 'Cet ordinateur ne permet pas de l’isoler.';
  else why = settable ? 'Se règle dans Administration.' : `Décidé ${setBy(state, 'isolation')}.`;
  return <Item variant="outline" size="sm" className="flex-wrap">
    <ItemMedia variant="icon">{group.icon}</ItemMedia>
    <ItemContent>
      <ItemTitle>{title}</ItemTitle>
      <ItemDescription className="line-clamp-none text-pretty">{words.risk} {why}</ItemDescription>
    </ItemContent>
    {fallen.length > 0 && <ItemActions>
      <Button size="sm" disabled={busy || retrying} onClick={() => {
        setRetrying(true);
        void run(async () => { for (const h of fallen) await api().RetryHolder(h.function); }).finally(() => setRetrying(false));
      }}>{retrying && <Spinner/>}Réessayer</Button>
    </ItemActions>}
  </Item>;
}

// The two groups, each with its functions under it: who holds them is the
// computer's (ARCHITECTURE.md 11.6.5), changed in the administration with
// its trial; the page Protection says only what is not isolated.
export function IsolationSections({state, busy, run, editable = false}: {state: State; busy: boolean; run: Run; editable?: boolean}) {
  const list = state.holdings ?? [];
  const trial = list.find(h => h.trialUntil > 0);
  const changing = list.some(h => h.changing) || !!trial;
  return <>
    {groups.map(group => {
      const rows = group.functions.map(f => list.find(h => h.function === f)).filter((h): h is Holding => !!h);
      return rows.length > 0 && <SettingsSection key={group.group} icon={group.icon} title={group.title}>
        <GroupRow group={group} rows={rows} state={state} busy={busy || changing} run={run} editable={editable}/>
        {rows.map(h => <FunctionRow key={h.function} holding={h} busy={busy} run={run}/>)}
        {group.always?.map(a => <SettingsRow key={a.title} icon={a.icon} title={a.title} description={a.description}/>)}
        {editable && group.group === 'devices' && state.usbFallback != null && <FallbackRow state={state} busy={busy} run={run}/>}
      </SettingsSection>;
    })}
    {trial && <TrialDialog holding={trial} busy={busy} run={run}/>}
  </>;
}

// Whether the computer takes back its USB plugs for its keyboards and mice
// when their protection keeps stopping (ARCHITECTURE.md 11.6.1,
// « Défaillance »): a setting of the computer.
function FallbackRow({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  return <SettingsRow title="Claviers et souris de secours" htmlFor="usb-fallback" whole
    description={`Si cette protection s’arrête plusieurs fois, cet ordinateur reprend ses prises USB pour les claviers et souris seulement. Sans cela, un ordinateur sans clavier intégré peut rester sans clavier jusqu’au redémarrage.${lockedForAll(state, 'usbFallbackOff') ? ' Réglé par votre organisation.' : ''}`}>
    <Switch id="usb-fallback" checked={state.usbFallback ?? true} disabled={busy || lockedForAll(state, 'usbFallbackOff')} onCheckedChange={on => void run(() => api().SetUSBFallback(on))}/>
  </SettingsRow>;
}

// Asked « Plus tard » to the security key the policy imposes: until the
// next opening of the space, that of this interface.
let keyLater = false;

// The security key the policy imposes on a person whose space opens by a
// code (ARCHITECTURE.md 6.0.1): asked once the space is open, at each
// opening until it is done, « Plus tard » leaving it for the next; only
// where a key may serve here.
export function KeyRequiredPrompt({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const vault = state.vault;
  const [later, setLater] = useState(keyLater);
  const [registering, setRegistering] = useState(false);
  if (!vault?.exists || !vault.keyRequired || vault.key || !vault.keyOffered || later) return null;
  const postpone = () => { keyLater = true; setLater(true); };
  if (registering) return <ChangeSecret state={state} busy={busy} run={run} minSecret={vault.minSecret ?? 0} keyOffered hasKey={false} keyRequired minKeyCode={vault.minKeyCode ?? 0} startOpen hideTrigger onClosed={() => setRegistering(false)}/>;
  return <Dialog open onOpenChange={next => { if (!next) postpone(); }}>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Enregistrez votre clé de sécurité</DialogTitle>
        <DialogDescription>Une clé de sécurité est exigée {vault.keyRequiredBy || setBy(state, 'securityKey')} à la place de votre code de déverrouillage. Après son enregistrement, gardez-la à portée de main pour chaque démarrage.</DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="ghost" onClick={postpone}>Plus tard</Button>
        <Button onClick={() => setRegistering(true)}>Enregistrer ma clé</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// The form of a new code of unlocking of the person, in the administrator
// mode (ARCHITECTURE.md 6.0.1): its fewest characters, where the computer
// limits the tries (a PIN) and where nothing does (a long code), and the
// security key imposed. A code already chosen stays.
function CodeRulesRows({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const rules = state.codeRules;
  if (!rules) return null;
  const keyLocked = lockedForAll(state, 'securityKey');
  const row = (kind: 'pin' | 'code', title: string, description: string, value: number, choices: number[]) => {
    const key = kind === 'pin' ? 'pinMin' : 'codeMin';
    const locked = lockedForAll(state, key);
    return <SettingsRow title={title} htmlFor={`code-min-${kind}`}
      description={locked ? `${description} Longueur fixée ${setBy(state, key)}.` : description}>
      <Select value={String(value)} disabled={busy || locked} onValueChange={next => void run(() => api().SetPolicyCodeMin(kind, Number(next)))}>
        <SelectTrigger id={`code-min-${kind}`} className="w-44"><SelectValue/></SelectTrigger>
        <SelectContent>{choices.map(n => <SelectItem key={n} value={String(n)}>{n} caractères au moins</SelectItem>)}</SelectContent>
      </Select>
    </SettingsRow>;
  };
  return <>
    {row('pin', 'Longueur d’un code court', 'Sur un ordinateur qui limite les essais, et pour le code donné à une clé de sécurité. Vaut pour un nouveau code.', rules.pinMin, rules.pinChoices)}
    {row('code', 'Longueur d’un code long', 'Sur un ordinateur qui ne limite pas les essais. Vaut pour un nouveau code.', rules.codeMin, rules.codeChoices)}
    <SettingsRow title="Exiger une clé de sécurité" htmlFor="security-key-required"
      description={`Pour cette personne, à la place d’un code. Si elle a déjà un code, elle est invitée à enregistrer sa clé à chaque ouverture.${keyLocked ? ' Réglé ' + setBy(state, 'securityKey') + '.' : ''}`}>
      <Switch id="security-key-required" checked={rules.securityKey} disabled={busy || keyLocked} onCheckedChange={on => void run(() => api().SetPolicyRule('securityKey', !on))}/>
    </SettingsRow>
  </>;
}

// The space of the person, protected by their secret or not
// (ARCHITECTURE.md 6.0.1): « Protéger par un code » closes the islets open,
// named in the question, then starts the interface again on the choice of
// one, where the islets move in.
export function SpaceSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const vault = state.vault;
  const [asking, setAsking] = useState(false);
  const open = (state.environments ?? []).filter(isOpen);
  if (!vault?.available) return null;
  const locked = lockedForAll(state, 'vault');
  const by = setBy(state, 'vault');
  return <SettingsSection icon={<FolderLock/>} title="Votre espace">
    <SettingsRow title={vault.exists ? 'Protégé par votre code de déverrouillage' : 'Sans code de déverrouillage'}
      description={vault.exists ? (vault.required ? `Code de déverrouillage imposé ${by}. Vos îlots et vos réglages restent protégés.` : 'Vos îlots et vos réglages ne s’ouvrent qu’avec votre code de déverrouillage.')
        : vault.required ? `Un code de déverrouillage est imposé ${by}. Protégez votre espace pour continuer.` : 'Vos îlots et vos réglages sont lisibles par qui a cet ordinateur en main, sauf si son disque est déjà chiffré.'}>
      {!vault.exists && <Button size="sm" disabled={busy} onClick={() => setAsking(true)}>Protéger par un code</Button>}
      {vault.exists && <div className="flex flex-wrap gap-2"><ChangeSecret state={state} busy={busy} run={run} minSecret={vault.minSecret ?? 0} keyOffered={!!vault.keyOffered} hasKey={!!vault.key} keyRequired={!!vault.keyRequired} minKeyCode={vault.minKeyCode ?? 0}/>{!vault.required && <ChangeSecret state={state} busy={busy} run={run} minSecret={0} keyOffered={false} hasKey={!!vault.key} remove/>}</div>}
    </SettingsRow>
    {settingRules(state) && <SettingsRow title="Exiger un code de déverrouillage"
      description={locked ? `Réglé ${by}.` : 'Pour cette personne. Elle choisit elle-même son code de déverrouillage ou sa clé de sécurité.'}>
      <Switch aria-label="Exiger un code de déverrouillage" checked={vault.required} disabled={busy || locked} onCheckedChange={required => void run(() => api().SetPolicyRule('vault', !required))}/>
    </SettingsRow>}
    {settingRules(state) && <CodeRulesRows state={state} busy={busy} run={run}/>}
    <Dialog open={asking} onOpenChange={setAsking}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Protéger votre espace par un code de déverrouillage ?</DialogTitle>
          <DialogDescription>
            Osixia Atoll redémarre pour que vous choisissiez votre code de déverrouillage, puis range vos îlots dans votre espace protégé.
            {open.length > 0 && ` ${listNames(open)} ${open.length > 1 ? 'vont se fermer' : 'va se fermer'} : enregistrez d’abord votre travail.`}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={() => setAsking(false)}>Annuler</Button>
          <Button disabled={busy} onClick={() => void run(() => api().ProtectSpace())}>{busy && <Spinner/>}{open.length > 0 ? 'Fermer et continuer' : 'Continuer'}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </SettingsSection>;
}

// A dock lent without question, not lent now: forgetting it asks again at
// its next plugging in; nothing is lost, no confirmation.
function RememberedDockItem({dock, busy, run}: {dock: RememberedDock; busy: boolean; run: Run}) {
  return <Item variant="outline" size="sm" className="flex-wrap">
    <ItemMedia variant="icon"><Monitor/></ItemMedia>
    <ItemContent>
      <ItemTitle>{dock.name}</ItemTitle>
      <ItemDescription>Utilisée sans question, avec la protection de base.</ItemDescription>
    </ItemContent>
    <Button size="sm" variant="ghost" disabled={busy} onClick={() => void run(() => api().ForgetDock(dock.identity))}>Oublier</Button>
  </Item>;
}

// A kind of device as the person says it, with its article: by its
// functions, never the name it gives itself (ARCHITECTURE.md 10.4).
const kindWords: Record<string, string> = {
  storage: 'un disque', keyboard: 'un clavier', mouse: 'une souris', camera: 'une webcam', audio: 'un périphérique audio',
  network: 'un adaptateur réseau', smartcard: 'un lecteur de carte', printer: 'une imprimante', phone: 'un téléphone',
  computer: 'un ordinateur', adapter: 'un adaptateur Bluetooth', dock: 'une station d’accueil', other: 'un périphérique', unknown: 'un périphérique inconnu',
};

function wordsList(words: string[]) {
  return words.length < 2 ? words.join('') : `${words.slice(0, -1).join(', ')} et ${words[words.length - 1]}`;
}

// The devices plugged where the computer keeps its sockets while the USB VM
// holds the others (ARCHITECTURE.md 11.6.1): which, why, and what to do.
function UnprotectedItem({holding: h}: {holding: Holding}) {
  const kinds = (h.unprotectedKinds ?? []).map(k => kindWords[k] ?? 'un périphérique');
  const one = kinds.length === 1;
  const risk = `Un périphérique piégé branché sur ${one ? 'cette prise' : 'ces prises'} pourrait atteindre cet ordinateur.`;
  const why = {
    disk: `${one ? 'Il est branché sur une prise' : 'Ils sont branchés sur des prises'} que cet ordinateur garde pour lui, parce qu’un disque dont il se sert y est branché. ${risk} Une fois ce disque débranché, ${one ? 'cette prise sera protégée' : 'ces prises seront protégées'}.`,
    hardware: `Cet ordinateur ne permet pas de protéger ${one ? 'la prise où il est branché' : 'les prises où ils sont branchés'}. ${risk} Branchez plutôt vos périphériques sur une autre prise.`,
    check: `${one ? 'La prise où il est branché n’a pas encore pu être vérifiée' : 'Les prises où ils sont branchés n’ont pas encore pu être vérifiées'}. ${risk} La vérification se refait d’elle-même.`,
  }[h.unprotectedReason || 'check'];
  return <Item variant="outline" size="sm">
    <ItemMedia className="[&_svg]:size-4"><Usb/></ItemMedia>
    <ItemContent>
      <ItemTitle>{one ? 'Ce périphérique n’est pas isolé' : 'Ces périphériques ne sont pas isolés'} : {wordsList(kinds)}</ItemTitle>
      <ItemDescription className="line-clamp-none text-pretty">{why}</ItemDescription>
    </ItemContent>
  </Item>;
}

// The switch of a group: on while any of its functions is apart. It shows at
// once what was asked, a spinner beside it, until osixia-atoll-agent answers.
function GroupRow({group, rows, state, busy, run, editable}: {group: typeof groups[number]; rows: Holding[]; state: State; busy: boolean; run: Run; editable: boolean}) {
  // The devices of the islets the switch unplugs while it changes, asked
  // about first (unplugging).
  const [unplugging, setUnplugging] = useState<{to: Holder; devices: Peripheral[]} | null>(null);
  // Back to the computer lowers the protection: reserved, the code asked
  // once when the administrator mode is closed (ARCHITECTURE.md 12.10).
  const reserved = useReserved(state);
  // What was just asked, shown at once until the state of osixia-atoll-agent shows
  // it: the change in progress, its confirmation, its failure, or done;
  // at most 10 s, for a request it refused without a change.
  const [asked, setAsked] = useState<Holder | null>(null);
  const failure = rows.map(h => h.failure).find(Boolean) ?? '';
  const failureAtClick = useRef('');
  const apart = rows.some(h => h.holder === 'vm');
  const moving = rows.some(h => h.changing || h.trialUntil > 0);
  const ask = (to: Holder) => {
    failureAtClick.current = failure;
    setAsked(to);
    void run(() => api().TryGroup(group.group, to));
  };
  useEffect(() => {
    if (!asked) return;
    if (moving || (!!failure && failure !== failureAtClick.current) || apart === (asked === 'vm')) { setAsked(null); return; }
    const timer = setTimeout(() => setAsked(null), 10_000);
    return () => clearTimeout(timer);
  }, [asked, moving, failure, apart]);
  const changing = moving || asked !== null;
  const toward: Holder = asked ?? (apart ? 'computer' : 'vm');
  const imposed = state.isolation?.[group.group] !== undefined || lockedForAll(state, 'isolation');
  const canIsolate = rows.some(h => h.holder === 'computer' && h.vmPossible && !h.fallen);
  const canGiveBack = rows.filter(h => h.holder === 'vm').every(h => h.computerPossible && !h.locked);
  const canSwitch = !imposed && (apart ? canGiveBack : canIsolate);
  let description: ReactNode = apart ? group.vm : group.computer;
  if (changing) {
    description = toward === 'vm' ? 'Isolement en cours…' : 'Retour à la protection de base…';
  } else if (imposed || !editable) {
    description = <>{description} {administrationShown(state) && !imposed ? 'Se règle dans Administration.' : `Fixé ${setBy(state, 'isolation')}.`}</>;
  } else if (!apart && !canIsolate) {
    description = 'Cet ordinateur ne permet pas de l’isoler.';
  } else if (apart && !canGiveBack) {
    // Our ISO, or a computer that cannot drive it: no basic protection.
    description = <>{description} Toujours isolé sur cet ordinateur.</>;
  }
  if (failure && !changing) {
    description = <><span className="text-destructive">Le changement n’a pas abouti : {failure}</span> {description}</>;
  }
  const id = `protection-${group.group}`;
  return <>
    <SettingsRow title={group.label} description={description} htmlFor={id} whole>
      <div className="flex items-center gap-2">
        {changing && <Spinner className="text-muted-foreground"/>}
        <Switch id={id} checked={changing ? toward === 'vm' : apart} disabled={busy || changing || !canSwitch || !editable}
          onCheckedChange={on => {
            const to: Holder = on ? 'vm' : 'computer';
            const go = () => {
              const devices = unplugged(rows, to, state);
              if (devices.length) setUnplugging({to, devices});
              else ask(to);
            };
            if (to === 'computer') reserved.guard(go);
            else go();
          }}/>
      </div>
    </SettingsRow>
    {reserved.dialog}
    {unplugging && <UnplugDialog devices={unplugging.devices} islets={state.environments} onCancel={() => setUnplugging(null)} onGo={() => {
      const to = unplugging.to;
      setUnplugging(null);
      ask(to);
    }}/>}
  </>;
}

// Where a function of a group is, and why it cannot be isolated; a VM that
// kept failing, its retry.
function FunctionRow({holding: h, busy, run}: {holding: Holding; busy: boolean; run: Run}) {
  const [retrying, setRetrying] = useState(false);
  const words = functions[h.function];
  let description: ReactNode = h.holder === 'vm' ? words.vm : h.whyNotVM ? `${words.computer} ${h.whyNotVM}` : words.computer;
  let action: ReactNode = null;
  if (h.changing || h.trialUntil > 0) {
    description = 'Changement en cours…';
  } else if (h.fallen) {
    description = <span className="text-warning">La protection s’est arrêtée : cet ordinateur a repris le relais.</span>;
    action = <Button size="sm" disabled={busy || retrying} onClick={() => { setRetrying(true); void run(() => api().RetryHolder(h.function)).finally(() => setRetrying(false)); }}>{retrying && <Spinner/>}Réessayer</Button>;
  }
  return <SettingsRow icon={words.icon} title={words.title} description={description}>{action}</SettingsRow>;
}

// Kept only once the person says all works, with the keyboard or the mouse
// the change may take away: the USB devices only (holders.asksConfirmation);
// without an answer, it comes back by itself, as osixia-atoll-agent counts. The
// other functions are kept once osixia-atoll-agent has checked them: nothing the
// person could check from this window would say more, and their switch
// brings them back.
function TrialDialog({holding: h, busy, run}: {holding: Holding; busy: boolean; run: Run}) {
  const [asked, setAsked] = useState<'keep' | 'back' | null>(null);
  const ask = (what: 'keep' | 'back', action: () => Promise<void>) => {
    setAsked(what);
    void run(action).finally(() => setAsked(null));
  };
  const words = functions[h.function];
  const remaining = useCountdown(h.trialUntil);
  const apart = h.holder === 'vm';
  const back = words.plural ? 'reviendront' : 'reviendra';
  // « Conserver » has the focus when the question comes: Enter keeps, from
  // the keyboard whose working it proves.
  const keep = useRef<HTMLButtonElement>(null);
  return <Dialog open onOpenChange={open => { if (!open) void run(() => api().RevertHolder(h.function)); }}>
    <DialogContent onOpenAutoFocus={e => { e.preventDefault(); keep.current?.focus(); }}>
      <DialogHeader>
        <DialogTitle>Tout fonctionne ?</DialogTitle>
        <DialogDescription>
          {words.title} {words.plural ? 'sont' : 'est'} maintenant {apart ? (words.plural ? 'isolés de' : 'isolé de') : (words.plural ? 'gérés par' : 'géré par')} cet ordinateur. Sans réponse, {words.plural ? 'ils' : 'il'} {back} comme avant.
          {h.function === 'usb' && ' Si le clavier ou la souris ne répondent plus, attendez : ils reviendront d’eux-mêmes.'}
        </DialogDescription>
      </DialogHeader>
      <Countdown remaining={remaining}/>
      <DialogFooter>
        <Button variant="ghost" disabled={busy || !!asked} onClick={() => ask('back', () => api().RevertHolder(h.function))}>{asked === 'back' && <Spinner/>}Annuler</Button>
        <Button ref={keep} disabled={busy || !!asked || remaining === 0} onClick={() => ask('keep', () => api().ConfirmHolder(h.function))}>{asked === 'keep' && <Spinner/>}Conserver</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// The devices given to an islet that a change of a group toward to unplugs
// while it happens: the USB devices for the USB controllers, the Bluetooth
// ones for the adapter, of each function that moves.
function unplugged(rows: Holding[], to: Holder, state: State): Peripheral[] {
  const buses = new Set<string>(rows.filter(h => h.holder !== to && (h.function === 'usb' || h.function === 'bluetooth')).map(h => h.function));
  return state.devices.filter(d => buses.has(d.bus) && !!d.attached);
}

// Asked when it arises: what the islets lose for a few seconds, and that
// what they do with it is to save first; they get it back by themselves.
function UnplugDialog({devices, islets, onCancel, onGo}: {devices: Peripheral[]; islets: EnvironmentStatus[]; onCancel(): void; onGo(): void}) {
  return <Dialog open onOpenChange={open => { if (!open) onCancel(); }}>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Débrancher ces périphériques un instant ?</DialogTitle>
        <DialogDescription>Ils quittent leur îlot pendant le changement, puis y reviennent d’eux-mêmes. Enregistrez d’abord ce que vous faites avec eux.</DialogDescription>
      </DialogHeader>
      <ul className="grid gap-1 text-sm">{devices.map(d => <li key={d.id}>{d.name} {isletName(islets, d.attached) && <span className="text-muted-foreground">· dans {isletName(islets, d.attached)}</span>}</li>)}</ul>
      <DialogFooter>
        <Button variant="ghost" onClick={onCancel}>Annuler</Button>
        <Button onClick={onGo}>Continuer</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// KeysInIslets are the security keys an islet holds, to use here: given
// back when the window closes (ARCHITECTURE.md 11.6.1).
function KeysInIslets({state, ids, busy, run, onUsed}: {state: State; ids: string[]; busy: boolean; run: Run; onUsed(id: string): void}) {
  const keys = state.devices.filter(d => ids.includes(d.id) && d.attached);
  if (keys.length === 0) return null;
  return <ItemGroup className="gap-2">{keys.map(d => <DeviceItem key={d.id} device={d} colors={state.environmentColors} islets={state.environments}>
    <ItemActions><UseHereButton device={d} islets={state.environments} busy={busy} run={run} onUsed={onUsed}/></ItemActions>
  </DeviceItem>)}</ItemGroup>;
}

// The security key, followed by osixia-atoll-agent (ACTION_CHECK_SECURITY_KEY).
const checkKey = (seen: KeyCheck) => api().CheckSecurityKey(seen);

// Changing the secret of the space: the current one first, which
// osixia-atoll-agent checks and counts as at the opening, then the new one twice.
// The recovery code stays the same.
// minSecret: the fewest characters of the new code, 0 for none, as
// osixia-atoll-agent says. keyOffered: the new code may be that of a security key;
// hasKey: the space opens by the key of the person now, plugged in to
// change it. keyRequired: the policy leaves the key alone to choose, whose
// code given to it has minKeyCode characters at least (ARCHITECTURE.md
// 6.0.1). startOpen opens it at once, without its button where
// hideTrigger, onClosed told when it closes, onDone when the code changed
// (a menu without the line « Code changé. » tells it itself).
export function ChangeSecret({state, busy, run, minSecret, keyOffered, hasKey, remove = false, keyRequired = false, minKeyCode = 0, startOpen = false, hideTrigger = false, onClosed, onDone}: {state: State; busy: boolean; run: Run; minSecret: number; keyOffered: boolean; hasKey: boolean; remove?: boolean; keyRequired?: boolean; minKeyCode?: number; startOpen?: boolean; hideTrigger?: boolean; onClosed?: () => void; onDone?: () => void}) {
  const [open, setOpen] = useState(startOpen);
  const [ticket, setTicket] = useState('');
  const ticketRef = useRef('');
  const active = useRef(false);
  const [current, setCurrent] = useState('');
  const [secret, setSecret] = useState('');
  const [again, setAgain] = useState('');
  const [chosenKey, setUseKey] = useState(hasKey);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  useEffect(() => {
    if (!remove || !working) { setProgress(null); return; }
    return onVaultRemovalProgress((done, total) => setProgress(total > 0 ? Math.min(100, Math.floor(done * 100 / total)) : null));
  }, [remove, working]);
  const useKey = keyOffered && (chosenKey || (keyRequired && !remove));
  // The key imposed where it cannot serve: no new code here.
  const keyMissing = !!ticket && !remove && keyRequired && !keyOffered;
  const keyNeeded = ticket ? !remove && useKey : hasKey;
  const keyCheck = useKeyCheck(open && keyNeeded, checkKey);
  const plugged = !keyNeeded || keyReady(keyCheck);
  const twice = !useKey || hasKey || !keyCheck?.hasCode;
  const borrowed = useBorrowed();
  const discard = () => {
    const previous = ticketRef.current;
    ticketRef.current = '';
    setTicket('');
    if (previous) void api().CancelSecretChange(previous).catch(() => {});
  };
  useEffect(() => {
    active.current = open;
    return () => {
      active.current = false;
      const previous = ticketRef.current;
      ticketRef.current = '';
      if (previous) void api().CancelSecretChange(previous).catch(() => {});
    };
  }, [open]);
  const close = () => { discard(); setOpen(false); setCurrent(''); setSecret(''); setAgain(''); setError(''); setUseKey(hasKey); borrowed.giveBack(); onClosed?.(); };
  // A code given to the key has the fewest characters of the policy; one it
  // has stays as it is.
  const least = useKey ? twice ? Math.max(minKeyCode, keyMinCode) : keyMinCode : minSecret;
  const short = [...secret].length < Math.max(least, 1);
  const ready = !working && !busy && !keyMissing && plugged && (ticket ? remove || (!short && (!twice || secret === again)) : !!current);
  const submit = async () => {
    if (!ready) return;
    setWorking(true);
    setError('');
    try {
      if (!ticket) {
        const next = await api().VerifySecret(current);
        setCurrent('');
        if (!next) throw new Error('La vérification n’a pas abouti. Réessayez.');
        if (!active.current) { void api().CancelSecretChange(next).catch(() => {}); return; }
        ticketRef.current = next;
        setTicket(next);
      } else {
        // The authorization is single-use, even when the change fails.
        const authorized = ticketRef.current;
        ticketRef.current = '';
        if (remove) await api().RemoveSecret(authorized);
        else await api().ChangeSecret(authorized, secret, useKey);
        close(); setDone(true); onDone?.();
      }
    } catch (reason) {
      discard(); setCurrent(''); setSecret(''); setAgain('');
      setError(reason instanceof Error ? reason.message : String(reason));
    } finally { setWorking(false); }
  };
  return <>
    <div className="flex items-center gap-3">
      {done && <span role="status" className="text-sm text-muted-foreground">{remove ? 'Code retiré.' : 'Code changé.'}</span>}
      {!hideTrigger && <Button size="sm" variant={remove ? "outline" : "default"} disabled={busy} onClick={() => { setDone(false); setOpen(true); }}>{remove ? "Retirer le code" : "Changer de code"}</Button>}
    </div>
    <Dialog open={open} onOpenChange={next => { if (!working && !next) close(); }}>
      <DialogContent>
        <form className="grid gap-4" onSubmit={event => { event.preventDefault(); void submit(); }}>
          <DialogHeader>
            <DialogTitle>{ticket ? remove ? 'Retirer le code de déverrouillage ?' : 'Choisir le nouvel accès' : 'Vérifier votre accès actuel'}</DialogTitle>
            <DialogDescription>{ticket ? remove ? 'Étape 2 sur 2. Vos îlots et vos réglages seront conservés sans code de déverrouillage.' : 'Étape 2 sur 2. Votre code de secours reste le même.' : 'Étape 1 sur 2. Vérifiez votre accès avant de le changer.'}</DialogDescription>
          </DialogHeader>
          {ticket && !remove && keyOffered && !keyRequired && <CodeKindChoice useKey={useKey} disabled={working} onChange={next => { setUseKey(next); setSecret(''); setAgain(''); }}/>}
          {keyMissing ? <Alert><TriangleAlert/><AlertDescription>{keyUnavailable(state.vault?.keyRequiredBy || setBy(state, 'securityKey'))}</AlertDescription></Alert>
          : plugged ? !ticket ? <div className="grid gap-2">
            <Label htmlFor="secret-current">{hasKey ? 'Code de votre clé de sécurité' : 'Code de déverrouillage actuel'}</Label>
            <Input key="current" id="secret-current" autoFocus type="password" autoComplete="off" value={current} disabled={working} onChange={event => setCurrent(event.target.value)}/>
            {hasKey && <p className="text-sm text-muted-foreground">Touchez votre clé de sécurité lorsqu’elle clignote.</p>}
          </div> : remove ? <Alert><TriangleAlert/><AlertDescription>Les îlots seront fermés : enregistrez d’abord votre travail. Vos données seront copiées hors de l’espace chiffré et pourront être lues par les personnes qui ont accès à votre session. Le code de secours ne servira plus. Osixia Atoll redémarrera à la fin.</AlertDescription></Alert> : <>
            <div className="grid gap-2">
              <Label htmlFor="secret-new">{!useKey ? 'Nouveau code de déverrouillage' : hasKey ? 'Nouveau code de votre clé de sécurité' : twice ? 'Choisissez un code pour votre clé de sécurité' : 'Code de votre clé de sécurité'}</Label>
              <Input key="new" id="secret-new" autoFocus type="password" autoComplete="new-password" value={secret} disabled={working} onChange={event => setSecret(event.target.value)} aria-describedby={twice && least > 0 ? 'secret-new-help' : undefined}/>
              {twice && least > 0 && <p id="secret-new-help" className="text-sm text-muted-foreground">{least} caractères au moins.</p>}
            </div>
            {twice && <div className="grid gap-2">
              <Label htmlFor="secret-again">Le même, de nouveau</Label>
              <Input id="secret-again" type="password" autoComplete="new-password" value={again} disabled={working} onChange={event => setAgain(event.target.value)}/>
              {again && again !== secret && <p className="text-sm text-destructive">Les deux codes ne sont pas les mêmes.</p>}
            </div>}
          </> : <KeyPlug check={keyCheck} inIslet={open && <KeysInIslets state={state} ids={keyCheck?.inIslets ?? []} busy={busy || working} run={run} onUsed={borrowed.keep}/>}/>}
          {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
          {working && <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>{!ticket ? hasKey ? 'Vérification en cours… Touchez votre clé lorsqu’elle clignote.' : 'Vérification en cours… cela peut prendre quelques secondes.' : remove ? progress === null ? 'Retrait de la protection… Fermeture des îlots et copie de vos données. Cela peut prendre plusieurs minutes.' : `Copie de vos données : ${progress} %. Cela peut prendre plusieurs minutes.` : useKey ? 'Enregistrement en cours… Touchez votre clé chaque fois qu’elle clignote.' : 'Enregistrement du nouveau code… cela peut prendre quelques secondes.'}</p>}
          <DialogFooter>
            <Button type="button" variant="ghost" disabled={working} onClick={close}>Annuler</Button>
            {ticket && <Button type="button" variant="ghost" disabled={working} onClick={() => { discard(); setSecret(''); setAgain(''); setError(''); }}>Revenir</Button>}
            <Button type="submit" variant={remove && ticket ? "destructive" : "default"} disabled={!ready}>{ticket ? remove ? "Retirer le code de déverrouillage" : useKey ? 'Enregistrer la clé' : 'Changer le code' : 'Vérifier'}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  </>;
}
