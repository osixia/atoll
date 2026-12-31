import { useId, useState } from 'react';
import { Lock, LockOpen } from 'lucide-react';
import { api, type InputOption, type LockDelayKey, type PersonLimit, type ProtectionGroup, type IsletRule, type IsletSetting, type State } from '@/bridge';
import { administrationShown } from '@/lib/admin';
import type { SettingKey } from '@/lib/organization';
import { sameRule } from '@/lib/device-types';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { SettingsGroup, SettingsLabel, SettingsRow } from '@/components/settings-group';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Toggle } from '@/components/ui/toggle';

type Run = (action: () => Promise<void>) => Promise<void>;

// The rules the administrator sets for the whole computer, each where it
// belongs in the pages (ARCHITECTURE.md 8.2): what
// the computer may use, never the state of the moment. osixia-atoll-agent alone
// accepts them, in the administrator mode.
export type PolicyRule = 'wifi' | 'cable' | 'bluetooth' | 'microphone' | 'speakers' | 'usb' | 'camera' | 'isletChanges' | 'isletCopies' | 'isletResets' | 'isletRemovals' | 'fileSending' | 'clipboardSending' | 'openWifi' | 'weakWifi' | 'otherWifi' | 'relayedCards' | 'portalPages' | 'vpnManage' | 'vpnAssign' | 'vpnConnect' | 'prepareUpdateKey' | 'isletSecureBoot';

// The setting of the policy each rule writes (desktop/rules.go), for the
// locks of the MDM.
const ruleKeys: Record<PolicyRule, SettingKey> = {wifi: 'wifi', cable: 'cable', bluetooth: 'bluetooth', microphone: 'microphone', speakers: 'speakers', usb: 'usb', camera: 'camera',
  isletChanges: 'isletChanges', isletCopies: 'isletCopies', isletResets: 'isletResets', isletRemovals: 'isletRemovals', fileSending: 'fileSending', clipboardSending: 'clipboardSending',
  openWifi: 'networkKinds', weakWifi: 'networkKinds', otherWifi: 'networkKinds', relayedCards: 'networkKinds', portalPages: 'portalPages', vpnManage: 'vpn', vpnAssign: 'vpn', vpnConnect: 'vpn', prepareUpdateKey: 'prepareUpdateKey', isletSecureBoot: 'isletSecureBoot'};
export const ruleKey = (rule: PolicyRule) => ruleKeys[rule];

// The lock of the MDM over the settings keys, for the lock beside them in
// the administrator mode (ARCHITECTURE.md 8.2): for everyone, it greys,
// what the MDM sets staying; for the person, the administrator changes it,
// or leaves it to her, his value winning.
export function mdmLock(state: State, ...keys: SettingKey[]): 'all' | 'person' | undefined {
  const locks = keys.map(key => state.locked?.[key]);
  return locks.includes('all') ? 'all' : locks.find(lock => lock === 'person');
}

// Whether the rules show: the administrator mode open (administrationShown).
export const settingRules = (state: State) => administrationShown(state);

// The lock beside a switch: closed, what it turns off is forbidden on this
// computer, off for everyone; open, the person turns it on and off again.
// ask, when forbidding it now could lose work: the question first.
export interface LockQuestion { title: string; description: string; confirm: string }
export function ForbidLock({state, rule, what, forbidden, busy, run, ask}: {
  state: State; rule: PolicyRule; what: string; forbidden: boolean; busy: boolean; run: Run; ask?: LockQuestion;
}) {
  const [asking, setAsking] = useState(false);
  if (!settingRules(state)) return null;
  const forbid = () => void run(async () => { await api().SetPolicyRule(rule, false); setAsking(false); });
  const [state_, action] = forbidden
    ? ['Interdit sur cet ordinateur.', `Cliquez pour autoriser de nouveau ${what}.`]
    : ['Autorisé : chacun choisit.', `Cliquez pour interdire ${what}.`];
  return <>
    <LockToggle state={state_} action={action} pressed={forbidden} busy={busy} lock={mdmLock(state, ruleKey(rule))}
      change={on => on && ask ? setAsking(true) : on ? forbid() : void run(() => api().SetPolicyRule(rule, true))}/>
    {ask && <Dialog open={asking} onOpenChange={open => { if (!busy) setAsking(open); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{ask.title}</DialogTitle>
          <DialogDescription>{ask.description}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" disabled={busy} onClick={() => setAsking(false)}>Annuler</Button>
          <Button variant="outline" disabled={busy} onClick={forbid}>{ask.confirm}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>}
  </>;
}

// The ordinary settings of the computer the administrator sets in their
// page (desktop/fixed.go): the switch gives the value, the default of the
// person; the lock beside it imposes it, open again it is the default only.
export type PolicySetting = 'publicPlace' | 'lend' | 'voiceEnhancement' | 'reducedUsbAudio' | 'askDevices' | 'screenReader' | 'screenReaderSpeed' | 'highContrast' | 'startupSound' | 'batteryPercentage' | 'optimizeOnBattery' | 'powerProfile' | 'screenOff' | LockDelayKey | 'wavesHidden' | 'lightsHidden' | 'wavesStill' | 'homeCards' | 'homeOrder' | InputOption;
// The settings of the policy each writes: its own name, but the order of
// the home page, which writes that of the archipelagos and clears that of
// the islets (desktop/appearance_policy.go).
export const settingKeys = (setting: PolicySetting): SettingKey[] => setting === 'homeOrder' ? ['homeGroupOrder', 'homeEnvironmentOrder'] : [setting];
// own: a setting without default, the person's again once opened (the
// name and the logo, the background, the name of the computer). most: a
// delay imposed as the longest, the person still choosing a shorter one.
export function FixLock({state, setting, what, imposed, own = false, most = false, busy, run}: {
  state: State; setting: PolicySetting; what: string; imposed: boolean; own?: boolean; most?: boolean; busy: boolean; run: Run;
}) {
  if (!settingRules(state)) return null;
  const [state_, action] = imposed
    ? [most ? 'Le plus long permis : chacun peut en choisir un plus court.' : 'Imposé : personne ne peut le changer.', own ? 'Cliquez pour le rendre à chacun.' : 'Cliquez pour en faire seulement le réglage par défaut.']
    : [own ? 'Chacun choisit.' : 'Réglage par défaut : chacun peut le changer.', most ? `Cliquez pour en faire ${what} le plus long permis, comme maintenant.` : `Cliquez pour imposer ${what}, comme maintenant.`];
  return <LockToggle state={state_} action={action} pressed={imposed} busy={busy} lock={mdmLock(state, ...settingKeys(setting))} change={on => void run(() => api().FixPolicySetting(setting, on))}/>;
}

// A setting of the window of the start (Paramètres avancés › Ordinateur):
// closed, imposed as it is now; open, chosen on the window again.
const startKeys = {screenReader: 'startScreenReader', voiceSpeed: 'startVoiceSpeed', highContrast: 'startHighContrast'} as const;
export function StartLock({state, setting, what, imposed, busy, run}: {state: State; setting: 'screenReader' | 'voiceSpeed' | 'highContrast'; what: string; imposed: boolean; busy: boolean; run: Run}) {
  const [state_, action] = imposed
    ? ['Imposé : personne ne peut le changer sur l’écran de démarrage.', 'Cliquez pour qu’il se choisisse de nouveau sur l’écran de démarrage.']
    : ['Se choisit aussi sur l’écran de démarrage.', `Cliquez pour imposer ${what}, comme maintenant.`];
  return <LockToggle state={state_} action={action} pressed={imposed} busy={busy} lock={mdmLock(state, startKeys[setting])} change={on => void run(() => api().FixStartAccessibility(setting, on))}/>;
}


// The export or the import of this computer (Paramètres avancés › Personnes):
// closed, osixia-atoll-agent refuses it; the administrator changes it
// whoever set it, the organization file or an import (ARCHITECTURE.md 8.2).
export function TransferLock({state, rule, busy, run}: {state: State; rule: 'export' | 'import'; busy: boolean; run: Run}) {
  if (!settingRules(state)) return null;
  const t = state.transfer;
  const forbidden = rule === 'export' ? t?.exportAllowed === false : t?.importAllowed === false;
  const what = rule === 'export' ? 'l’export' : 'l’import';
  const [state_, action] = forbidden
    ? ['Interdit sur cet ordinateur.', `Cliquez pour autoriser de nouveau ${what}.`]
    : ['Autorisé.', `Cliquez pour interdire ${what} sur cet ordinateur.`];
  return <LockToggle state={state_} action={action} pressed={forbidden} busy={busy} lock={mdmLock(state, rule)} change={on => void run(() => api().SetTransferRule(rule, !on))}/>;
}

// Whether the policy lets a type of devices in, for every islet (id empty) or
// for one (contracts/devices.ToIslet): closed, blocked for everyone here;
// open, each chooses.
export function DeviceKindLock({state, id, what, blocked, busy, set}: {state: State; id: string; what: string; blocked: boolean; busy: boolean; set(allowed: boolean): void}) {
  if (id ? !isletRules(state, id) : !settingRules(state)) return null;
  const where = id ? 'cet îlot' : 'tous les îlots';
  const [state_, action] = blocked
    ? [`Bloqué pour ${where}.`, `Cliquez pour autoriser de nouveau ${what}.`]
    : ['Autorisé : chacun choisit.', `Cliquez pour bloquer ${what}.`];
  return <LockToggle state={state_} action={action} pressed={blocked} busy={busy} lock={mdmLock(state, id ? 'islets' : 'deviceRules')} change={on => set(!on)}/>;
}

const names = (list: string[]) => list.map(name => `« ${name} »`).join(', ').replace(/, ([^,]*)$/, ' et $1');

// An archipelago fixed whole in the policy (desktop/archipelago_policy.go):
// its name, its islets, their order, its cohabitation, its islets on every
// computer of the policy; open again, the person's. When the person only has
// the islets imposed, those the policy brought are then erased: asked first.
export function ArchipelagoLock({state, group, busy, run}: {state: State; group: string; busy: boolean; run: Run}) {
  const [asking, setAsking] = useState(false);
  if (!settingRules(state)) return null;
  const erased = (state.groupPolicies?.[group]?.erased ?? []).map(id => state.environments.find(e => e.id === id)?.name ?? id);
  const one = erased.length === 1;
  const fixed = !!state.groupPolicies?.[group]?.fixed;
  const [state_, action] = fixed ? ['Figé : son nom, ses îlots, leur ordre et sa cohabitation.', 'Cliquez pour le rendre à chacun.']
    : ['Chacun l’organise.', 'Cliquez pour figer cet archipel tel qu’il est, ses îlots compris, sur chaque ordinateur.'];
  return <>
    <LockToggle state={state_} action={action} pressed={fixed} busy={busy} lock={mdmLock(state, 'archipelagos')}
      change={on => !on && erased.length > 0 ? setAsking(true) : void run(() => api().FixArchipelago(group, on, false))}/>
    <Dialog open={asking && erased.length > 0} onOpenChange={open => { if (!busy) setAsking(open); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Effacer {names(erased)} ?</DialogTitle>
          <DialogDescription>
            {one ? 'Il n’est là que parce qu’il est imposé' : 'Ils ne sont là que parce qu’ils sont imposés'}, et ajouter ou retirer des îlots n’est pas permis ici : en rendant cet archipel, {one ? 'il sera effacé' : 'ils seront effacés'} tout de suite, avec tous {one ? 'ses' : 'leurs'} fichiers et {one ? 'ses' : 'leurs'} sauvegardes. Seul un export fait avant pourra les rendre. Pour {one ? 'le' : 'les'} garder, autorisez d’abord à ajouter et retirer des îlots.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" disabled={busy} onClick={() => setAsking(false)}>Annuler</Button>
          <Button variant="destructive" disabled={busy} onClick={() => void run(async () => { await api().FixArchipelago(group, false, true); setAsking(false); })}>Effacer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}

// Whether the policy forbids rule to the islet id, or imposes its setting:
// for everyone, the switch then off and greyed.
// The camera, also by the rules of the devices of the policy, the islet's first.
const cameraRule = {bus: 'usb', kind: 'camera', allowed: false} as const;
export const isletForbidden = (state: State, id: string, rule: IsletRule) => !!state.isletPolicies?.[id]?.forbidden.includes(rule)
  || rule === 'camera' && (sameRule(state.isletPolicies?.[id]?.devices, cameraRule) ?? sameRule(state.devicePolicy, cameraRule))?.allowed === false;
export const isletImposed = (state: State, id: string, setting: IsletSetting) => !!state.isletPolicies?.[id]?.imposed.includes(setting);

// Whether the locks of the islet id show: the rules shown, and an islet the
// policy can name (islet_policy.go).
export const isletRules = (state: State, id: string) => settingRules(state) && !!state.isletPolicies?.[id]?.nameable;

// The lock beside what an islet may use (desktop/islet_policy.go): closed,
// forbidden to this islet, on this computer and in its policy; open, the
// person chooses again. Several rules, that of a whole section: closed when
// all are forbidden, a click forbids them all, or allows them all again.
export function IsletForbidLock({state, id, rule, what, busy, run}: {state: State; id: string; rule: IsletRule | IsletRule[]; what: string; busy: boolean; run: Run}) {
  if (!isletRules(state, id)) return null;
  const rules = Array.isArray(rule) ? rule : [rule];
  const forbidden = rules.every(r => isletForbidden(state, id, r));
  const name = state.environments.find(e => e.id === id)?.name ?? id;
  const [state_, action] = forbidden
    ? [`Interdit pour ${name}.`, `Cliquez pour autoriser de nouveau ${what}.`]
    : ['Autorisé : chacun choisit.', `Cliquez pour interdire ${what} à ${name}.`];
  return <LockToggle state={state_} action={action} pressed={forbidden} busy={busy} lock={mdmLock(state, 'islets')} change={on => void run(() => api().SetIsletRules(id, rules, !on))}/>;
}

// The lock beside a setting of an islet: closed, imposed as it is now;
// open, the person's again.
export function IsletFixLock({state, id, setting, what, busy, run}: {state: State; id: string; setting: IsletSetting; what: string; busy: boolean; run: Run}) {
  if (!isletRules(state, id)) return null;
  const imposed = isletImposed(state, id, setting);
  const [state_, action] = imposed
    ? ['Imposé : personne ne peut le changer.', 'Cliquez pour le rendre à chacun.']
    : ['Chacun choisit.', `Cliquez pour imposer ${what}, comme maintenant.`];
  return <LockToggle state={state_} action={action} pressed={imposed} busy={busy} lock={mdmLock(state, 'islets')} change={on => void run(() => api().FixIsletSetting(id, setting, on))}/>;
}

// In the administrator mode, the switch of such a setting writes it in the
// policy, imposed or not; otherwise it is the person's, unless imposed.
export function settingChange(state: State, setting: PolicySetting, own: (value: boolean) => Promise<void>) {
  return settingRules(state) ? (value: boolean) => api().SetPolicySetting(setting, value) : own;
}

// Pressed by aria-pressed: the trigger of the tooltip puts its own
// data-state on the same element, over that of the toggle.
// Its tooltip says where it stands, then what a click does. Closed, in the
// colour of the islet on its pages (accent(), lib/colors.ts), the violet of
// Atoll elsewhere: --brand, resolved once at the root, does not follow it.
// lock: what the MDM locks there (mdmLock); for everyone, closed and
// greyed, said so; for the person, said so, the administrator changing it.
function LockToggle({state, action, pressed, busy, lock, change}: {state: string; action: string; pressed: boolean; busy: boolean; lock?: 'all' | 'person'; change(on: boolean): void}) {
  if (lock === 'all') [state, action, pressed] = ['Réglé par votre organisation.', 'Il ne se change pas sur cet ordinateur.', true];
  else if (lock === 'person' && pressed) state = 'Fixé par votre organisation.';
  return <Hint label={<><span className="block font-medium">{state}</span><span className="block">{action}</span></>}>
    <Toggle size="sm" pressed={pressed} disabled={busy || lock === 'all'} aria-label={`${state} ${action}`} className="text-muted-foreground aria-pressed:bg-transparent aria-pressed:text-[var(--environment,var(--brand))] aria-pressed:hover:bg-accent aria-pressed:hover:text-[var(--environment,var(--brand))]"
      onPressedChange={change}>
      {pressed ? <Lock/> : <LockOpen/>}
    </Toggle>
  </Hint>;
}

export interface RuleRow { rule: PolicyRule; title: string; description: string; forbidden: boolean }

// The rules of a section that have no switch of their own in the page,
// under it, in the administrator mode only: each allowed, or not; children,
// other rows of the same group after them.
export function PolicyRules({state, rules, busy, run, title = 'Règles de cet ordinateur', children}: {state: State; rules: RuleRow[]; busy: boolean; run: Run; title?: string; children?: React.ReactNode}) {
  if (!settingRules(state) || !rules.length && !children) return null;
  return <div className="grid gap-2">
    <SettingsLabel>{title}</SettingsLabel>
    <SettingsGroup>
      {rules.map(r => <PolicyRuleRow key={r.rule} row={r} busy={busy} run={run} locked={mdmLock(state, ruleKey(r.rule)) === 'all'}/>)}
      {children}
    </SettingsGroup>
  </div>;
}

// A bounded setting of the policy of the person open (desktop/updates.go,
// SetPolicyLimit), in the administrator mode only: the person never
// chooses it; greyed, said so, when the MDM locks it for everyone.
export function PolicyLimitRow({state, name, title, description, label, busy, run}: {
  state: State; name: PersonLimit; title: string; description: string; label(value: number): string; busy: boolean; run: Run;
}) {
  const id = useId();
  const limit = state.personLimits?.[name];
  if (!settingRules(state) || !limit) return null;
  const locked = mdmLock(state, name) === 'all';
  return <SettingsRow title={title} htmlFor={id} description={locked ? `${description} Réglé par votre organisation.` : description}>
    <Select value={String(limit.value)} disabled={busy || locked} onValueChange={value => void run(() => api().SetPolicyLimit(name, Number(value)))}>
      <SelectTrigger id={id} className="w-36"><SelectValue/></SelectTrigger>
      <SelectContent>{limit.choices.map(value => <SelectItem key={value} value={String(value)}>{label(value)}</SelectItem>)}</SelectContent>
    </Select>
  </SettingsRow>;
}

// locked: the MDM locks it for everyone, greyed, said so.
export function PolicyRuleRow({row, busy, run, locked = false}: {row: RuleRow; busy: boolean; run: Run; locked?: boolean}) {
  const id = useId();
  return <SettingsRow whole htmlFor={id} title={row.title} description={locked ? `${row.description} Réglé par votre organisation.` : row.description}>
    <Switch id={id} checked={!row.forbidden} disabled={busy || locked} onCheckedChange={allowed => void run(() => api().SetPolicyRule(row.rule, allowed))}/>
  </SettingsRow>;
}
