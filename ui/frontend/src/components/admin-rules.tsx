import { useId, useState } from 'react';
import { Lock, LockOpen } from 'lucide-react';
import { api, type DevicePart, type InputOption, type LockDelayKey, type ProtectionGroup, type IsletRule, type IsletSetting, type State } from '@/bridge';
import { administrationShown } from '@/lib/admin';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { SettingsGroup, SettingsLabel, SettingsRow } from '@/components/settings-group';
import { Switch } from '@/components/ui/switch';
import { Toggle } from '@/components/ui/toggle';

type Run = (action: () => Promise<void>) => Promise<void>;

// The rules the administrator sets for the whole computer, each where it
// belongs in the pages (ARCHITECTURE.md 8.2): what
// the computer may use, never the state of the moment. osixia-atoll-agent alone
// accepts them, in the administrator mode.
export type PolicyRule = 'vault' | 'wifi' | 'cable' | 'bluetooth' | 'microphone' | 'speakers' | 'usb' | 'camera' | 'isletChanges' | 'isletCopies' | 'fileSending' | 'clipboardSending' | 'openWifi' | 'weakWifi' | 'otherWifi' | 'relayedCards' | 'portalPages' | 'vpnManage' | 'vpnAssign' | 'vpnConnect';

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
    <LockToggle state={state_} action={action} pressed={forbidden} busy={busy}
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
export type PolicySetting = 'voiceEnhancement' | 'reducedUsbAudio' | 'askDevices' | 'screenReader' | 'screenReaderSpeed' | 'highContrast' | 'startupSound' | 'batteryPercentage' | 'powerProfile' | 'screenOff' | LockDelayKey | 'wavesHidden' | 'wavesStill' | 'homeCards' | 'homeOrder' | 'defaultIslet' | InputOption;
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
  return <LockToggle state={state_} action={action} pressed={imposed} busy={busy} change={on => void run(() => api().FixPolicySetting(setting, on))}/>;
}

// A setting of the window of the start (page Administration › Ordinateur):
// closed, imposed as it is now; open, chosen on the window again.
export function StartLock({setting, what, imposed, busy, run}: {setting: 'screenReader' | 'voiceSpeed' | 'highContrast'; what: string; imposed: boolean; busy: boolean; run: Run}) {
  const [state_, action] = imposed
    ? ['Imposé : personne ne peut le changer sur l’écran de démarrage.', 'Cliquez pour qu’il se choisisse de nouveau sur l’écran de démarrage.']
    : ['Se choisit aussi sur l’écran de démarrage.', `Cliquez pour imposer ${what}, comme maintenant.`];
  return <LockToggle state={state_} action={action} pressed={imposed} busy={busy} change={on => void run(() => api().FixStartAccessibility(setting, on))}/>;
}


// The export or the import of this computer (Administration › Personnes):
// closed, osixia-atoll-agent refuses it; fixed by the organisation, shown closed or
// open and not changed here.
export function TransferLock({state, rule, busy, run}: {state: State; rule: 'export' | 'import'; busy: boolean; run: Run}) {
  if (!settingRules(state)) return null;
  const t = state.transfer;
  const forbidden = rule === 'export' ? t?.exportAllowed === false : t?.importAllowed === false;
  const imposed = rule === 'export' ? !!t?.exportImposed : !!t?.importImposed;
  const what = rule === 'export' ? 'l’export' : 'l’import';
  const [state_, action] = imposed
    ? [forbidden ? 'Interdit sur cet ordinateur.' : 'Autorisé sur cet ordinateur.', 'Ce choix est fixé par l’administrateur.']
    : forbidden ? ['Interdit sur cet ordinateur.', `Cliquez pour autoriser de nouveau ${what}.`]
    : ['Autorisé.', `Cliquez pour interdire ${what} sur cet ordinateur.`];
  return <LockToggle state={state_} action={action} pressed={forbidden} busy={busy || imposed} change={on => void run(() => api().SetTransferRule(rule, !on))}/>;
}

// A part of the rules of the devices of every islet (desktop/device_policy.go):
// closed, imposed as it is; open, the person's again.
export function DeviceLock({state, part, what, busy, run}: {state: State; part: DevicePart; what: string; busy: boolean; run: Run}) {
  if (!settingRules(state)) return null;
  const p = state.devicePolicy ?? {};
  const imposed = !!{usbKinds: p.usbKindsOff, bluetoothKinds: p.bluetoothKindsOff, allowed: p.allowed, denied: p.denied}[part];
  const [state_, action] = imposed
    ? ['Imposé : personne ne peut le changer.', 'Cliquez pour le rendre à chacun.']
    : ['Chacun choisit.', `Cliquez pour imposer ${what}, tels qu’ils sont maintenant.`];
  return <LockToggle state={state_} action={action} pressed={imposed} busy={busy} change={on => void run(() => api().FixDeviceRules(part, on))}/>;
}

// An archipelago fixed whole in the policy (desktop/archipelago_policy.go):
// its name, its islets, their order, its cohabitation, its islets on every
// computer of the policy; open again, the person's.
export function ArchipelagoLock({state, group, busy, run}: {state: State; group: string; busy: boolean; run: Run}) {
  if (!settingRules(state)) return null;
  const fixed = !!state.groupPolicies?.[group]?.fixed;
  const [state_, action] = fixed ? ['Figé : son nom, ses îlots, leur ordre et sa cohabitation.', 'Cliquez pour le rendre à chacun.']
    : ['Chacun l’organise.', 'Cliquez pour figer cet archipel tel qu’il est, ses îlots compris, sur chaque ordinateur.'];
  return <LockToggle state={state_} action={action} pressed={fixed} busy={busy} change={on => void run(() => api().FixArchipelago(group, on))}/>;
}

// Whether the policy forbids rule to the islet id, or imposes its setting:
// for everyone, the switch then off and greyed.
export const isletForbidden = (state: State, id: string, rule: IsletRule) => !!state.isletPolicies?.[id]?.forbidden.includes(rule);
export const isletImposed = (state: State, id: string, setting: IsletSetting) => !!state.isletPolicies?.[id]?.imposed.includes(setting);

// Whether the locks of the islet id show: the rules shown, and an islet the
// policy can name (islet_policy.go).
const isletRules = (state: State, id: string) => settingRules(state) && !!state.isletPolicies?.[id]?.nameable;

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
  return <LockToggle state={state_} action={action} pressed={forbidden} busy={busy} change={on => void run(() => api().SetIsletRules(id, rules, !on))}/>;
}

// The lock beside a setting of an islet: closed, imposed as it is now;
// open, the person's again.
export function IsletFixLock({state, id, setting, what, busy, run}: {state: State; id: string; setting: IsletSetting; what: string; busy: boolean; run: Run}) {
  if (!isletRules(state, id)) return null;
  const imposed = isletImposed(state, id, setting);
  const [state_, action] = imposed
    ? ['Imposé : personne ne peut le changer.', 'Cliquez pour le rendre à chacun.']
    : ['Chacun choisit.', `Cliquez pour imposer ${what}, comme maintenant.`];
  return <LockToggle state={state_} action={action} pressed={imposed} busy={busy} change={on => void run(() => api().FixIsletSetting(id, setting, on))}/>;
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
function LockToggle({state, action, pressed, busy, change}: {state: string; action: string; pressed: boolean; busy: boolean; change(on: boolean): void}) {
  return <Hint label={<><span className="block font-medium">{state}</span><span className="block">{action}</span></>}>
    <Toggle size="sm" pressed={pressed} disabled={busy} aria-label={`${state} ${action}`} className="text-muted-foreground aria-pressed:bg-transparent aria-pressed:text-[var(--environment,var(--brand))] aria-pressed:hover:bg-accent aria-pressed:hover:text-[var(--environment,var(--brand))]"
      onPressedChange={change}>
      {pressed ? <Lock/> : <LockOpen/>}
    </Toggle>
  </Hint>;
}

export interface RuleRow { rule: PolicyRule; title: string; description: string; forbidden: boolean }

// The rules of a section that have no switch of their own in the page,
// under it, in the administrator mode only: each allowed, or not.
export function PolicyRules({state, rules, busy, run, title = 'Règles de cet ordinateur'}: {state: State; rules: RuleRow[]; busy: boolean; run: Run; title?: string}) {
  if (!settingRules(state) || !rules.length) return null;
  return <div className="grid gap-2">
    <SettingsLabel>{title}</SettingsLabel>
    <SettingsGroup>{rules.map(r => <PolicyRuleRow key={r.rule} row={r} busy={busy} run={run}/>)}</SettingsGroup>
  </div>;
}

export function PolicyRuleRow({row, busy, run}: {row: RuleRow; busy: boolean; run: Run}) {
  const id = useId();
  return <SettingsRow whole htmlFor={id} title={row.title} description={row.description}>
    <Switch id={id} checked={!row.forbidden} disabled={busy} onCheckedChange={allowed => void run(() => api().SetPolicyRule(row.rule, allowed))}/>
  </SettingsRow>;
}
