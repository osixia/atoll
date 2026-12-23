import { useEffect, useRef, useState } from 'react';
import { api, type KeyCheck, type State } from '@/bridge';
import { KeyboardWaitingCorner, waitingKeyboards } from '@/components/keyboard-waiting';
import { usePersonName } from '@/lib/account-name';
import { useCodeWait } from '@/components/admin-key';
import { useRestingDecorations } from '@/hooks/use-decorations';
import { LockedStart, PausedNotice, startOrganization, type StartCall, type VaultView } from '@/components/vault-page';

// What the locked screen keeps of its own: the error of the last try, and
// the new recovery code after a recovery, shown once, even once osixia-atoll-agent
// has ended the lock (recovering covers the moment between the two).
// adminKey: the security key of the administrator asked after their code.
interface Own { error: string; recoveryCode: string; recovering: boolean; adminKey: boolean }

// How long the space may take to be set aside before the locked screen
// tells it (Lock.setAside).
const lockWaitingAfter = 10_000;

const message = (reason: unknown) => reason instanceof Error ? reason.message : String(reason);

// The computer locked (ARCHITECTURE.md 11.1.3), drawn as the screens of the
// start (vault-page.tsx), with the same name, code and « Code oublié ? »:
// osixia-atoll-agent holds the lock, checks the code of unlocking or the recovery
// code and counts them as at the opening; the islets are paused meanwhile,
// and stay through a recovery. The lid closed, they only pause, until it
// opens again or the lock comes. At the end of the lock, the islets close
// and the computer turns off. It takes the focus as it shows: the screen
// reader of the person, on as she chose it, says it (ARCHITECTURE.md 10.8).
export function LockScreen({state}: {state: State}) {
  const {lock} = state;
  const own = useRef<HTMLDivElement>(null);
  const [mine, setMine] = useState<Own>({error: '', recoveryCode: '', recovering: false, adminKey: false});
  const personName = usePersonName(state);
  const shown = !!lock.phase || !!mine.recoveryCode || mine.recovering;
  // Nobody uses the computer while it is locked: the waves of the window
  // rest after a while without a key nor the mouse, as its veils.
  useRestingDecorations(!!lock.phase);
  // The focus inside the screen, but left in the field of the code that
  // took it as it appeared.
  useEffect(() => { if (shown && !own.current?.contains(document.activeElement)) own.current?.focus(); }, [shown]);
  // The security keys taken back from their islets for this lock (TakeKeys),
  // given back at its end, the islets running again (ARCHITECTURE.md 11.6.1).
  const taken = useRef(new Set<string>());
  // A new lock starts without the error of the one before.
  useEffect(() => {
    if (lock.phase) return;
    setMine(m => ({...m, error: '', adminKey: false}));
    for (const id of taken.current) void api().GiveDeviceBack(id).catch(() => {});
    taken.current.clear();
  }, [lock.phase]);
  // The space set aside takes a few seconds after the lock: only past
  // them does the screen tell that a work ends first (ARCHITECTURE.md 11.1.3).
  const waiting = lock.phase === 'locked' && !lock.setAside;
  const [late, setLate] = useState(false);
  useEffect(() => {
    setLate(false);
    if (!waiting) return;
    const timer = setTimeout(() => setLate(true), lockWaitingAfter);
    return () => clearTimeout(timer);
  }, [waiting]);
  const view: VaultView = {
    mode: mine.recoveryCode ? 'recovered' : 'locked',
    first: false, welcome: false, admission: false, admitted: false, secret: true,
    organization: startOrganization(state),
    retryAfter: 0, error: mine.error,
    keyboard: '', layouts: null,
    // Locked, the person's own accessibility applies, never the start's.
    accessibility: {screenReader: false, voiceSpeed: 100, highContrast: false, sound: false, by: {}, imposed: {screenReader: false, voiceSpeed: false, highContrast: false}},
    moving: false, done: 0, total: 0,
    // In the window of the interface, over its own veil: no picture.
    background: 0,
    recoveryCode: mine.recoveryCode,
    forAdministrator: !!state.admin?.protected, administratorRecovers: !!state.vault?.administratorRecovers,
    minSecret: state.vault?.minSecret ?? 0, keyOffered: !!state.vault?.keyOffered, key: !!state.vault?.exists && !!state.vault?.key,
    minKeyCode: state.vault?.minKeyCode ?? 0, keyRequired: !!state.vault?.keyRequired, keyRequiredBy: state.vault?.keyRequiredBy,
    // Their colour where the computer has several people, as at the start:
    // on our ISO, those of the other accounts of a Linux not counting.
    personName, person: state.personsAddable && (state.persons?.length ?? 0) > 1 ? state.persons?.find(p => p.open)?.id : undefined,
    lockDeadline: lock.deadline || undefined,
    lockWaiting: waiting && late,
    battery: state.batteryGuard,
    adminKey: !mine.adminKey ? '' : state.admin?.personKey ? 'person' : 'ready',
  };
  const current = useRef(view);
  current.current = view;
  // The recovery given up: what it still answers is ignored.
  const turn = useRef(0);
  // The administrator code typed waits for their key as at the start.
  useCodeWait(mine.adminKey && !mine.recovering, () => setMine(m => ({...m, adminKey: false})));
  // The calls of the start screens, passed to osixia-atoll-agent through the
  // interface; each answers the screen as it is then, with its error.
  const calls = useRef<StartCall>(async <T,>(method: string, ...args: unknown[]): Promise<T> => {
    const answer = (change: Partial<Own>) => {
      setMine(m => ({...m, error: '', adminKey: false, ...change}));
      const recoveryCode = change.recoveryCode ?? current.current.recoveryCode;
      const next: VaultView = {...current.current, error: change.error ?? '', recoveryCode, mode: recoveryCode ? 'recovered' : 'locked', adminKey: change.adminKey ? 'ready' : ''};
      return next as T;
    };
    const asked = turn.current;
    try {
      switch (method) {
        case 'Open':
          await api().Unlock(args[0] as string);
          return answer({});
        case 'Recover': case 'RecoverByAdministrator': {
          setMine(m => ({...m, recovering: true}));
          const [code, secret, useKey, keyCode = ''] = args as [string, string, boolean, string?];
          const byAdministrator = method === 'RecoverByAdministrator';
          const recovery = await api().RecoverLocked(byAdministrator ? '' : code, byAdministrator ? code : '', byAdministrator ? keyCode : '', secret, useKey);
          if (asked !== turn.current) return current.current as T;
          return answer({recoveryCode: recovery.code, recovering: false, adminKey: recovery.keyNeeded, error: recovery.error});
        }
        case 'CancelAdminKey':
          turn.current++;
          void api().CancelAdminKey().catch(() => {});
          return answer({recovering: false});
        case 'Continue':
          return answer({recoveryCode: ''});
        // The security keys islets hold, taken back: the islets are
        // paused while locked; each goes back to its islet at the end.
        case 'TakeKeys':
          for (const id of args[0] as string[]) {
            if (taken.current.has(id)) continue;
            await api().UseDeviceHere(id);
            taken.current.add(id);
          }
          return current.current as T;
        case 'CheckKey':
          return await api().CheckSecurityKey(args[0] as KeyCheck) as T;
        case 'RecoveryQR':
          return await api().CodeQR(current.current.recoveryCode) as T;
        // Without code, osixia-atoll-agent ends the lock and turns off, as at the
        // end of its delay: the screen of the shutdown follows its state.
        case 'Shutdown':
          await api().TurnOffLocked();
          return answer({});
      }
      return current.current as T;
    } catch (reason) {
      if (asked !== turn.current) return current.current as T;
      return answer({error: message(reason), recovering: false});
    }
  }).current;
  if (!shown) return null;
  // Its end, the islets closing then the shutdown, is said by the screen of
  // the shutdown over it (ShutdownOverlay).
  const notice = lock.phase === 'paused' ? <PausedNotice person={view.person}/> : undefined;
  return <div ref={own} tabIndex={-1} role="alertdialog" aria-modal="true" aria-label="Ordinateur verrouillé"
    className="fixed inset-0 z-50 outline-none">
    <LockedStart view={view} setView={next => setMine(m => ({...m, error: next.error, recoveryCode: next.recoveryCode}))} calls={calls}>{notice}</LockedStart>
    {/* A keyboard plugged in while locked: accepted here, it serves only to
        unlock (ARCHITECTURE.md 11.6.1). */}
    <KeyboardWaitingCorner keyboards={waitingKeyboards(state.devices)} unlock answer={(id, accept) => accept ? api().AcceptKeyboard(id) : api().RefuseKeyboard(id)}/>
  </div>;
}
