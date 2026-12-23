import { api, type AdminState, type State } from '@/bridge';

// Whether the configuration of the computer requires an administrator code
// none chose yet (adminCodeRequired, ARCHITECTURE.md 12.10): the mode
// stays closed, osixia-atoll-agent refusing every reserved function, until
// one is chosen.
export const codeToChoose = (admin: AdminState | undefined) => !!admin?.available && !admin.protected && !!admin.codeRequired;

// Whether it requires a security key of the administrator none registered
// yet (adminKeyRequired): the mode, protected by a code, stays closed until
// one is.
export const keyToAdd = (admin: AdminState | undefined) => !!admin?.available && admin.protected && !!admin.keyRequired && !admin.open;

// Whether the administrator mode is open now (ARCHITECTURE.md 12.10):
// without a code always, unless the organisation requires one; with one, until its end, which osixia-atoll-agent alone
// enforces; the interface only stops offering once it is over.
export function adminOpen(admin: AdminState | undefined, now = Date.now()): boolean {
  if (!admin?.available) return true;
  if (!admin.protected) return !admin.codeRequired;
  return admin.open && (!admin.until || now < admin.until);
}

// The minutes left of the mode, rounded up.
export const adminMinutes = (until: number, now = Date.now()) => Math.max(1, Math.ceil((until - now) / 60_000));

// Whether the administrator mode is open, so the administration reachable:
// with a code, until its end; without one, once the person opened it
// (menu of the person), the computer then having no code to ask; never
// while the organisation requires one not chosen yet.
// osixia-atoll-agent decides of every change.
export const administrationShown = (state: State | null | undefined) =>
  !!state?.admin?.available && (state.admin.protected ? adminOpen(state.admin) : !state.admin.codeRequired && !!state.adminShown);

// Leaves the administrator mode: with a code, osixia-atoll-agent locks it again;
// without, its rules stop showing.
export const closeAdministration = (admin: AdminState) => admin.protected ? api().AdminLock() : api().ShowAdmin(false);
