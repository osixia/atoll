import { api, type AdminState, type State } from '@/bridge';

// Whether the administrator mode is open now (ARCHITECTURE.md 12.10):
// without a code always; with one, until its end, which osixia-atoll-agent alone
// enforces; the interface only stops offering once it is over.
export function adminOpen(admin: AdminState | undefined, now = Date.now()): boolean {
  if (!admin?.available) return true;
  if (!admin.protected) return true;
  return admin.open && (!admin.until || now < admin.until);
}

// The minutes left of the mode, rounded up.
export const adminMinutes = (until: number, now = Date.now()) => Math.max(1, Math.ceil((until - now) / 60_000));

// Whether the administrator mode is open, so the administration reachable:
// with a code, until its end; without one, once the person opened it
// (Administration, menu « … »), the computer then having no code to ask.
// osixia-atoll-agent decides of every change.
export const administrationShown = (state: State | null | undefined) =>
  !!state?.admin?.available && (state.admin.protected ? adminOpen(state.admin) : !!state.adminShown);

// Leaves the administrator mode: with a code, osixia-atoll-agent locks it again;
// without, its rules stop showing.
export const closeAdministration = (admin: AdminState) => admin.protected ? api().AdminLock() : api().ShowAdmin(false);
