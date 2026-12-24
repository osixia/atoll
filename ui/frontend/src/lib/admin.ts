import { api, type AdminState, type State } from '@/bridge';

// Whether the configuration of the computer requires an administrator code
// none chose yet (adminCodeRequired, ARCHITECTURE.md 12.10): the mode
// stays closed, osixia-atoll-agent refusing every reserved function, until
// one is chosen.
export const codeToChoose = (admin: AdminState | undefined) => !!admin?.available && !admin.protected && !admin.closed && !admin.awaiting && !!admin.codeRequired;

// What is said where the organisation allows no administration
// (localAdministration of its MDM, ARCHITECTURE.md 12.10).
export const administrationClosedText = 'L’administration de cet ordinateur est fermée par votre organisation.';

// Why the administrator mode cannot open whatever is typed: closed, or not
// open yet, the organisation not having received the administrator code
// (« Rotation du code sur un poste géré »); empty otherwise.
export const administrationRefused = (admin: AdminState | undefined) => admin?.closed ? administrationClosedText
  : admin?.awaiting ? 'L’administration de cet ordinateur s’ouvrira quand votre organisation aura reçu son code administrateur.' : '';

// Whether the administrator mode is open now (ARCHITECTURE.md 12.10):
// never where the organisation allows none, or not yet; without a code always, unless the organisation requires one; with one, until its end, which osixia-atoll-agent alone
// enforces; the interface only stops offering once it is over.
export function adminOpen(admin: AdminState | undefined, now = Date.now()): boolean {
  if (!admin?.available) return true;
  if (administrationRefused(admin)) return false;
  if (!admin.protected) return !admin.codeRequired;
  return admin.open && (!admin.until || now < admin.until);
}

// The minutes left of the mode, rounded up.
export const adminMinutes = (until: number, now = Date.now()) => Math.max(1, Math.ceil((until - now) / 60_000));

// Whether the administrator mode is open, so the administration reachable:
// with a code, until its end; without one, once the person opened it
// (menu of the person), the computer then having no code to ask; never
// while the organisation requires one not chosen yet, or allows none, or not
// yet.
// osixia-atoll-agent decides of every change.
export const administrationShown = (state: State | null | undefined) =>
  !!state?.admin?.available && !administrationRefused(state.admin) && (state.admin.protected ? adminOpen(state.admin) : !state.admin.codeRequired && !!state.adminShown);

// Leaves the administrator mode: with a code, osixia-atoll-agent locks it again;
// without, its rules stop showing.
export const closeAdministration = (admin: AdminState) => admin.protected ? api().AdminLock() : api().ShowAdmin(false);
