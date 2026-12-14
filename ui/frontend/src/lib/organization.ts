import type { State } from '@/bridge';

// Who set what the person cannot change, the same words whoever manages
// the computer: whoever holds its administrator code, here or through the
// MDM, never the name of an organisation (decided on 18 November 2026).
// state is kept for the callers.
export const setBy = (_state?: State | null) => 'par l’administrateur';

// The name of the organisation that manages the computer, empty standalone.
export const organizationName = (state: State | null | undefined) => state?.organization?.name ?? '';
