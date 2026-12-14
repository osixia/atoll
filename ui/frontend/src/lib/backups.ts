import type { State } from '@/bridge';

const day = 86_400_000;

// Whether closing the islet will save it by itself: its automatic backups
// on, its last backup a day old or more (osixia-atoll-ui saves at most once a day).
export function automaticBackupDue(state: State, id: string, now = Date.now()): boolean {
  const backups = state.environmentBackups?.[id];
  const last = state.lastBackups?.[id] ?? 0;
  return !!backups?.enabled && (!last || now - last >= day);
}
