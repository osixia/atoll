import { useEffect, useState } from 'react';
import { api, type State } from '@/bridge';

// The name of the Linux account of a session added to a Linux, read once:
// the name of its person, never renamed here (ARCHITECTURE.md 2.1). Empty on our ISO, where the account names none of the persons.
export function useAccountName(state: State | null): string {
  const [name, setName] = useState('');
  const session = state ? !state.personsAddable : false;
  useEffect(() => {
    if (!session) { setName(''); return; }
    let alive = true;
    // Only a name to show: unknown, the person stays « Sans nom ».
    try { void api().AccountName().then(n => { if (alive) setName(n); }).catch(() => {}); } catch { /* no service */ }
    return () => { alive = false; };
  }, [session]);
  return name;
}

// The name of the person open, as the start screens and the locked screen
// show it (ARCHITECTURE.md 11.1.3): in a session added to a Linux, that of
// its account; on our ISO, the one given to the person; empty without one.
export function usePersonName(state: State | null): string {
  const account = useAccountName(state);
  if (!state) return '';
  return (!state.personsAddable ? account : state.persons?.find(p => p.open)?.name.trim()) ?? '';
}
