import { Star } from 'lucide-react';
import type { State } from '@/bridge';
import { Hint } from '@/components/hint';
import { setBy } from '@/lib/organization';
import { cn } from '@/lib/utils';

// The star after the name of the islet that opens at the start, on its home
// card and on its page; its tooltip says when, and who fixed it.
export function StartupStar({state, id, className}: {state: State; id: string; className?: string}) {
  if (state.defaultIslet !== id) return null;
  return <Hint label={`S’ouvre au démarrage si aucun autre îlot n’est affiché.${state.policyImposed?.defaultIslet ? ` Fixé ${setBy(state, 'defaultIslet')}.` : ''}`}>
    <span role="img" tabIndex={0} aria-label="S’ouvre au démarrage" className="pointer-events-auto shrink-0 rounded-sm text-muted-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"><Star className={cn('size-4', className)}/></span>
  </Hint>;
}
