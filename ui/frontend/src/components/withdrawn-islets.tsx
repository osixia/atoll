import { Hourglass, Trash2 } from 'lucide-react';
import { api, type State } from '@/bridge';
import { Button } from '@/components/ui/button';
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item';

type Run = (action: () => Promise<void>) => Promise<void>;

// The islets the policy refuses or no longer imposes and has erased (desktop/withdrawn.go):
// nothing is asked, the home says it while it lasts, then until it is seen.
export function WithdrawnIslets({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const list = state.withdrawnIslets ?? [];
  if (list.length === 0) return null;
  return <ItemGroup className="gap-2">
    {list.map(w => {
      const by = w.organization ? 'par votre organisation' : 'par l’administrateur';
      const name = w.name ? `« ${w.name} »` : 'Un îlot';
      return <Item key={w.id} variant="outline" size="sm" role="status">
        <ItemMedia variant="icon">{w.removed ? <Trash2/> : <Hourglass/>}</ItemMedia>
        <ItemContent>
          <ItemTitle>{w.removed ? `${name} a été retiré ${by}` : `${name} est en cours de retrait`}</ItemTitle>
          <ItemDescription>{w.removed ? 'Ses fichiers ont été effacés avec lui.' : `Il est retiré ${by} et ne s’ouvre plus.`}</ItemDescription>
        </ItemContent>
        {w.removed && <ItemActions><Button variant="ghost" size="sm" disabled={busy} onClick={() => void run(() => api().SeeWithdrawnIslet(w.id))}>Compris</Button></ItemActions>}
      </Item>;
    })}
  </ItemGroup>;
}
