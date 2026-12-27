import { Download, Hourglass, CircleAlert } from 'lucide-react';
import type { Panel, State } from '@/bridge';
import { helpWords } from '@/components/about';
import { Button } from '@/components/ui/button';
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item';
import { Progress } from '@/components/ui/progress';

// The islets the policy puts on this computer that are not here yet: the
// system adds them by itself, without asking; the home tells where they
// are until they take their place among the others. One whose place another
// islet takes comes only once the person removed that one, on its page.
export function RequiredIslets({state, navigate}: {state: State; navigate(panel: Panel): void}) {
  const list = state.requiredIslets ?? [];
  if (list.length === 0) return null;
  return <ItemGroup className="gap-2">
    {list.map(r => {
      const percent = r.total > 0 ? Math.floor(r.done * 100 / r.total) : 0;
      const holder = r.state === 'blocked' ? state.environments.find(e => e.id === r.by) : undefined;
      const taken = holder ? `« ${holder.name} »` : 'Un autre îlot';
      const removable = !!holder && !state.isletChangesRefused && !state.requiredHere?.includes(holder.id) && !state.removalRefused?.includes(holder.id);
      return <Item key={r.key} variant="outline" size="sm" role="status">
        <ItemMedia variant="icon">{r.state === 'arriving' ? <Download/> : r.state === 'waiting' ? <Hourglass/> : <CircleAlert/>}</ItemMedia>
        <ItemContent>
          <ItemTitle>{r.state === 'arriving' ? `${r.name} arrive sur cet ordinateur` : r.name}</ItemTitle>
          <ItemDescription>
            {r.state === 'arriving' ? (r.total > 0 ? `${percent} %` : 'Préparation…')
              : r.state === 'waiting' ? 'Arrivera dès que possible, sans rien à faire.'
              : r.state === 'blocked' ? (removable ? `Retirez d’abord ${taken}, qui prend sa place.` : `${taken} prend sa place et ne peut pas être retiré ici : ${helpWords(state)}.`)
              : 'Introuvable pour l’instant : aucun catalogue de cet ordinateur ne le propose.'}
          </ItemDescription>
          {r.state === 'arriving' && r.total > 0 && <Progress value={percent} className="mt-1 h-1.5" aria-label={`Arrivée de ${r.name}`}/>}
        </ItemContent>
        {holder && removable && <ItemActions><Button variant="outline" size="sm" onClick={() => navigate(holder.id as Panel)}>Voir {holder.name}</Button></ItemActions>}
      </Item>;
    })}
  </ItemGroup>;
}
