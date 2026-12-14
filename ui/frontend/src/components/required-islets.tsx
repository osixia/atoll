import { Download, Hourglass, CircleAlert } from 'lucide-react';
import type { State } from '@/bridge';
import { Item, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item';
import { Progress } from '@/components/ui/progress';

// The islets the policy puts on this computer that are not here yet: the
// system adds them by itself, without asking; the home tells where they
// are until they take their place among the others.
export function RequiredIslets({state}: {state: State}) {
  const list = state.requiredIslets ?? [];
  if (list.length === 0) return null;
  return <ItemGroup className="gap-2">
    {list.map(r => {
      const percent = r.total > 0 ? Math.floor(r.done * 100 / r.total) : 0;
      return <Item key={r.key} variant="outline" size="sm" role="status">
        <ItemMedia variant="icon">{r.state === 'arriving' ? <Download/> : r.state === 'waiting' ? <Hourglass/> : <CircleAlert/>}</ItemMedia>
        <ItemContent>
          <ItemTitle>{r.state === 'arriving' ? `${r.name} arrive sur cet ordinateur` : r.name}</ItemTitle>
          <ItemDescription>
            {r.state === 'arriving' ? (r.total > 0 ? `${percent} %` : 'Préparation…')
              : r.state === 'waiting' ? 'Arrivera dès que possible, sans rien à faire.'
              : 'Introuvable pour l’instant : aucun catalogue de cet ordinateur ne le propose.'}
          </ItemDescription>
          {r.state === 'arriving' && r.total > 0 && <Progress value={percent} className="mt-1 h-1.5" aria-label={`Arrivée de ${r.name}`}/>}
        </ItemContent>
      </Item>;
    })}
  </ItemGroup>;
}
