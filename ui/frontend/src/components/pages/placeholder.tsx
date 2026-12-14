import type { LucideIcon } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty';

export function Placeholder({icon: Icon, title, description}: {icon: LucideIcon; title: string; description: string}) {
  return <Empty className="border">
    <EmptyHeader>
      <EmptyMedia variant="icon"><Icon/></EmptyMedia>
      <EmptyTitle>{title}</EmptyTitle>
      <EmptyDescription>{description}</EmptyDescription>
    </EmptyHeader>
    <EmptyContent><Badge variant="outline">À venir</Badge></EmptyContent>
  </Empty>;
}
