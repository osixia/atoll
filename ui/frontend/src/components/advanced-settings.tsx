import { useState, type ReactNode, type Ref } from 'react';
import { ChevronRight, SlidersHorizontal } from 'lucide-react';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader } from '@/components/ui/card';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';

// Settings few people need, folded at the end of a card under « Réglages
// avancés », as in the enterprise Wi-Fi sign-in.
export function AdvancedSettings({children}: {children: ReactNode}) {
  const [open, setOpen] = useState(false);
  return <Collapsible open={open} onOpenChange={setOpen} className="grid gap-6">
    <CollapsibleTrigger asChild>
      <Button type="button" variant="ghost" size="sm" className="w-full justify-between text-muted-foreground">
        Réglages avancés<ChevronRight className={cn('transition-transform', open && 'rotate-90')}/>
      </Button>
    </CollapsibleTrigger>
    <CollapsibleContent className="grid gap-6">{children}</CollapsibleContent>
  </Collapsible>;
}

// The advanced settings of a page laid out in settings groups: a group of
// its own at the end, folded, its first row the button that opens it, its
// rows below once open. open and onOpenChange let a page open it itself.
export function AdvancedSection({description, open: shown, onOpenChange, className, children}: {description?: ReactNode; open?: boolean; onOpenChange?(open: boolean): void; className?: string; children: ReactNode}) {
  const [own, setOwn] = useState(false);
  const open = shown ?? own;
  return <Collapsible open={open} onOpenChange={onOpenChange ?? setOwn} asChild>
    <SettingsGroup className={className}>
      <CollapsibleTrigger asChild>
        <button type="button" className="flex min-h-13 items-center gap-3.5 px-4 text-left text-sm font-medium outline-none hover:bg-accent focus-visible:bg-accent">
          <SlidersHorizontal className="size-4 text-muted-foreground"/><span className="flex-1">Réglages avancés</span><ChevronRight className={cn('size-4 text-muted-foreground transition-transform', open && 'rotate-90')}/>
        </button>
      </CollapsibleTrigger>
      <CollapsibleContent className="contents">
        {description && <SettingsRow description={description}/>}
        {children}
      </CollapsibleContent>
    </SettingsGroup>
  </Collapsible>;
}

// The advanced settings of a page, the same on every page: a card of its
// own at the end, folded, its title the button that opens it, and what it
// holds said once open. open and onOpenChange let a page open it itself.
export function AdvancedCard({description, open, onOpenChange, cardRef, className, children}: {
  description?: ReactNode; open?: boolean; onOpenChange?(open: boolean): void; cardRef?: Ref<HTMLDivElement>; className?: string; children: ReactNode;
}) {
  const [own, setOwn] = useState(false);
  const shown = open ?? own;
  return <Card ref={cardRef} className={className}>
    <Collapsible open={shown} onOpenChange={onOpenChange ?? setOwn}>
      <CardHeader>
        <CollapsibleTrigger asChild>
          <Button variant="ghost" className="-mx-3 w-[calc(100%+1.5rem)] justify-between gap-2 font-semibold">
            <span className="flex items-center gap-2"><SlidersHorizontal/>Réglages avancés</span><ChevronRight className={cn('transition-transform', shown && 'rotate-90')}/>
          </Button>
        </CollapsibleTrigger>
        {shown && description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CollapsibleContent>
        <CardContent className="mt-4 grid gap-6">{children}</CardContent>
      </CollapsibleContent>
    </Collapsible>
  </Card>;
}
