import { useState, type ReactNode } from 'react';
import { Check, ChevronsUpDown } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from '@/components/ui/command';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { cn } from '@/lib/utils';
import { useChangeFade } from '@/components/code-kind-choice';
import { menuSurface } from '@/lib/surface';

// A choice in a long list, as a select that searches (the Combobox of
// shadcn/ui: Popover and Command): the field shows the choice, opens on a
// search and the list, the most common in a first group. keywords: more
// words found by the search (a country, a name in French).
export interface SearchOption { value: string; label: ReactNode; text: string; hint?: string; keywords?: string[] }
export interface SearchGroup { label: string; options: SearchOption[] }

// trigger, when given, opens the list in place of the field.
export function SearchSelect({id, value, onValueChange, groups, search, empty, className, trigger}: {
  id?: string; value: string; onValueChange(value: string): void; groups: SearchGroup[]; search: string; empty: string; className?: string; trigger?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const chosen = groups.flatMap(g => g.options).find(o => o.value === value);
  // A choice that changes, by hand or following another field, fades in.
  const fade = useChangeFade(value);
  return <Popover open={open} onOpenChange={setOpen}>
    <PopoverTrigger asChild>
      {trigger ?? <Button id={id} variant="outline" role="combobox" aria-expanded={open} className={cn('h-11 w-full justify-between px-3 text-[15px] font-normal', className)}>
        <span key={value} className={cn('flex min-w-0 items-baseline gap-2 truncate', fade)}>{chosen?.label}{chosen?.hint && <span className="truncate text-sm text-muted-foreground">{chosen.hint}</span>}</span>
        <ChevronsUpDown className="opacity-50"/>
      </Button>}
    </PopoverTrigger>
    <PopoverContent className={cn(menuSurface, 'w-(--radix-popover-trigger-width) overflow-hidden p-0')} align="start">
      <Command>
        <CommandInput placeholder={search}/>
        <CommandList className="max-h-80">
          <CommandEmpty>{empty}</CommandEmpty>
          {groups.filter(g => g.options.length).map(g => <CommandGroup key={g.label} heading={g.label}>
            {g.options.map(o => <CommandItem key={`${g.label}-${o.value}`} value={`${g.label}-${o.value}`} keywords={[o.text, ...(o.hint ? [o.hint] : []), ...(o.keywords ?? [])]}
              onSelect={() => { onValueChange(o.value); setOpen(false); }}>
              <span className="flex min-w-0 flex-1 items-baseline gap-2">{o.label}{o.hint && <span className="truncate text-muted-foreground">{o.hint}</span>}</span>
              <Check className={cn('ml-auto', o.value === value ? 'opacity-100' : 'opacity-0')}/>
            </CommandItem>)}
          </CommandGroup>)}
        </CommandList>
      </Command>
    </PopoverContent>
  </Popover>;
}
