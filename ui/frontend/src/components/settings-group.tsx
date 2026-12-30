import type { ComponentProps, ReactNode } from 'react';
import { ChevronDown } from 'lucide-react';
import { cn } from '@/lib/utils';
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item';
import { Label } from '@/components/ui/label';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';

// The settings of every page, in the same shape: groups of rows on a light
// layer of the window, without border or shadow, a quiet title above and a
// hairline between the rows. A row says what it is on the left, with its
// sentence of help, and holds its control on the right.

// A titled group, its icon before its title, in violet or in the colour of
// the islet of the page, which says at once what it is about; action sits at the right of its title, such as the switch of the
// whole section, last, in line with those of the rows below; description under the title. bare lays out its own groups
// and labels (SettingsLabel) instead of a single group.
export function SettingsSection({icon, title, action, description, bare = false, className, children}: {
  icon?: ReactNode; title?: ReactNode; action?: ReactNode; description?: ReactNode; bare?: boolean; className?: string; children: ReactNode;
}) {
  return <section className={cn('grid min-w-0 content-start gap-2', className)}>
    {(title || action) && <div className="flex min-h-8 items-center justify-between gap-2 pr-4 pl-1">
      {title && <h2 className="flex items-center gap-2.5 text-xl font-semibold tracking-tight [&_svg]:size-5 [&_svg:not([class*='text-'])]:text-primary">{icon}{title}</h2>}
      {action}
    </div>}
    {description && <p className="-mt-1 mb-1 px-1 text-sm text-muted-foreground">{description}</p>}
    {bare ? children : <SettingsGroup>{children}</SettingsGroup>}
  </section>;
}

// The small title of a group within a section.
export function SettingsLabel({className, ...props}: ComponentProps<'h3'>) {
  return <h3 className={cn('px-1 pt-1 text-[13px] font-semibold text-muted-foreground', className)} {...props}/>;
}

// The rows of a group, on their layer, rounded. Any item of shadcn/ui it
// holds, even one drawn by a component shared with other views, takes the
// shape of a row: no frame, a hairline above it, none above the first.
export function SettingsGroup({className, ...props}: ComponentProps<typeof ItemGroup>) {
  return <ItemGroup className={cn('overflow-hidden rounded-2xl bg-foreground/[0.045]',
    '[&_[data-slot=item-group]]:gap-0 [&_[data-slot=item]]:relative [&_[data-slot=item]]:min-h-13 [&_[data-slot=item]]:gap-3.5 [&_[data-slot=item]]:rounded-none [&_[data-slot=item]]:border-0 [&_[data-slot=item]]:px-4 [&_[data-slot=item]]:py-2.5',
    '[&_[data-slot=item]]:before:absolute [&_[data-slot=item]]:before:top-0 [&_[data-slot=item]]:before:right-0 [&_[data-slot=item]]:before:left-4 [&_[data-slot=item]]:before:h-px [&_[data-slot=item]]:before:bg-border',
    '[&>[data-slot=item]:first-child]:before:hidden [&>[data-slot=item-group]:first-child>[data-slot=item]:first-child]:before:hidden', className)} {...props}/>;
}

// The last row of a group that shows the rest of it, or hides it again: its
// arrow down while folded, up once open; the hairline of a row above it.
export function SettingsMore({open, onOpenChange, children}: {open: boolean; onOpenChange(open: boolean): void; children: ReactNode}) {
  return <button type="button" aria-expanded={open} onClick={() => onOpenChange(!open)}
    className="relative flex min-h-13 w-full items-center gap-3.5 px-4 text-left text-sm font-medium outline-none not-first:before:absolute not-first:before:top-0 not-first:before:right-0 not-first:before:left-4 not-first:before:h-px not-first:before:bg-border hover:bg-accent focus-visible:bg-accent">
    <ChevronDown aria-hidden="true" className={cn('size-4 text-muted-foreground transition-transform', open && 'rotate-180')}/>
    <span className="flex-1">{children}</span>
  </button>;
}

// A row. icon leads it, in a small square; title is the label of the
// control of htmlFor when given; children are its controls, on the right,
// or the whole row when there is neither title nor description. whole, for a
// row whose switch is its only control: the whole row is its label, clicked
// anywhere and shaded under the pointer, as the choices (SettingsChoice).
export function SettingsRow({icon, title, description, htmlFor, whole = false, className, children, ...props}: Omit<ComponentProps<typeof Item>, 'title'> & {
  icon?: ReactNode; title?: ReactNode; description?: ReactNode; htmlFor?: string; whole?: boolean;
}) {
  const content = title || description;
  const row = whole && !!htmlFor;
  const inner = <>
    {/* Without title, a sentence alone: the icon centred on it, not set at
        the top as beside a title. */}
    {icon && <ItemMedia className={cn("[&_svg:not([class*='size-'])]:size-4", !title && 'self-center! translate-y-0!')}>{icon}</ItemMedia>}
    {content && <ItemContent className="min-w-0 gap-0.5">
      {title && <ItemTitle className="w-auto">{htmlFor && !row ? <Label htmlFor={htmlFor}>{title}</Label> : title}</ItemTitle>}
      {description && <ItemDescription className="line-clamp-none text-[13px] text-pretty">{description}</ItemDescription>}
    </ItemContent>}
    {content ? children && <ItemActions>{children}</ItemActions> : children}
  </>;
  const classes = cn('relative min-h-13 gap-3.5 rounded-none border-0 px-4 py-2.5', row && 'cursor-default hover:bg-accent has-[:focus-visible]:bg-accent has-[:disabled]:hover:bg-transparent', className);
  return row
    ? <Item asChild size="sm" className={classes} {...props}><label htmlFor={htmlFor}>{inner}</label></Item>
    : <Item size="sm" className={classes} {...props}>{inner}</Item>;
}

// A choice of one among a few, in the rows of a group: each row its label,
// clicked anywhere, shaded under the pointer; the radio first, the title and
// its sentence, and at the right what helps to compare (aside), such as a
// preview. The rows of a group that are not choices (SettingsRow) may sit
// among them. Choosing selects only; what acts waits for its button.
export function SettingsChoices({value, onValueChange, disabled, className, children, ...props}: Omit<ComponentProps<typeof RadioGroup>, 'value' | 'onValueChange'> & {
  value: string; onValueChange(value: string): void;
}) {
  return <RadioGroup value={value} disabled={disabled} onValueChange={onValueChange} className={cn('gap-0', className)} {...props}>
    <SettingsGroup>{children}</SettingsGroup>
  </RadioGroup>;
}

export function SettingsChoice({id, value, title, description, aside, disabled, className}: {
  id: string; value: string; title: ReactNode; description?: ReactNode; aside?: ReactNode; disabled?: boolean; className?: string;
}) {
  return <Item asChild size="sm" variant="default">
    <label htmlFor={id} className={cn('min-h-13 cursor-default gap-3.5 rounded-none border-0 px-4 py-2.5 hover:bg-accent has-[:focus-visible]:bg-accent has-[:disabled]:hover:bg-transparent', description ? 'items-start' : 'items-center', className)}>
      <RadioGroupItem id={id} value={value} disabled={disabled} aria-labelledby={`${id}-title`}
        aria-describedby={description ? `${id}-description` : undefined} className={description ? 'mt-0.5' : undefined}/>
      <ItemContent className="min-w-0 gap-0.5">
        <ItemTitle id={`${id}-title`} className="w-auto">{title}</ItemTitle>
        {description && <ItemDescription id={`${id}-description`} className="line-clamp-none text-[13px] text-pretty">{description}</ItemDescription>}
      </ItemContent>
      {aside}
    </label>
  </Item>;
}
