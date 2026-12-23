import { cn } from '@/lib/utils';

// The name a device gives itself, under its type (ARCHITECTURE.md 10.4): said
// as such, isolated so that it cannot turn the text around it; nothing
// without one. prominent: a Bluetooth device, chosen in a list by that name.
export function Announced({name, prominent = false}: {name?: string; prominent?: boolean}) {
  if (!name) return null;
  return <span className={cn('block font-normal break-words', prominent ? 'text-sm text-foreground/85' : 'text-xs text-muted-foreground')}>se présente comme : <bdi>{name}</bdi></span>;
}
