import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// Quiet icon actions on home: move, settings and backups share their look.
export const homeIconAction = 'size-8 border-0 bg-transparent p-0 text-muted-foreground shadow-none hover:bg-accent hover:text-muted-foreground dark:bg-transparent dark:hover:bg-accent';

// The look of an item of a segmented bar (ToggleGroup, variant outline),
// the one chosen framed in violet over the border it shares with its
// neighbours, the others in grey.
export const segment = 'w-full data-[state=off]:text-muted-foreground data-[state=on]:z-10 data-[state=on]:outline data-[state=on]:outline-1 data-[state=on]:-outline-offset-1 data-[state=on]:outline-primary';
