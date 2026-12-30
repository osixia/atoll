import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// Quiet icon actions on home: move, settings and backups share their look.
export const homeIconAction = 'size-8 border-0 bg-transparent p-0 text-muted-foreground shadow-none hover:bg-accent hover:text-muted-foreground dark:bg-transparent dark:hover:bg-accent';

// The look of an item of a framed segmented bar (Segments, which draws the
// ground and the violet frame of the one chosen), the others in grey.
export const segment = 'w-full data-[state=off]:text-muted-foreground';
