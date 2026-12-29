import { Kbd, KbdGroup } from '@/components/ui/kbd';
import { cn } from '@/lib/utils';

// The keys of the page « Raccourcis », in relief as on the keyboard.
const relief = 'border border-foreground/15 bg-foreground/10 font-semibold text-foreground shadow-[inset_0_-3px_0_rgb(0_0_0/0.15)] dark:shadow-[inset_0_-3px_0_rgb(0_0_0/0.35)]';
const sizes = {
  large: {group: 'gap-2', key: 'h-8.5 min-w-8.5 rounded-lg px-2.5 pb-0.5 text-sm'},
  huge: {group: 'gap-2.5 text-muted-foreground', key: 'h-12 min-w-12 rounded-lg px-4 pb-0.5 text-lg'},
};

// Keys pressed together, drawn as on the keyboard: « ⊞ Windows » with the
// logo kept for the eye only.
export function Keys({keys, size}: {keys: string[]; size?: keyof typeof sizes}) {
  return <KbdGroup className={size && cn('font-sans', sizes[size].group)}>{keys.map((key, i) => <span key={key} className="contents">
    {i > 0 && <span aria-hidden>+</span>}
    <Kbd className={size && cn(relief, sizes[size].key)}>{key.startsWith('⊞ ') ? <><span aria-hidden>⊞</span>{key.slice(2)}</> : key}</Kbd>
  </span>)}</KbdGroup>;
}
