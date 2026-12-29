import type { ReactNode } from 'react';
import { Info, RotateCcw, TriangleAlert, type LucideIcon } from 'lucide-react';
import type { Panel } from '@/bridge';
import { GradientIcon } from '@/components/icon-card';
import { cn } from '@/lib/utils';
import { titles } from '@/navigation';

// The tiles of « Cet ordinateur » and of « À propos », on the light layer of
// the groups of rows of the pages.
export const tileGrid = 'grid auto-rows-[minmax(9.75rem,auto)] gap-4 sm:grid-cols-2 lg:grid-cols-4';
export const tileClass = 'rounded-3xl bg-foreground/[0.045] p-5';

// What a page has for the person to do, on its tile: a warning, a restart
// the updates ask, or something that merely waits (info).
export interface Notice { text: string; kind: 'warning' | 'restart' | 'info' }
const noticeIcons = {warning: TriangleAlert, restart: RotateCcw, info: Info};

// A tile that opens its page; its edge is coloured when the page has
// something to do: orange when something is wrong, violet for what is usual,
// as updates to download.
export function TileButton({panel, motion = panel, notice, className, navigate, children}: {
  panel: Panel; motion?: string; notice?: Notice; className?: string; navigate(panel: Panel): void; children: ReactNode;
}) {
  return <button type="button" data-icon-motion={motion} onClick={() => navigate(panel)}
    className={cn('relative isolate flex min-w-0 flex-col overflow-hidden text-left transition-colors outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:ring-inset', tileClass,
      notice && 'ring-1 ring-inset', notice && (notice.kind === 'warning' ? 'ring-amber-500/60' : 'ring-primary'), className)}>
    {children}
  </button>;
}

// What a page holds, in a few everyday words, and large in the background,
// bottom right, a little cut by the edge, its icon, which plays its cartoon
// (styles.css) when the tile is hovered or focused; fainter under a notice,
// which may run over it. Those of the updates and of the questions are less cut,
// their check and their second bubble being in the corner.
export function Tile({panel, icon: Icon, motion, title = titles[panel], notice, className, navigate, children}: {
  panel: Panel; icon?: LucideIcon; motion?: string; title?: string; notice?: Notice; className?: string; navigate(panel: Panel): void; children: ReactNode;
}) {
  const NoticeIcon = notice && noticeIcons[notice.kind];
  return <TileButton panel={panel} motion={motion} notice={notice} className={className} navigate={navigate}>
    {Icon && <span aria-hidden="true" className={cn('pointer-events-none absolute -z-10', panel === 'updates' || panel === 'questions' ? '-right-1 -bottom-1' : '-right-3 -bottom-4', notice ? 'opacity-20' : 'opacity-40 dark:opacity-45')}><GradientIcon icon={Icon} className="size-28"/></span>}
    <span className="text-lg font-semibold tracking-tight">{title}</span>
    <span className="mt-1 max-w-72 text-sm text-pretty text-muted-foreground">{children}</span>
    {notice && NoticeIcon && <span className="mt-auto flex items-start gap-1.5 pt-3 text-sm font-medium">
      <NoticeIcon aria-hidden="true" className={cn('mt-0.5 size-4 shrink-0', notice.kind === 'warning' ? 'text-amber-600 dark:text-amber-400' : 'text-primary dark:text-violet-400')}/>{notice.text}
    </span>}
  </TileButton>;
}
