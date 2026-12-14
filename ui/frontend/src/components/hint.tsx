import type { ComponentProps, ReactElement, ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';

// One composition of native shadcn tooltips for every hover/focus hint.
// asChild preserves the actual control, its ref, events and accessible name.
export function Hint({label, children, contentProps}: {
  label?: ReactNode; children: ReactElement;
  contentProps?: Omit<ComponentProps<typeof TooltipContent>, 'children'>;
}) {
  if (!label) return children;
  return <Tooltip>
    <TooltipTrigger asChild>{children}</TooltipTrigger>
    <TooltipContent {...contentProps} className={cn('max-w-xs', contentProps?.className)}>{label}</TooltipContent>
  </Tooltip>;
}
