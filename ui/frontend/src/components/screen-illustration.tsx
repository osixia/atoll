// Shared drawing details for the display layout and startup screen choices.
export const screenFrame = 'relative rounded-md border-2 p-1 pt-3 text-center text-xs font-medium';

export function ScreenBar({primary = false}: {primary?: boolean}) {
  return <span aria-hidden className="absolute inset-x-0 top-0 flex h-2.5 items-center gap-0.5 rounded-t-sm border-b border-current/30 bg-background/70 px-1">
    <span className="h-1 w-2 rounded-full bg-current/50"/>
    {primary && <span className="ml-auto flex gap-0.5">{[0, 1, 2, 3].map(i => <span key={i} className="size-1 rounded-full bg-current/70"/>)}</span>}
  </span>;
}
