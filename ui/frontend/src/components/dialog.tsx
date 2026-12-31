import type { ComponentProps, ReactNode } from 'react';
import { ChevronRight, X } from 'lucide-react';
import { cn } from '@/lib/utils';
import { Hint } from '@/components/hint';
import { OpenQuestion } from '@/lib/open-questions';
import { Button } from '@/components/ui/button';
import { DialogClose, DialogContent as NativeDialogContent, DialogFooter as NativeDialogFooter } from '@/components/ui/dialog';
import { Item, ItemContent, ItemDescription, ItemMedia, ItemTitle } from '@/components/ui/item';

export { Dialog, DialogClose, DialogDescription, DialogHeader, DialogOverlay, DialogTitle, DialogTrigger } from '@/components/ui/dialog';

// The buttons of a dialog on one row, on the right, at every width: the
// native footer stacks them across the whole width under its breakpoint,
// which a screen at 125 % reaches. They wrap only when they do not fit.
export function DialogFooter({className, ...props}: ComponentProps<typeof NativeDialogFooter>) {
  return <NativeDialogFooter className={cn('flex-row flex-wrap justify-end', className)} {...props}/>;
}

// The same decorative icon for choices inside dialogs, composed from the
// native ItemMedia. Labels and selection controls carry their meaning.
export function DialogChoiceMedia({children}: {children: ReactNode}) {
  return <ItemMedia variant="icon" aria-hidden="true" className="border-primary bg-primary text-primary-foreground">{children}</ItemMedia>;
}

// Keep the native component intact. Its final close button is hidden and
// replaced with a native DialogClose/Button composition carrying our hint.
// It is centred by alignment (inset 0, auto margins, self-center), not by a
// translation of half its size, which can blur text at 125 %. With fixed
// opposing insets, WebKit stretches height:fit-content and its grid rows to
// the entire window. Auto height and explicit alignment keep the content's
// natural height while still centring it without a transform. A column
// rather than the native grid, its parts never shrinking: in the dialog
// window (ViewDialog), WebKitGTK laid out every row of that grid at a
// height of 0; the texts still showed past them, but a settings group,
// which clips for its rounded corners, vanished. The dialog scrolls
// instead. Drawn as the menu « Accessibilité »: one surface on the
// background of the window, large corners, a light outline, a deep shadow.
export function DialogContent({className, children, ...props}: ComponentProps<typeof NativeDialogContent>) {
  return <NativeDialogContent {...props} className={cn('[&>button:last-child]:hidden inset-0 m-auto h-auto self-center max-h-[calc(100dvh-2rem)] overflow-y-auto translate-x-0 translate-y-0 flex flex-col [&>*]:shrink-0 rounded-3xl border-foreground/10 shadow-2xl shadow-black/40', className)}>

    <OpenQuestion/>
    {children}
    <Hint label="Fermer"><DialogClose asChild>
      <Button variant="ghost" size="icon-xs" className="absolute top-4 right-4 text-muted-foreground" aria-label="Fermer"><X className="size-4"/></Button>
    </DialogClose></Hint>
  </NativeDialogContent>;
}

// A choice of a dialog, one row of a group of them (SettingsGroup), as the
// rows of the pages: its icon in its square, what it is, what it is for in
// a sentence; the whole row is the button. A group of them, in the order of
// what is done most.
export function DialogChoice({icon, title, text, autoFocus, disabled, onClick}: {icon: ReactNode; title: ReactNode; text?: ReactNode; autoFocus?: boolean; disabled?: boolean; onClick(): void}) {
  return <Item asChild size="sm" variant="default">
    <button type="button" autoFocus={autoFocus} disabled={disabled} onClick={onClick}
      className="w-full text-left outline-none hover:bg-accent focus-visible:bg-accent focus-visible:ring-0 disabled:opacity-50">
      <DialogChoiceMedia>{icon}</DialogChoiceMedia>
      <ItemContent className="min-w-0">
        <ItemTitle>{title}</ItemTitle>
        {text && <ItemDescription className="line-clamp-none">{text}</ItemDescription>}
      </ItemContent>
      {!disabled && <ChevronRight aria-hidden="true" className="size-4 shrink-0 text-muted-foreground"/>}
    </button>
  </Item>;
}
