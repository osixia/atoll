import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { ChevronDown, ChevronRight, User, UserCog } from 'lucide-react';
import { api, type Panel, type State } from '@/bridge';
import { AdminUnlockDialog, ChooseAdminCodeDialog, codeRequiredText } from '@/components/admin';
import { Brand } from '@/components/brand';
import { headerPerson } from '@/components/header-buttons';
import { initial } from '@/components/vault-page';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { Switch } from '@/components/ui/switch';
import { administrationRefused, administrationShown, adminMinutes, closeAdministration, codeToChoose } from '@/lib/admin';
import { personGradient } from '@/lib/colors';
import { cn } from '@/lib/utils';

type Run = (action: () => Promise<void>) => Promise<void>;

// The person as on « Qui êtes-vous ? », their initial on their gradient, that
// of the Osixia logo in a session added to a Linux, where nobody is chosen, as
// the discs of the start without a person (StartDisc); without a name, a
// figure. children take the place of the initial.
export function PersonDisc({state, name, className, children}: {state: State; name: string; className?: string; children?: ReactNode}) {
  const id = state.personsAddable ? state.persons?.find(p => p.open)?.id : undefined;
  return <span aria-hidden data-slot="person-disc" className={cn('flex size-9 shrink-0 items-center justify-center rounded-full font-semibold text-white', !id && 'osixia-gradient', className)}
    style={id ? {backgroundImage: personGradient(id)} : undefined}>
    {children ?? <span data-slot="person-initial" className="flex size-full items-center justify-center">{name ? initial(name) : <User className="size-1/2"/>}</span>}
  </span>;
}

// The brand, at the top left of the full window, is a button whose menu,
// drawn as that of the accessibility, is the person's: their disc and their
// name, which lead to « Mon espace », their code and their choices
// (SpacePage), and show elsewhere only on « Cet ordinateur », not in the
// header, whoever looks at the screen or at its capture not reading it
// there; the administrator mode, one line with its switch, where this
// computer has one. The mode on, the whole button goes violet
// and says « Administrateur » (Brand), the menu telling the minutes left
// under a code; opened from any page, the page stays, its reserved
// settings appearing in it. The bars keep their badge, a reminder
// (osixia-atoll-bar); the administration, its tabs then shown in the
// advanced settings. When the computer requires an administrator code
// none chose yet, the switch leads to choosing it, the mode without code
// no longer opening; so does the mode closing for that reason while open.
// Where the organisation allows no administration, or not yet, the switch
// stays off, saying so.
export function PersonMenu({state, busy, run, person, navigate}: {state: State; busy: boolean; run: Run; person: string; navigate(panel: Panel): void}) {
  const id = useId();
  const [menu, setMenu] = useState(false);
  const [asking, setAsking] = useState(false);
  const [choosing, setChoosing] = useState(false);
  const [now, setNow] = useState(Date.now());
  const admin = state.admin;
  const until = admin?.until ?? 0;
  useEffect(() => {
    if (!until || until <= now) return;
    const timer = setTimeout(() => setNow(Date.now()), Math.min(60_000, until - now));
    return () => clearTimeout(timer);
  }, [until, now]);
  const hasAdmin = !!admin?.available;
  const on = hasAdmin && administrationShown(state);
  const required = codeToChoose(admin);
  // The mode closed because the computer now requires a code: asked
  // at once, where the person was setting this computer.
  const wasOn = useRef(on);
  useEffect(() => {
    if (wasOn.current && required) setChoosing(true);
    wasOn.current = on;
  }, [on, required]);
  const change = (next: boolean) => {
    if (!admin) return;
    if (!next) void run(() => closeAdministration(admin));
    else if (codeToChoose(admin)) { setMenu(false); setChoosing(true); }
    else if (admin.protected) { setMenu(false); setAsking(true); }
    else void run(() => api().ShowAdmin(true));
  };
  return <>
    <Popover open={menu} onOpenChange={setMenu}>
      <PopoverTrigger asChild>
        <Button variant="ghost" aria-label={`${state.organization?.name ?? 'Osixia Atoll'}, ${on ? 'mode administrateur ouvert' : 'votre espace'}`}
          className={cn(headerPerson, 'min-w-0 shrink gap-2.5', on ? 'bg-primary text-primary-foreground hover:bg-primary/90 hover:text-primary-foreground dark:hover:bg-primary/90' : 'hover:bg-foreground/8 data-[state=open]:bg-foreground/8 dark:hover:bg-foreground/8')}>
          <Brand organization={state.organization} administrator={on}/><ChevronDown strokeWidth={1.5} className="opacity-60"/>
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="grid w-80 gap-1 rounded-3xl border-foreground/10 bg-background p-2 shadow-2xl shadow-black/40">
        <button type="button" onClick={() => { setMenu(false); navigate('space'); }}
          className="flex min-w-0 items-center gap-3 rounded-2xl px-3 py-2.5 text-left outline-none hover:bg-foreground/6 focus-visible:ring-[3px] focus-visible:ring-ring/50">
          <PersonDisc state={state} name={person}/>
          <span className="grid min-w-0 flex-1">
            <span className="truncate font-semibold">{person || 'Mon espace'}</span>
            <span className="text-xs text-pretty text-muted-foreground">Code de déverrouillage, apparence…</span>
          </span>
          <ChevronRight aria-hidden className="size-4 shrink-0 text-muted-foreground"/>
        </button>
        {hasAdmin && admin && <div className="flex items-start gap-3 px-3 py-2.5">
          <span aria-hidden className="flex h-5 items-center text-muted-foreground [&_svg]:size-4"><UserCog/></span>
          <label htmlFor={id} className="grid min-w-0 flex-1 gap-0.5 select-none">
            <span className="text-sm font-medium">Mode administrateur</span>
            <span className="text-xs text-muted-foreground">{on
              ? (until > 0 ? `Ouvert encore ${adminMinutes(until, now)} min.` : 'Ouvert. Les réglages réservés apparaissent dans chaque page.')
              : administrationRefused(admin) ? administrationRefused(admin) : required ? codeRequiredText(state) : admin.protected ? 'Demande le code administrateur.' : 'Les réglages réservés apparaissent dans chaque page.'}</span>
          </label>
          <Switch id={id} className="self-center" checked={on} disabled={!!administrationRefused(admin)} onCheckedChange={change}/>
        </div>}
      </PopoverContent>
    </Popover>
    {admin?.available && admin.protected && <AdminUnlockDialog admin={admin} open={asking} onOpenChange={setAsking} onUnlocked={() => { setAsking(false); void run(async () => {}); }}
      description="Les réglages réservés à l’administrateur apparaissent dans chaque page."/>}
    {required && <ChooseAdminCodeDialog state={state} open={choosing} onOpenChange={setChoosing} onChosen={() => { setChoosing(false); void run(async () => {}); }}/>}
  </>;
}
