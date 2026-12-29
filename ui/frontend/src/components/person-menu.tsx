import { useEffect, useId, useRef, useState } from 'react';
import { ChevronDown, KeyRound, UserCog } from 'lucide-react';
import { api, type State } from '@/bridge';
import { AdminUnlockDialog, ChooseAdminCodeDialog, codeRequiredText } from '@/components/admin';
import { headerPerson } from '@/components/header-buttons';
import { ChangeSecret } from '@/components/pages/protection';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { Switch } from '@/components/ui/switch';
import { administrationRefused, administrationShown, adminMinutes, closeAdministration, codeToChoose } from '@/lib/admin';
import { cn } from '@/lib/utils';
import { toast } from 'sonner';

type Run = (action: () => Promise<void>) => Promise<void>;

// The person, in the header of the full window after the brand: a button
// whose menu, drawn as that of the accessibility, holds the administrator
// mode, one line with its switch, where this computer has one, and the
// change of the code of unlocking, where the space has one, its dialog over
// the page shown (as « Votre espace », Protection). The mode on, the name
// goes violet with its icon before it, the menu telling the minutes left
// under a code; opened from any page, the page stays, its reserved
// settings appearing in it. The bars keep their badge, a reminder
// (osixia-atoll-bar); the administration, its tabs then shown in the
// advanced settings. When the computer requires an administrator code
// none chose yet, the switch leads to choosing it, the mode without code
// no longer opening; so does the mode closing for that reason while open.
// Where the organisation allows no administration, or not yet, the switch
// stays off, saying so.
export function PersonMenu({state, busy, run, person}: {state: State; busy: boolean; run: Run; person: string}) {
  const id = useId();
  const [menu, setMenu] = useState(false);
  const [asking, setAsking] = useState(false);
  const [changing, setChanging] = useState(false);
  const [choosing, setChoosing] = useState(false);
  const [now, setNow] = useState(Date.now());
  const admin = state.admin;
  const vault = state.vault;
  const until = admin?.until ?? 0;
  useEffect(() => {
    if (!until || until <= now) return;
    const timer = setTimeout(() => setNow(Date.now()), Math.min(60_000, until - now));
    return () => clearTimeout(timer);
  }, [until, now]);
  const hasAdmin = !!admin?.available;
  const hasCode = !!vault?.exists;
  const on = hasAdmin && administrationShown(state);
  const required = codeToChoose(admin);
  // The mode closed because the computer now requires a code: asked
  // at once, where the person was setting this computer.
  const wasOn = useRef(on);
  useEffect(() => {
    if (wasOn.current && required) setChoosing(true);
    wasOn.current = on;
  }, [on, required]);
  if (!hasAdmin && !hasCode && !changing) return <span className="min-w-0 shrink-[2] truncate text-base text-muted-foreground">{person}</span>;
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
        <Button variant="ghost" aria-label={on ? `${person}, mode administrateur ouvert` : person}
          className={cn(headerPerson, 'min-w-0 shrink-[2] gap-1.5 text-base font-normal', on ? 'bg-primary text-primary-foreground hover:bg-primary/90 hover:text-primary-foreground' : '-ml-2 text-muted-foreground hover:bg-foreground/8 data-[state=open]:bg-foreground/8 dark:hover:bg-foreground/8')}>
          {on && <UserCog/>}<span className="truncate">{person}</span><ChevronDown strokeWidth={1.5} className="opacity-60"/>
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="grid w-80 gap-1 rounded-3xl border-foreground/10 bg-background p-2 shadow-2xl shadow-black/40">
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
        {hasCode && <button type="button" disabled={busy} onClick={() => { setMenu(false); setChanging(true); }}
          className="flex items-center gap-3 rounded-2xl px-3 py-2.5 text-left text-sm font-medium outline-none hover:bg-foreground/6 focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:opacity-50">
          <span aria-hidden className="flex text-muted-foreground [&_svg]:size-4"><KeyRound/></span>Changer mon code de déverrouillage
        </button>}
      </PopoverContent>
    </Popover>
    {admin?.available && admin.protected && <AdminUnlockDialog admin={admin} open={asking} onOpenChange={setAsking} onUnlocked={() => { setAsking(false); void run(async () => {}); }}
      description="Les réglages réservés à l’administrateur apparaissent dans chaque page."/>}
    {required && <ChooseAdminCodeDialog state={state} open={choosing} onOpenChange={setChoosing} onChosen={() => { setChoosing(false); void run(async () => {}); }}/>}
    {changing && vault && <ChangeSecret state={state} busy={busy} run={run} minSecret={vault.minSecret ?? 0} keyOffered={!!vault.keyOffered} hasKey={!!vault.key}
      keyRequired={!!vault.keyRequired} minKeyCode={vault.minKeyCode ?? 0} startOpen hideTrigger onClosed={() => setChanging(false)} onDone={() => toast.success('Code de déverrouillage changé.')}/>}
  </>;
}
