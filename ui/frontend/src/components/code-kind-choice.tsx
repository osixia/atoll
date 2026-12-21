import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { KeyRound, RectangleEllipsis } from 'lucide-react';
import { Spinner } from '@/components/ui/spinner';
import type { KeyCheck } from '@/bridge';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import { Label } from '@/components/ui/label';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { cn, segment } from '@/lib/utils';

// The start and the session report the same reason when a key cannot be used.
export function keyUnavailable(by?: string) {
  return `Une clé de sécurité est exigée${by ? ' ' + by : ''} pour protéger votre espace. Cet ordinateur ne peut pas l’utiliser. Contactez l’administrateur.`;
}

// What protects the space: a code of its own, or the security key of the
// person, whose code is then the code of unlocking (ARCHITECTURE.md 6.0.1).
// Offered only where osixia-atoll-agent says a key may serve; it decides.
// Radix sends an empty value when the selected item is pressed again: kept.
export function CodeKindChoice({useKey, disabled, onChange}: {useKey: boolean; disabled?: boolean; onChange: (useKey: boolean) => void}) {
  const selected = useKey ? 'key' : 'code';
  return <ToggleGroup type="single" variant="outline" value={selected} disabled={disabled}
    aria-label="Protéger par" className="grid w-full auto-cols-fr grid-flow-col" onValueChange={value => {
      if (value && value !== selected) onChange(value === 'key');
    }}>
    <ToggleGroupItem value="code" className={segment}><RectangleEllipsis className={cn(!useKey && 'text-primary')} aria-hidden="true"/>Un code</ToggleGroupItem>
    <ToggleGroupItem value="key" className={segment}><KeyRound className={cn(useKey && 'text-primary')} aria-hidden="true"/>Ma clé de sécurité</ToggleGroupItem>
  </ToggleGroup>;
}

// The same choice in a step of its own, at the first start: two cards,
// the whole card chosen, as the disks of the installation.
const kinds = [
  {value: 'code', icon: RectangleEllipsis, title: 'Un code', text: 'Vous le choisissez, puis le tapez à chaque démarrage.'},
  {value: 'key', icon: KeyRound, title: 'Ma clé de sécurité', text: 'Vous la branchez, puis tapez son code.'},
] as const;
export function CodeKindCards({useKey, disabled, onChange}: {useKey: boolean; disabled?: boolean; onChange: (useKey: boolean) => void}) {
  const id = useId();
  return <RadioGroup aria-label="Protéger par" value={useKey ? 'key' : 'code'} disabled={disabled} onValueChange={value => onChange(value === 'key')}
    className="grid gap-4 sm:grid-cols-2">
    {kinds.map(k => <Label key={k.value} htmlFor={`${id}-${k.value}`} className={cn('relative flex cursor-default items-start gap-4 rounded-xl border border-foreground/18 p-5 font-normal transition-colors hover:bg-accent/60',
      'has-[[data-state=checked]]:border-primary has-[[data-state=checked]]:bg-primary/10 has-[[data-state=checked]]:ring-2 has-[[data-state=checked]]:ring-primary/30 has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring/50',
      disabled && 'opacity-60')}>
      <span aria-hidden className="flex size-10 shrink-0 items-center justify-center rounded-full bg-linear-135 from-violet-400 via-primary to-indigo-700 text-white"><k.icon className="size-5"/></span>
      <span className="grid min-w-0 gap-0.5 pr-6">
        <span className="text-[15px] font-medium">{k.title}</span>
        <span className="text-sm text-muted-foreground">{k.text}</span>
      </span>
      <RadioGroupItem id={`${id}-${k.value}`} value={k.value} className="absolute top-4 right-4"/>
    </Label>)}
  </RadioGroup>;
}

// The fewest characters of the code of a security key (FIDO CTAP).
export const keyMinCode = 4;

export type { KeyCheck };

const unread: KeyCheck = {plugged: '', hasCode: false, reading: false, error: '', inIslets: []};
const same = (a: KeyCheck, b: KeyCheck) => a.plugged === b.plugged && a.hasCode === b.hasCode && a.reading === b.reading && a.error === b.error &&
  (a.inIslets ?? []).join() === (b.inIslets ?? []).join();

// useKeyCheck follows the key while active: each check waits in osixia-atoll-agent
// for a change, at most a few seconds, then the next one is sent. Null until
// the first answer.
export function useKeyCheck(active: boolean, check: (seen: KeyCheck) => Promise<KeyCheck>): KeyCheck | null {
  const [state, setState] = useState<KeyCheck | null>(null);
  useEffect(() => {
    if (!active) { setState(null); return; }
    let alive = true;
    void (async () => {
      let seen = unread;
      while (alive) {
        const next = await check(seen).catch((error: unknown) => ({...unread, error: String(error)}));
        if (!alive) return;
        // Refused, or the agent away: tried again after a pause.
        if (next.plugged === '') await new Promise(resolve => setTimeout(resolve, 3000));
        if (!alive) return;
        if (!same(next, seen)) { seen = next; setState(next); }
      }
    })();
    return () => { alive = false; };
  }, [active, check]);
  return state;
}

// keyReady: one key alone, read: its code may be asked.
export const keyReady = (check: KeyCheck | null) => check?.plugged === 'one' && !check.reading && !check.error;

// What the key still waits for, outside an error: until the first answer,
// which osixia-atoll-agent gives at once, reading the key after it, a blank that
// keeps the place of the line, so that neither other words nor the heading
// move before; purpose, what plugging it in does, after its name (« pour
// ouvrir votre espace »).
export const keyWaitWords = (check: KeyCheck | null, purpose = '') => !check ? '\u00a0'
  : check.reading ? 'Lecture de votre clé de sécurité…'
  : check.plugged === 'several' ? 'Plusieurs clés de sécurité sont branchées : laissez-en une seule.'
  : `Branchez votre clé de sécurité${purpose && ` ${purpose}`}.`;

// fadeIn: a text or a field that appears, fading in once, unless motion
// is reduced.
export const fadeIn = 'motion-safe:animate-in motion-safe:fade-in motion-safe:duration-500';

// useChangeFade fades in a line that replaces another, not the first one
// shown, which appears at once with the rest of the screen; a blank (the
// place kept before the first answer) is not shown. Its class, if any.
export function useChangeFade(text: string) {
  const first = useRef<string | null>(null);
  const changed = useRef(false);
  if (text.trim() !== '') {
    if (first.current === null) first.current = text;
    else if (text !== first.current) changed.current = true;
  }
  return changed.current ? fadeIn : undefined;
}

// KeyPlug says what keeps the key from being used, until it is; inIslet,
// the keys an islet holds, to use here, in place of asking to plug one in.
export function KeyPlug({check, inIslet}: {check: KeyCheck | null; inIslet?: ReactNode}) {
  const text = check?.error || keyWaitWords(check);
  const fade = useChangeFade(text);
  if (keyReady(check)) return null;
  if (check?.plugged === 'none' && !check.error && inIslet) return <div className="grid gap-2">
    <p className="text-base text-muted-foreground">Votre clé de sécurité sert à un îlot : utilisez-la ici le temps de changer de code, elle lui sera rendue ensuite.</p>
    {inIslet}
  </div>;
  // The spinner while the key is read, not while waiting for the person.
  return <p role="status" className={cn('flex items-center gap-2 text-base', check?.error ? 'text-destructive' : 'text-muted-foreground')}>
    {check?.reading && !check.error && <Spinner/>}
    <span key={text} className={fade}>{text}</span>
  </p>;
}
