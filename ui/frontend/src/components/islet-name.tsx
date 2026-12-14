import { useEffect, useState } from 'react';
import { Pencil } from 'lucide-react';
import { api, type EnvironmentStatus, type State } from '@/bridge';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';

// The name of an islet as the title of its page, renamed in place as an
// archipelago is (GroupName): its pencil after it under the pointer or to
// the keyboard; renaming, a field where the title was, Enter or leaving it
// saves, Escape gives the name back. A name refused keeps what was typed,
// the reason under it. Only an islet added, whose name the policy does not
// give. The pencil stays grey: its own colour keeps it from that of the
// islet, which styles.css gives the icons of ghost buttons on its page.
export function IsletName({environment, state, busy}: {environment: EnvironmentStatus; state: State; busy: boolean}) {
  const name = environment.name;
  const [draft, setDraft] = useState(name);
  const [editing, setEditing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState('');
  useEffect(() => { if (!editing) setDraft(name); }, [name, editing]);
  const title = <h1 className="osixia-atoll-page-title text-3xl font-semibold tracking-tight wrap-anywhere">{name}</h1>;
  if (!environment.imported || state.isletPolicies?.[environment.id]?.nameImposed) return title;
  if (!editing) return <span className="group/islet-name flex min-w-0 items-center gap-1">
    {title}
    <Hint label="Renommer">
      <Button variant="ghost" size="icon-sm" aria-label={`Renommer ${name}`} disabled={busy}
        className="text-muted-foreground opacity-0 transition-opacity group-hover/islet-name:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100"
        onClick={() => { setFailure(''); setDraft(name); setEditing(true); }}><Pencil className="text-muted-foreground"/></Button>
    </Hint>
  </span>;
  const done = async (save: boolean) => {
    const next = draft.trim();
    if (!save || !next || next === name) { setEditing(false); setFailure(''); setDraft(name); return; }
    setSaving(true);
    try {
      await api().RenameIslet(environment.id, next);
      setEditing(false); setFailure('');
    } catch (cause) {
      setFailure(cause instanceof Error ? cause.message : String(cause));
    } finally { setSaving(false); }
  };
  return <div className="grid min-w-0 gap-1">
    <Input autoFocus onFocus={e => e.currentTarget.select()} aria-label={`Nom de ${name}`} aria-invalid={!!failure || undefined}
      value={draft} maxLength={32} disabled={busy || saving}
      className="-ml-2 h-11 max-w-md px-2 text-3xl font-semibold tracking-tight md:text-3xl"
      onChange={e => { setDraft(e.target.value); setFailure(''); }} onBlur={() => { if (!failure) void done(true); }}
      onKeyDown={e => { if (e.key === 'Enter') void done(true); if (e.key === 'Escape') { e.preventDefault(); void done(false); } }}/>
    {failure && <p role="alert" className="text-sm text-destructive">{failure}</p>}
  </div>;
}
