import { Kbd, KbdGroup } from '@/components/ui/kbd';

// Keys pressed together, drawn as on the keyboard: « ⊞ Windows » with the
// logo kept for the eye only.
export function Keys({keys}: {keys: string[]}) {
  return <KbdGroup>{keys.map((key, i) => <span key={key} className="contents">
    {i > 0 && <span aria-hidden>+</span>}
    <Kbd>{key.startsWith('⊞ ') ? <><span aria-hidden>⊞</span>{key.slice(2)}</> : key}</Kbd>
  </span>)}</KbdGroup>;
}
