import { ChevronsLeftRight, Copy } from 'lucide-react';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { cn, segment } from '@/lib/utils';
import { Hint } from '@/components/hint';

// Keep the current choice selected: Radix sends an empty value when the
// selected item is pressed again. Only a different, available mode applies.
export function DisplayModeChoice({mirror, disabled, canMirror, mirrorHint, onChange}: {mirror: boolean; disabled: boolean; canMirror: boolean; mirrorHint?: string; onChange: (mirror: boolean) => void}) {
  const selected = mirror ? 'mirror' : 'extend';
  const sameImage = <ToggleGroupItem value="mirror" disabled={!canMirror} className={cn(segment, mirrorHint && 'rounded-r-none!')}><Copy className={cn(mirror && 'text-primary')} aria-hidden="true"/>Dupliqué</ToggleGroupItem>;
  return <ToggleGroup type="single" variant="outline" value={selected} disabled={disabled}
    aria-label="Affichage des écrans" className="grid w-full auto-cols-fr grid-flow-col" onValueChange={value => {
      if (value && value !== selected) onChange(value === 'mirror');
    }}>
    {mirrorHint ? <Hint label={mirrorHint}><span tabIndex={0} className="flex">{sameImage}</span></Hint> : sameImage}
    <ToggleGroupItem value="extend" className={segment}><ChevronsLeftRight className={cn(!mirror && 'text-primary')} aria-hidden="true"/>Étendu</ToggleGroupItem>
  </ToggleGroup>;
}
