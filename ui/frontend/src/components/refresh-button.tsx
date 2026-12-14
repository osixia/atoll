import { RefreshCw } from 'lucide-react';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

// A new search of a list, the Wi-Fi networks or the Bluetooth devices,
// beside its title: its arrows turn while a search is under way, whoever
// started it, in place of a spinner and words beside it. The hint then says
// so; the button still starts a new one. large goes beside the title of a
// page, bigger than that of a list.
export function RefreshButton({searching, label, busyLabel, ariaLabel, disabled, large, onClick}: {
  searching: boolean; label: string; busyLabel: string; ariaLabel: string; disabled?: boolean; large?: boolean; onClick(): void;
}) {
  return <Hint label={searching ? busyLabel : label}>
    <Button variant="ghost" size={large ? 'icon-lg' : 'icon-sm'} aria-label={ariaLabel} aria-busy={searching} disabled={disabled} onClick={onClick}>
      <RefreshCw className={cn(large && 'size-5', searching && 'animate-spin')}/>
    </Button>
  </Hint>;
}
