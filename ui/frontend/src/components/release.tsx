import { Pause, Play, Power, type LucideIcon } from 'lucide-react';
import type { GroupRelease } from '@/bridge';
import type { ReleaseText } from '@/lib/environments';
import { cn } from '@/lib/utils';

// What happens to a group when one of another group starts, at a glance: an
// icon each, inheriting the theme's text colour. Standby and pause resume at
// once; a stop loses the unsaved work.
export const releaseIcons: Record<GroupRelease, LucideIcon> = {standby: Pause, pause: Pause, stop: Power, none: Play};

export function ReleaseIcon({release, className}: {release: GroupRelease; className?: string}) {
  const Icon = releaseIcons[release];
  return <Icon className={cn('shrink-0', className)}/>;
}

// Texts about what happens to the environments of other groups, each with
// its icon.
export function ReleaseTexts({texts, className}: {texts: ReleaseText[]; className?: string}) {
  return <>{texts.map(({release, text}) => <p key={text} className={cn('flex items-start gap-1.5', className)}>
    <ReleaseIcon release={release} className="mt-0.5 size-3.5"/>{text}
  </p>)}</>;
}
