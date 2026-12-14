import { Volume, Volume1, Volume2, VolumeX, type LucideIcon } from 'lucide-react';

// Lucide icon matching an output level.
export function volumeIcon(volume: number, muted: boolean): LucideIcon {
  if (muted) return VolumeX;
  if (volume === 0) return Volume;
  return volume <= 50 ? Volume1 : Volume2;
}
