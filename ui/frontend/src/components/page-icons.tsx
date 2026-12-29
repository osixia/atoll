import { Activity, BriefcaseBusiness, Cable, CircleUser, Keyboard, LifeBuoy, MessagesSquare, Monitor, Network, PackageCheck, UserCog, Zap, type LucideIcon } from 'lucide-react';
import { SettingsGear, SettingsSliders, ShortcutKeys } from '@/components/settings-icon';
import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';
import type { Panel } from '@/bridge';
import { environmentIcons } from '@/lib/environment-icons';

// The icon of each page, beside its title and on its card; the sound one
// follows the volume (volumeIcon).
export const pageIcons: Partial<Record<Panel, LucideIcon>> = {
  ...environmentIcons,
  home: OsixiaAtollLogo, settings: SettingsGear,
  network: Network, screen: Monitor,
  devices: Cable, sharing: SettingsSliders, input: Keyboard,
  energy: Zap, protection: SettingsSliders, space: CircleUser, updates: PackageCheck,
  organization: UserCog, computer: UserCog, persons: UserCog, administration: UserCog,
  about: LifeBuoy, details: Activity, questions: MessagesSquare, shortcuts: ShortcutKeys, exchanges: BriefcaseBusiness,
};
