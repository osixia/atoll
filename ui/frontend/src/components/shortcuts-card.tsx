import { Volume2, type LucideIcon } from 'lucide-react';
import { Keys } from '@/components/atoll-keys';
import { GradientIcon } from '@/components/icon-card';
import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';
import { pageIcons } from '@/components/page-icons';
import { tileClass } from '@/components/page-tile';
import { SettingsRow, SettingsSection } from '@/components/settings-group';
import { cn } from '@/lib/utils';

// Every key of Osixia Atoll, in one place (ARCHITECTURE.md 10.6, 10.8), by
// where it works: Windows and Escape everywhere, kept by the compositor; the
// others read by the page of Osixia Atoll only, an islet keeping its own.
// The commands of the reader are always shown, for whoever sets the computer
// for someone else.
type Shortcut = [string, string[][]];
const everywhere = ['⊞ Windows', 'Échap'];
const inAtoll: Shortcut[] = [
  ['Revenir à Afficher', [['Alt', '1']]],
  ['Centre de contrôle', [['Alt', '2']]],
  ['Osixia Atoll en grand', [['Alt', '3']]],
];
const reader: Shortcut[] = [
  ['Allumer ou éteindre le lecteur d’écran', [['Alt', 'S']]],
  ['Arrêter la lecture', [['Ctrl']]],
  ['Tout lire depuis ici', [['Insert', '↓']]],
  ['Relire l’élément sélectionné', [['Insert', '↑']]],
  ['Aller au titre suivant ou précédent', [['H'], ['Maj', 'H']]],
  ['Dire l’heure et la date', [['Insert', 'F12']]],
  ['Dire la batterie et la connexion', [['Insert', 'Maj', 'B']]],
  ['Dire où l’on est', [['Insert', 'T']]],
];

// One row per shortcut: what it does, its keys on the right.
function Shortcuts({icon: Icon, title, keys}: {icon: LucideIcon; title: string; keys: Shortcut[]}) {
  return <SettingsSection icon={<Icon/>} title={title}>
    {keys.map(([what, choices]) => <SettingsRow key={what} title={what}>
      <span className="flex items-center gap-2 text-sm text-muted-foreground">
        {choices.map((k, i) => <span key={k.join()} className="contents">{i > 0 && <span>ou</span>}<Keys keys={k} size="large"/></span>)}
      </span>
    </SettingsRow>)}
  </SettingsSection>;
}

// The page « Raccourcis »: the one that works everywhere first, as a tile
// over the whole width, then those of Osixia Atoll, and on the right those of
// the screen reader.
export function ShortcutsPage() {
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2">
    <section aria-label="Partout" className={cn('relative isolate flex min-h-39 flex-col overflow-hidden lg:col-span-2', tileClass)}>
      <span aria-hidden="true" className="pointer-events-none absolute -right-3 -bottom-4 -z-10 opacity-45"><GradientIcon icon={pageIcons.shortcuts!} className="size-28"/></span>
      <p className="text-lg font-semibold tracking-tight">Ouvrir ou fermer Osixia Atoll</p>
      <p className="mt-1 text-sm text-muted-foreground">Partout, même dans un îlot</p>
      <div className="mt-auto flex pt-4"><Keys keys={everywhere} size="huge"/></div>
    </section>
    <Shortcuts icon={OsixiaAtollLogo} title="Dans Osixia Atoll" keys={inAtoll}/>
    <Shortcuts icon={Volume2} title="Lecteur d’écran" keys={reader}/>
  </div>;
}
