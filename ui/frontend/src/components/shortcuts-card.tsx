import { Volume2, type LucideIcon } from 'lucide-react';
import { Keys } from '@/components/atoll-keys';
import { GradientDisc } from '@/components/icon-card';
import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';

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
  ['Ouvrir ou replier le menu', [['Alt', 'M']]],
  ['Allumer ou éteindre le lecteur d’écran', [['Alt', 'S']]],
];
const reader: Shortcut[] = [
  ['Arrêter la lecture', [['Ctrl']]],
  ['Tout lire depuis ici', [['Insert', '↓']]],
  ['Relire l’élément sélectionné', [['Insert', '↑']]],
  ['Aller au titre suivant ou précédent', [['H'], ['Maj', 'H']]],
  ['Dire l’heure et la date', [['Insert', 'F12']]],
  ['Dire la batterie et la connexion', [['Insert', 'Maj', 'B']]],
  ['Dire où l’on est', [['Insert', 'T']]],
];

// One row per shortcut: what it does, its keys on the right.
function Shortcuts({icon, title, keys}: {icon: LucideIcon; title: string; keys: Shortcut[]}) {
  return <section aria-label={title} className="grid content-start gap-2.5">
    <h2 className="flex items-center gap-3 px-1 text-lg font-semibold tracking-tight"><GradientDisc icon={icon}/>{title}</h2>
    <SettingsGroup className="rounded-3xl">
      {keys.map(([what, choices]) => <SettingsRow key={what} title={<span className="text-base">{what}</span>}>
        <span className="flex items-center gap-2 text-sm text-muted-foreground">
          {choices.map((k, i) => <span key={k.join()} className="contents">{i > 0 && <span>ou</span>}<Keys keys={k} size="large"/></span>)}
        </span>
      </SettingsRow>)}
    </SettingsGroup>
  </section>;
}

// The page « Raccourcis »: the one that works everywhere first, then those
// of Osixia Atoll, and on the right those of the screen reader.
export function ShortcutsPage() {
  return <div className="grid items-start gap-6 lg:grid-cols-2">
    <div className="grid gap-6">
      <section aria-label="Partout" className="grid justify-items-center gap-4 rounded-3xl bg-foreground/[0.045] p-5 text-center">
        <Keys keys={everywhere} size="huge"/>
        <div>
          <p className="text-xl font-semibold tracking-tight">Ouvrir ou fermer Osixia Atoll</p>
          <p className="text-sm text-muted-foreground">Partout, même dans un îlot</p>
        </div>
      </section>
      <Shortcuts icon={OsixiaAtollLogo} title="Dans Osixia Atoll" keys={inAtoll}/>
    </div>
    <Shortcuts icon={Volume2} title="Lecteur d’écran" keys={reader}/>
  </div>;
}
