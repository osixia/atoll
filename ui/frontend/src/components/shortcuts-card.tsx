import { SettingsGroup, SettingsLabel, SettingsRow } from '@/components/settings-group';
import { Keys } from '@/components/atoll-keys';

// Every key of Osixia Atoll, in one place (ARCHITECTURE.md 10.6, 10.8), by
// where it works: Windows and Escape everywhere, kept by the compositor; the
// others read by the page of Osixia Atoll only, an islet keeping its own.
type Shortcut = [string, string[][]];
// A group, its cards: the menu and the screen reader each in a card of its
// own, apart from the windows; the commands of the reader, always shown,
// for whoever sets the computer for someone else.
const groups: {title: string; cards: Shortcut[][]}[] = [
  {title: 'Partout', cards: [[['Ouvrir ou fermer Osixia Atoll', [['⊞ Windows', 'Échap']]]]]},
  {title: 'Dans Osixia Atoll', cards: [[
    ['Revenir à Afficher', [['Alt', '1']]],
    ['Centre de contrôle', [['Alt', '2']]],
    ['Osixia Atoll en grand', [['Alt', '3']]],
  ], [['Ouvrir ou replier le menu', [['Alt', 'M']]]],
  [['Allumer ou éteindre le lecteur d’écran', [['Alt', 'S']]]]]},
  {title: 'Lecteur d’écran', cards: [[
    ['Arrêter la lecture', [['Ctrl']]],
    ['Tout lire depuis ici', [['Insert', '↓']]],
    ['Relire l’élément sélectionné', [['Insert', '↑']]],
    ['Aller au titre suivant ou précédent', [['H'], ['Maj', 'H']]],
    ['Dire l’heure et la date', [['Insert', 'F12']]],
    ['Dire la batterie et la connexion', [['Insert', 'Maj', 'B']]],
    ['Dire où l’on est', [['Insert', 'T']]],
  ]]},
];

// One row per shortcut: what it does, its keys on the right.
function ShortcutRows({keys}: {keys: Shortcut[]}) {
  return keys.map(([what, choices]) => <SettingsRow key={what} title={what}>
    <span className="flex items-center gap-1.5 text-sm text-muted-foreground">
      {choices.map((k, i) => <span key={k.join()} className="contents">{i > 0 && <span>ou</span>}<Keys keys={k}/></span>)}
    </span>
  </SettingsRow>);
}

// The page « Raccourcis »: those of Osixia Atoll on the left, those of the
// screen reader on the right.
export function ShortcutsPage() {
  const column = (shown: typeof groups) => <div className="grid content-start gap-5">{shown.map(g => <section key={g.title} aria-label={g.title} className="grid gap-2">
    <SettingsLabel>{g.title}</SettingsLabel>
    {g.cards.map(card => <SettingsGroup key={card[0][0]}><ShortcutRows keys={card}/></SettingsGroup>)}
  </section>)}</div>;
  return <div className="grid items-start gap-x-6 gap-y-8 lg:grid-cols-2">{column(groups.slice(0, -1))}{column(groups.slice(-1))}</div>;
}
