import { BookOpen, Briefcase, Camera, Folder, Gamepad2, Globe, Grid2x2, Heart, House, Leaf, Mail, Music, Palette, Star, Terminal, type LucideIcon } from 'lucide-react';

// Stable keys saved in preferences; the backend accepts the same choices.
export const iconChoices = [
  {id: 'terminal', name: 'Fenêtre', icon: Terminal},
  {id: 'globe', name: 'Globe', icon: Globe},
  {id: 'grid-2x2', name: 'Carreaux', icon: Grid2x2},
  {id: 'briefcase', name: 'Travail', icon: Briefcase},
  {id: 'house', name: 'Maison', icon: House},
  {id: 'folder', name: 'Dossier', icon: Folder},
  {id: 'book-open', name: 'Livre', icon: BookOpen},
  {id: 'mail', name: 'Courrier', icon: Mail},
  {id: 'camera', name: 'Appareil photo', icon: Camera},
  {id: 'music', name: 'Musique', icon: Music},
  {id: 'palette', name: 'Palette', icon: Palette},
  {id: 'heart', name: 'Cœur', icon: Heart},
  {id: 'leaf', name: 'Feuille', icon: Leaf},
  {id: 'star', name: 'Étoile', icon: Star},
  {id: 'gamepad-2', name: 'Manette', icon: Gamepad2},
];

const defaults: Record<string, string> = {debian: 'terminal', ubuntu: 'terminal', windows: 'grid-2x2', internet: 'globe'};

export const defaultEnvironmentIcon = (id: string) => defaults[id] ?? 'terminal';

// The icon of an islet its policy and its person leave alone, by the system
// of its image (ARCHITECTURE.md 8.5): the image itself carries none.
export const systemIcon = (system: string) => system === 'windows' ? 'grid-2x2' : 'terminal';

export const environmentIcon = (id: string, icon?: string) =>
  iconChoices.find(choice => choice.id === icon)?.icon
  ?? iconChoices.find(choice => choice.id === defaultEnvironmentIcon(id))?.icon
  ?? Terminal;

// One icon per environment, shared by the pages, the bar and every choice.
export const environmentIcons: Record<string, LucideIcon> = Object.fromEntries(
  Object.keys(defaults).map(id => [id, environmentIcon(id)]),
);
