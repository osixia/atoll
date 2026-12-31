import { isIsletBackupsPanel, isletOfBackups, isIsletResourcesPanel, isletOfResources, isIsletSettingsPanel, isletOfSettings, type Panel } from './bridge';

// An islet added from a file has its own name, which the page passes on.
export const titles: Record<string, string> = {
  home: 'Mes îlots', settings: 'Cet ordinateur', sound: 'Son',
  sharing: 'Paramètres avancés', network: 'Réseau', energy: 'Énergie', screen: 'Écran', devices: 'Périphériques', input: 'Clavier et souris', protection: 'Paramètres avancés', space: 'Mon espace', updates: 'Mises à jour', organization: 'Paramètres avancés', computer: 'Paramètres avancés', persons: 'Paramètres avancés', transfer: 'Paramètres avancés', administration: 'Paramètres avancés',
  debian: 'Debian', ubuntu: 'Ubuntu', windows: 'Windows', internet: 'Internet', about: 'À propos', details: 'Détails', questions: 'Questions fréquentes', shortcuts: 'Raccourcis', exchanges: 'Votre organisation',
};

// The tabs of the advanced settings, each its own panel, one page.
export const advancedPanels: Panel[] = ['protection', 'sharing'];

// The tabs of the administration, in the same page, while the administrator
// mode is open.
export const administrationPanels: Panel[] = ['persons', 'computer', 'organization', 'transfer', 'administration'];

// The pages the page « Cet ordinateur » gathers.
const settings: Panel[] = ['space', 'updates', 'sound', 'network', 'screen', 'devices', 'input', 'energy', 'sharing', 'protection', 'organization', 'computer', 'persons', 'transfer', 'administration'];

// The pages « À propos » opens.
const about: Panel[] = ['details', 'questions', 'shortcuts', 'exchanges'];

// The three tabs of the full interface, each the first page of its own: the
// islets, this computer, « À propos ».
export type Tab = 'home' | 'settings' | 'about';
export const tabs: Tab[] = ['home', 'settings', 'about'];

// The tab a page belongs to: an islet and its settings under the islets, the
// settings of the computer, its updates and its administration under « Cet
// ordinateur », the pages of « À propos » under it.
export function tabOf(panel: Panel): Tab {
  if (panel === 'about' || about.includes(panel)) return 'about';
  return panel === 'settings' || settings.includes(panel) ? 'settings' : 'home';
}

// The way back from a page to its tab: the islets, then the islet; this
// computer, then the page. A tab itself has none.
export function trail(panel: Panel): Panel[] {
  if (isIsletResourcesPanel(panel)) return ['home', isletOfResources(panel), panel];
  if (isIsletBackupsPanel(panel)) return ['home', isletOfBackups(panel), panel];
  if (isIsletSettingsPanel(panel)) return ['home', isletOfSettings(panel), panel];
  const tab = tabOf(panel);
  return panel === tab ? [panel] : [tab, panel];
}

// The title of a page; the settings of the computer are « Cet ordinateur »,
// not the name given to it.
export function pageTitle(panel: string): string | undefined {
  if (isIsletResourcesPanel(panel)) return 'Ressources';
  if (isIsletBackupsPanel(panel)) return 'Sauvegardes';
  if (isIsletSettingsPanel(panel)) return 'Autorisations';
  return titles[panel];
}

// Opens the home page at an archipelago, once drawn: from its name on
// the page of an islet and in the menu.
export function showArchipelago(navigate: (panel: Panel) => void, group: string) {
  navigate('home');
  requestAnimationFrame(() => requestAnimationFrame(() => document.getElementById(`archipelago-${group}`)?.scrollIntoView({behavior: 'smooth', block: 'start'})));
}
