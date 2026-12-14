import type { EnvironmentOperation, EnvironmentStatus, GroupRelease, ScreenMark, State } from '@/bridge';

// Whether an environment is open, its work kept: running, paused or in
// standby.
export const isOpen = (e: EnvironmentStatus) => e.state === 'running' || e.state === 'paused' || e.state === 'saved';

// The operations under way, as the interface says them.
export const operationTitles: Record<Exclude<EnvironmentOperation, ''>, string> = {
  opening: 'Ouverture…', closing: 'Fermeture…', releasing: 'Mise en pause…',
  saving: 'Sauvegarde…', restoring: 'Restauration…', 'deleting-backup': 'Suppression d’une sauvegarde…', removing: 'Retrait…', resetting: 'Réinitialisation…', updating: 'Mise à jour…', copying: 'Copie…',
};

// An environment under an operation, if any.
export const underWay = (state: State) => state.environments.find(e => e.operation);

// The environment under an operation that holds the controls of id: id
// itself, or one of another group, which could release it or be released by
// it. Operations within one group run at once.
export const holding = (state: State, id: string) =>
  state.environments.find(o => o.operation && (o.id === id || !canCohabit(state, o.id, id)));

// The operation under way, in a sentence: that which holds id, else any.
export function underWayText(state: State, id?: string): string {
  const e = id ? holding(state, id) : underWay(state);
  if (!e?.operation) return '';
  return `${e.name} est en cours ${{opening: 'd’ouverture', closing: 'de fermeture', releasing: 'de mise en pause', saving: 'de sauvegarde', restoring: 'de restauration', 'deleting-backup': 'de suppression d’une sauvegarde', removing: 'de retrait', resetting: 'de réinitialisation', updating: 'de mise à jour', copying: 'de copie'}[e.operation]}…`;
}

// The archipelago of an environment, by identifier: "1" unless chosen
// otherwise.
export const groupOf = (state: State, id: string) => state.environmentGroups[id] ?? '1';

// Orders archipelagos: those of the person by their number, then those of
// the policy by their key.
export function compareGroups(a: string, b: string) {
  const pa = /^\d+$/.test(a), pb = /^\d+$/.test(b);
  if (pa && pb) return Number(a) - Number(b);
  if (pa !== pb) return pa ? -1 : 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

// The name of a group.
export const groupName = (state: State, group: string) => state.groupNames[group] ?? `Archipel ${group}`;

// What happens to the environments in memory of a group when one of another
// group starts: standby unless chosen otherwise.
export const releaseOf = (state: State, group: string): GroupRelease => state.groupReleases[group] ?? 'standby';

// What an already open group does when another group opens.
export const releases = ['none', 'standby', 'stop'] as const;

// Preserve the outgoing group's choice. None only cohabits with None;
// otherwise use the incoming group's standby/stop choice.
export function separationFor(state: State, first: string, second: string): GroupRelease {
  if (groupOf(state, first) === groupOf(state, second)) return 'none';
  const outgoing = releaseOf(state, groupOf(state, first));
  return outgoing === 'none' ? releaseOf(state, groupOf(state, second)) : outgoing;
}

export const canCohabit = (state: State, first: string, second: string) => separationFor(state, first, second) === 'none';

// The environments in memory, running or paused, of another group than id:
// choosing id releases them first, using their choice or the incoming one
// when theirs is None, which the interface
// tells before.
export function releasedBy(state: State, id: string): EnvironmentStatus[] {
  return state.environments.filter(e => e.id !== id && !canCohabit(state, e.id, id) && (e.state === 'running' || e.state === 'paused'));
}

// Words in a sentence: « Debian », « Debian et Ubuntu », « A, B et C ».
export function listWords(words: string[]): string {
  return words.length > 1 ? `${words.slice(0, -1).join(', ')} et ${words[words.length - 1]}` : words.join('');
}

// Names in a sentence.
export const listNames = (list: EnvironmentStatus[]) => listWords(list.map(e => e.name));

// Whether an environment is on the screen of the interface.
export const onThisScreen = (state: State, e: EnvironmentStatus) => e.shown && (state.environmentScreens[e.id] ?? []).includes(state.output);

// A screen by its place, the screens numbered from left to right: « l’écran
// de gauche », « du milieu », « de droite »; by its number beyond three.
export function screenName(state: State, s: ScreenMark): string {
  const places = state.screens.length === 2 ? ['de gauche', 'de droite'] : state.screens.length === 3 ? ['de gauche', 'du milieu', 'de droite'] : [];
  return `l’écran ${places[s.number - 1] ?? s.number}`;
}

// The destination of a screen action, without repeating hardware or environment names.
export function screenDescription(state: State, output = state.output): string {
  if (!output || output === state.output) return 'cet écran';
  const screen = state.screens.find(s => s.output === output);
  return screen ? screenName(state, screen) : 'cet écran';
}

// The screens of an environment other than one, that of the interface by
// default: « l’écran de droite », « l’écran du milieu et l’écran de droite »;
// empty without.
function otherScreens(state: State, e: EnvironmentStatus, except: string | string[] = state.output): string {
  const outputs = state.environmentScreens[e.id] ?? [];
  const left = typeof except === 'string' ? [except] : except;
  return listWords(state.screens.filter(s => !left.includes(s.output) && outputs.includes(s.output))
    .sort((a, b) => a.number - b.number).map(s => screenName(state, s)));
}

// The full pages name each screen; compact views keep their local reference.
// On every screen, with several of them, it says so rather than list them.
export function screensText(state: State, e: EnvironmentStatus, namedScreens = false): string {
  const shownOn = state.environmentScreens[e.id] ?? [];
  if (state.screens.length > 1 && state.screens.every(s => shownOn.includes(s.output))) return 'Ouvert sur tous les écrans';
  const numbers = otherScreens(state, e, namedScreens ? [] : state.output);
  if (namedScreens) {
    if (numbers && state.screens.length === 1) return 'Ouvert';
  } else if (onThisScreen(state, e)) {
    return numbers ? `Ouvert sur cet écran et ${numbers}` : 'Ouvert';
  }
  return numbers ? `Ouvert sur ${numbers}` : 'Ouvert sur vos écrans';
}

// Whether an environment may extend to one more screen: by default, unless
// its VM has a single one, several screens are not allowed for it, or it
// shows on as many screens as its VM has already.
export function canExtend(state: State, e: EnvironmentStatus): boolean {
  const max = state.environmentMaxScreens[e.id] ?? 0;
  return max !== 1 && state.environmentMultiScreen[e.id] !== false && (!max || (state.environmentScreens[e.id] ?? []).length < max);
}

// What choosing an environment for the screen of the interface does, in a
// word for its button: shown elsewhere, it extends to this screen or moves
// there; else it shows there.
export const hereAction = (state: State, e: EnvironmentStatus) =>
  e.shown ? (canExtend(state, e) ? 'Étendre ici' : 'Déplacer ici') : 'Ouvrir';

export function openDescription(e: EnvironmentStatus, state: State, output = state.output): string {
  const verb = !e.shown ? 'Ouvrir sur' : canExtend(state, e) ? 'Étendre à' : 'Déplacer sur';
  return `${verb} ${screenDescription(state, output)}`;
}

// Where an islet is, in a sentence, the same everywhere: on its home card,
// under the title of its page (IsletWhere) and in the selector of the
// screen: under an operation, its screens, in the background with its work
// kept, or closed.
export function placeText(state: State, e: EnvironmentStatus, namedScreens = false): string {
  if (e.operation) return operationTitles[e.operation];
  if (e.stuck) return 'Ne s’est pas fermé';
  if (e.unplugged) return 'Son écran a été débranché';
  if (e.shown) return screensText(state, e, namedScreens);
  if (isOpen(e)) return e.state === 'running' ? 'Continue en arrière-plan' : 'En pause, votre travail est conservé';
  if (e.state === 'absent') {
    // An islet added here whose disk this computer no longer has: removing it
    // is all that is left to do.
    return e.imported ? 'Introuvable sur cet ordinateur : retirez-le, puis ajoutez-le de nouveau' : 'Pas encore installé : contactez votre support';
  }
  return e.state === 'off' ? 'Fermé' : 'État inconnu';
}

// What becomes of the environment on the screen of the interface when
// another is chosen there, in a sentence: it stays on its other screens,
// pauses, or keeps running if set to.
export function leaveText(state: State, e: EnvironmentStatus): string {
  const others = otherScreens(state, e);
  if (others) return `${e.name} restera sur ${others} si vous choisissez un autre îlot.`;
  if (releaseOf(state, groupOf(state, e.id)) === 'none') return `${e.name} libérera cet écran si vous choisissez un autre îlot.`;
  if (state.environmentBackground[e.id]) return `${e.name} continuera en arrière-plan si vous choisissez un autre îlot.`;
  return `${e.name} sera mis en pause si vous choisissez un autre îlot.`;
}

// The environments whose unsaved work choosing id loses: those released by
// it when their effective choice is stop. Only they ask for confirmation; a pause or a standby
// keeps the work.
export function lostBy(state: State, id: string): EnvironmentStatus[] {
  return releasedBy(state, id).filter(e => separationFor(state, e.id, id) === 'stop');
}

// A text about what happens to some environments, with what happens to them.
export interface ReleaseText { release: GroupRelease; text: string }

// What choosing id does to the others, in short and in plain words: those
// paused or in standby go to the background, « Met Debian en arrière-plan »,
// the others
// closed, « Ferme Ubuntu ».
export function releaseHints(state: State, id: string): ReleaseText[] {
  const lost = lostBy(state, id);
  const kept = releasedBy(state, id).filter(e => !lost.includes(e));
  return [
    ...kept.length ? [{release: 'standby' as const, text: `Met ${listNames(kept)} en pause`}] : [],
    ...lost.length ? [{release: 'stop' as const, text: `Ferme ${listNames(lost)}`}] : [],
  ];
}

// The environments shown on a screen, but id.
export const occupants = (state: State, output: string | string[], id: string) =>
  state.environments.filter(o => o.id !== id && o.shown && (state.environmentScreens[o.id] ?? []).some(s => typeof output === 'string' ? s === output : output.includes(s)));

// What showing id on output does to an environment there (ARCHITECTURE.md
// 10.7): it keeps its other screens, or on its last one goes to the
// background, paused or running as it is set; of another group
// in memory, its group says. lost when its unsaved work would be lost.
function displacedFate(state: State, id: string, e: EnvironmentStatus, output: string | string[]): {text: string; lost: boolean} {
  if (releasedBy(state, id).includes(e)) {
    const lost = lostBy(state, id).includes(e);
    return {text: lost ? `${e.name} sera fermé : enregistrez d’abord votre travail` : `${e.name} est mis en pause, vous pourrez y revenir`, lost};
  }
  const others = otherScreens(state, e, output);
  if (others) return {text: `${e.name} reste sur ${others}`, lost: false};
  if (groupOf(state, e.id) !== groupOf(state, id) && canCohabit(state, e.id, id)) {
    return {text: `${e.name} continue en arrière-plan`, lost: false};
  }
  if (state.environmentBackground[e.id]) return {text: `${e.name} continue en arrière-plan`, lost: false};
  return {text: `${e.name} est mis en pause, vous pourrez y revenir`, lost: false};
}

// Everything showing id on output does to the others, in sentences, before
// it is done: those there, then the others of other groups in memory. lost
// when unsaved work would be lost.
export function screenSentences(state: State, id: string, output: string | string[]): {texts: string[]; lost: boolean} {
  const there = occupants(state, output, id);
  const fates = there.map(e => displacedFate(state, id, e, output));
  const closed = lostBy(state, id).filter(e => !there.includes(e));
  const kept = releasedBy(state, id).filter(e => !there.includes(e) && !closed.includes(e));
  const closing = [...there.filter((_, index) => fates[index].lost), ...closed];
  const texts: string[] = [];
  if (closing.length) {
    texts.push(`${listNames(closing)} ${closing.length > 1 ? 'seront fermés' : 'sera fermé'}.`);
    texts.push('Enregistrez votre travail avant de continuer. Ce qui n’est pas enregistré sera perdu.');
  }
  texts.push(...fates.filter(f => !f.lost).map(f => `${f.text}.`));
  if (kept.length) texts.push(`${listNames(kept)} ${kept.length > 1 ? 'sont mis' : 'est mis'} en pause, vous pourrez y revenir.`);
  return {texts, lost: closing.length > 0};
}

// The same on the screen of the interface.
export const hereSentences = (state: State, id: string) => screenSentences(state, id, state.output);

// The group in memory, that of an environment running or paused; empty
// when none is.
export function liveGroup(state: State): string {
  const active = state.environments.find(e => e.state === 'running' || e.state === 'paused');
  return active ? groupOf(state, active.id) : '';
}

// The screens « Ouvrir sur tous les écrans » gives an environment: this one
// first, which takes its bar, then the others from left to right, as many
// as its VM shows. osixia-atoll-ui chooses them again itself (useEnvironmentEverywhere).
export function allScreens(state: State, e: EnvironmentStatus): string[] {
  const max = state.environmentMultiScreen[e.id] === false ? 1 : state.environmentMaxScreens[e.id] ?? 0;
  const order = [...state.screens].sort((a, b) => a.number - b.number).map(s => s.output);
  const outputs = state.output && order.includes(state.output) ? [state.output, ...order.filter(o => o !== state.output)] : order;
  return max > 0 ? outputs.slice(0, max) : outputs;
}

// Its words in the menu of a line: open on them, or extend to them when shown;
// none when there is a single screen, or it is already on all of them.
export function everywhereAction(state: State, e: EnvironmentStatus): string {
  const outputs = allScreens(state, e);
  const now = state.environmentScreens[e.id] ?? [];
  if (outputs.length < 2 || e.shown && outputs.every(o => now.includes(o)) && now.length === outputs.length) return '';
  const what = outputs.length < state.screens.length ? `${outputs.length} écrans` : 'tous les écrans';
  return e.shown ? `Étendre à ${what}` : `Ouvrir sur ${what}`;
}
