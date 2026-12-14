import { computeAccessibleDescription, computeAccessibleName, getRole, isDisabled } from 'dom-accessibility-api';
import { timeWords } from '@/lib/reader-status';

// The screen reader of Osixia Atoll (ARCHITECTURE.md 10.8): the page says
// what has the focus, its name, what it is and its state, as « Wi-Fi,
// interrupteur, activé », and again its state when it changes under the
// keyboard. The names come from the labels the page already gives
// (aria-label, labels, texts), by the rules of the W3C (dom-accessibility-
// api). The voice is that of the session (API.Speak). Never the content of a
// password field.

const roles: Record<string, string> = {
  button: 'bouton', switch: 'interrupteur', checkbox: 'case à cocher', radio: 'bouton radio', link: 'lien',
  textbox: 'champ de texte', searchbox: 'champ de recherche', combobox: 'liste déroulante', slider: 'curseur',
  spinbutton: 'champ numérique', tab: 'onglet', menuitem: 'élément de menu', menuitemcheckbox: 'élément de menu',
  menuitemradio: 'élément de menu', option: 'option', dialog: 'fenêtre', alertdialog: 'fenêtre', treeitem: 'élément',
};

// The roles whose place in their group is said: « 2 sur 3 ».
const counted = new Set(['tab', 'radio', 'option', 'menuitemradio']);

function attribute(el: Element, name: string) { return el.getAttribute(name); }

// What the element is, in words: its role, or the level of a heading.
function roleWords(el: Element, role: string | null): string {
  if (role === 'heading') {
    const level = attribute(el, 'aria-level') ?? /^h([1-6])$/i.exec(el.tagName)?.[1];
    return level ? `titre de niveau ${level}` : 'titre';
  }
  if (role === 'button' && attribute(el, 'aria-pressed') !== null) return 'bouton bascule';
  return role ? roles[role] ?? '' : '';
}

// A password, shown or not (PasswordInput marks it data-secret): its text is
// never said.
function isPassword(el: Element) {
  return el instanceof HTMLInputElement && (el.type === 'password' || el.hasAttribute('data-secret'));
}

// The state of the element, in words: what a sighted person sees of it.
export function stateWords(el: Element): string[] {
  const role = getRole(el);
  const words: string[] = [];
  const checked = attribute(el, 'aria-checked') ?? (el instanceof HTMLInputElement && (el.type === 'checkbox' || el.type === 'radio') ? String(el.checked) : null);
  if (checked !== null && role !== 'radio' && role !== 'menuitemradio') {
    if (role === 'switch') words.push(checked === 'true' ? 'activé' : 'désactivé');
    else words.push(checked === 'true' ? 'coché' : checked === 'mixed' ? 'partiellement coché' : 'non coché');
  }
  const pressed = attribute(el, 'aria-pressed');
  if (pressed !== null) words.push(pressed === 'mixed' ? 'partiellement activé' : pressed === 'true' ? 'activé' : 'désactivé');
  if ((role === 'radio' || role === 'menuitemradio') && checked === 'true') words.push('sélectionné');
  if (attribute(el, 'aria-selected') === 'true') words.push('sélectionné');
  const expanded = attribute(el, 'aria-expanded');
  if (expanded !== null) words.push(expanded === 'true' ? 'ouvert' : 'fermé');
  if (role === 'slider' || role === 'spinbutton' || role === 'progressbar') {
    const value = attribute(el, 'aria-valuetext') ?? attribute(el, 'aria-valuenow') ?? (el instanceof HTMLInputElement ? el.value : null);
    if (value) words.push(value);
  }
  if (role === 'combobox' && !(el instanceof HTMLInputElement)) {
    const shown = el.textContent?.trim();
    if (shown) words.push(shown);
  }
  if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
    if (isPassword(el)) words.push(el.value ? 'saisie masquée' : 'saisie masquée, vide');
    else if (role === 'textbox' || role === 'searchbox' || (role === 'combobox' && el instanceof HTMLInputElement)) words.push(el.value || 'vide');
  }
  if (isDisabled(el) || attribute(el, 'aria-disabled') === 'true') words.push('indisponible');
  if (counted.has(role ?? '')) {
    const group = el.closest('[role="tablist"], [role="radiogroup"], [role="listbox"], [role="menu"], [role="group"]') ?? el.parentElement;
    const same = group ? [...group.querySelectorAll(`[role="${role}"]`)] : [];
    const position = Number(attribute(el, 'aria-posinset')) || same.indexOf(el) + 1;
    const size = Number(attribute(el, 'aria-setsize')) || same.length;
    if (attribute(el.closest('[data-reader-position]') ?? el, 'data-reader-position') !== 'off' && position > 0 && size > 1) words.push(`${position} sur ${size}`);
  }
  return words;
}

// The whole sentence for an element that takes the focus.
export function describe(el: Element): string {
  const role = getRole(el);
  const name = computeAccessibleName(el).trim();
  const description = computeAccessibleDescription(el).trim();
  const parts = [name, roleWords(el, role), ...stateWords(el)];
  if (description && description !== name) parts.push(description);
  return parts.filter(Boolean).join(', ');
}

// The states that change under the keyboard, on the element with the focus.
const watched = ['aria-checked', 'aria-pressed', 'aria-expanded', 'aria-selected', 'aria-valuenow', 'aria-valuetext', 'aria-disabled', 'disabled'];

// The announcements: what appears by itself, without the focus, in the
// zones the page marks for it (role status, alert or log, aria-live): a
// wrong code, the seconds of a countdown, a change in progress, where a
// dragged element goes. An alert, or an assertive zone, interrupts; the
// rest waits its turn.
const liveSelector = '[role="status"], [role="alert"], [role="log"], [aria-live="polite"], [aria-live="assertive"]';

// The closest zone around node, itself included; aria-live="off" silences one.
function liveRegion(node: Node): Element | null {
  const el = node instanceof Element ? node : node.parentElement;
  const region = el?.closest(liveSelector) ?? null;
  return region && attribute(region, 'aria-live') !== 'off' ? region : null;
}

function isUrgent(el: Element) {
  const live = attribute(el, 'aria-live');
  return live === 'assertive' || (live === null && attribute(el, 'role') === 'alert');
}

// Whether the zone is said whole at each change, as status and alert are,
// or only what was added, as a log or a bare aria-live.
function isAtomic(el: Element) {
  const atomic = attribute(el, 'aria-atomic');
  if (atomic !== null) return atomic === 'true';
  const role = attribute(el, 'role');
  return role === 'status' || role === 'alert';
}

function isHidden(el: Element) {
  return !!el.closest('[aria-hidden="true"], [hidden], [inert]');
}

// The text a sighted person reads in node: its text alone, without what is
// hidden, nor the values of fields (a password never).
function textOf(node: Node): string {
  if (node.nodeType === Node.TEXT_NODE) return node.textContent ?? '';
  if (!(node instanceof Element) || attribute(node, 'aria-hidden') === 'true' || node.hasAttribute('hidden')) return '';
  if (/^(SCRIPT|STYLE|TEMPLATE|INPUT|TEXTAREA|SELECT)$/.test(node.tagName)) return '';
  const style = getComputedStyle(node);
  if (style.display === 'none' || style.visibility === 'hidden') return '';
  return [...node.childNodes].map(textOf).join('');
}

const clean = (text: string) => text.replace(/\s+/g, ' ').trim();

// What a new part of the page brings by itself: a message, as a sentence
// with its icon, not a page or a whole section, whose zones are part of
// what one reads by moving the focus.
const interactive = 'button, a[href], input, select, textarea, [tabindex], h1, h2, h3, h4, h5, h6, [role="heading"]';
function isMessage(el: Element) {
  return !el.matches(interactive) && !el.querySelector(interactive);
}

type Change = {whole: boolean; nodes: Node[]; urgent: boolean};

// The announcements of one batch of changes of the page, in their order.
function announcements(records: MutationRecord[]): {region: Element; text: string; urgent: boolean}[] {
  const changes = new Map<Element, Change>();
  const mark = (region: Element, node: Node | null, urgent: boolean) => {
    const change = changes.get(region) ?? {whole: !node || isAtomic(region), nodes: [], urgent: false};
    if (node) change.nodes.push(node);
    change.urgent ||= urgent || isUrgent(region);
    changes.set(region, change);
  };
  for (const record of records) {
    const around = liveRegion(record.target);
    if (record.type === 'characterData') {
      if (around) mark(around, record.target, false);
      continue;
    }
    for (const node of record.addedNodes) {
      const inner = node instanceof Element ? [...(node.matches(liveSelector) ? [node] : []), ...node.querySelectorAll(liveSelector)] : [];
      if (around) {
        mark(around, node, inner.some(isUrgent));
      } else if (node instanceof Element) {
        // A zone added with its text: said whole. Those of a new page or
        // section stay silent.
        if (inner[0] === node) mark(node, null, false);
        else if (isMessage(node)) for (const region of inner) if (!inner.some(other => other !== region && other.contains(region))) mark(region, null, false);
      }
    }
  }
  const said = [];
  for (const [region, change] of changes) {
    if (!region.isConnected || isHidden(region)) continue;
    const text = clean(change.whole ? textOf(region) : change.nodes.filter(node => node.isConnected).map(textOf).join(' '));
    if (text) said.push({region, text, urgent: change.urgent});
  }
  return said;
}

// The window around el, with its title: a dialog, an alert dialog that
// asks a question, or a compact view (a main with a name). A popover, also
// a dialog for the page but without a title, is not one.
const windows = '[role="dialog"], [role="alertdialog"], main';
function dialogOf(el: Element): Element | null {
  for (let at = el.closest(windows); at; at = at.parentElement?.closest(windows) ?? null) {
    if (computeAccessibleName(at).trim()) return at;
  }
  return null;
}

// Two sentences said one after the other, « Retirer Debian ?, fenêtre, …
// Annuler, bouton ».
function joinSentences(first: string, second: string) {
  if (!first || !second) return first || second;
  return /[.?!…]$/.test(first) ? `${first} ${second}` : `${first}. ${second}`;
}

// The part of the page the commands go through: the window the focus is in,
// else the whole page.
function scopeOf(doc: Document, el: Element | null): Element {
  return (el && dialogOf(el)) ?? doc.body;
}

function isShown(el: Element) {
  if (isHidden(el)) return false;
  const style = getComputedStyle(el);
  return style.display !== 'none' && style.visibility !== 'hidden';
}

// What is read as one piece, by its description (describe), never by its
// text: what takes the focus, and the titles.
const pieces = 'button, a[href], input, select, textarea, h1, h2, h3, h4, h5, h6, [role="heading"], [role="switch"], [role="checkbox"], [role="radio"], [role="tab"], [role="slider"], [role="progressbar"][tabindex="0"], [role="combobox"], [role="option"], [role="menuitem"], [role="menuitemradio"], [role="menuitemcheckbox"], [role="link"], [role="button"]';

// The voice keeps 16 sentences at most (speech.maxQueue), of 2 000
// characters: what is read is gathered into as many, the first short so
// that it starts at once.
const readSentences = 16;
const readLength = 400;

// The text of scope from from, itself included, in the order of the page:
// each piece described, the texts between them as they show.
export function readFrom(scope: Element, from: Element | null): string[] {
  const found: string[] = [];
  let text = '';
  const flush = () => { const t = clean(text); if (t) found.push(t); text = ''; };
  const walk = (node: Node) => {
    if (node.nodeType === Node.TEXT_NODE) { text += node.textContent ?? ''; return; }
    if (!(node instanceof Element) || !isShown(node)) return;
    if (/^(SCRIPT|STYLE|TEMPLATE)$/.test(node.tagName)) return;
    if (node.matches(pieces)) { flush(); const said = describe(node); if (said) found.push(said); return; }
    for (const child of node.childNodes) walk(child);
    // A paragraph, a block, ends a piece.
    if (getComputedStyle(node).display !== 'inline') flush();
  };
  // From the focus: it, then what follows it, up to the end of scope.
  let at: Node | null = from && scope.contains(from) && from !== scope ? from : null;
  if (!at) walk(scope);
  while (at && at !== scope) {
    walk(at);
    let next: Node | null = at;
    while (next && next !== scope && !next.nextSibling) next = next.parentNode;
    at = next && next !== scope ? next.nextSibling : null;
  }
  flush();
  // Gathered into the sentences the voice keeps.
  const sentences: string[] = [];
  for (const piece of found) {
    const lastOne = sentences.length - 1;
    const limit = lastOne === 0 ? readLength / 4 : readLength;
    if (lastOne >= 0 && (sentences[lastOne].length + piece.length < limit || sentences.length === readSentences)) sentences[lastOne] = joinSentences(sentences[lastOne], piece);
    else sentences.push(piece);
  }
  // Beyond, a too long paragraph is cut: the voice says 2 000 characters.
  return sentences.map(sentence => sentence.slice(0, 2000));
}

// The titles of scope that show, in the order of the page.
function headings(scope: Element) {
  return [...scope.querySelectorAll('h1, h2, h3, h4, h5, h6, [role="heading"]')].filter(isShown);
}

// Where one is: the window or the view around the focus, else the title of
// the page, as NVDA says the title of the window.
function whereWords(doc: Document, focus: Element | null) {
  const around = focus && dialogOf(focus);
  if (around) return describe(around);
  const title = [...doc.querySelectorAll('h1')].find(isShown);
  return title ? clean(title.textContent ?? '') || 'Osixia Atoll' : 'Osixia Atoll';
}

// Where a letter is typed or chosen: H goes there, not to the reader.
function isTyping(el: Element | null) {
  if (!el) return false;
  if (el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement || (el instanceof HTMLElement && el.isContentEditable)) return true;
  if (el instanceof HTMLInputElement) return !['button', 'checkbox', 'radio', 'range', 'submit', 'reset'].includes(el.type);
  // A menu or a list finds its entries by their first letter.
  if (el.closest('[role="menu"], [role="listbox"], [role="menubar"]')) return true;
  const role = getRole(el);
  return role === 'textbox' || role === 'searchbox' || role === 'combobox';
}

// How many times the keys of a window (data-reader-hint) are said: then
// they are known, and Insert and up says them again.
const hintTimes = 3;
function hintOf(win: Element, again: boolean): string {
  const hint = win.getAttribute('data-reader-hint');
  if (!hint) return '';
  if (again) return hint;
  const key = `osixia-atoll-reader-hint:${hint}`;
  try {
    const said = Number(localStorage.getItem(key)) || 0;
    if (said >= hintTimes) return '';
    localStorage.setItem(key, String(said + 1));
  } catch { /* nothing kept: said each time */ }
  return hint;
}

// The names of the signs, which the voice, made for sentences, does not say
// alone (Pocket TTS, internal/speech): in the words of the interface, as NVDA
// names them in French.
const signNames: Record<string, string> = {
  ',': 'virgule', '.': 'point', ';': 'point-virgule', ':': 'deux-points', '!': 'point d’exclamation', '?': 'point d’interrogation',
  '…': 'points de suspension', '\'': 'apostrophe', '’': 'apostrophe', '"': 'guillemet', '«': 'guillemet ouvrant', '»': 'guillemet fermant',
  '(': 'parenthèse ouvrante', ')': 'parenthèse fermante', '[': 'crochet ouvrant', ']': 'crochet fermant', '{': 'accolade ouvrante', '}': 'accolade fermante',
  '-': 'tiret', '–': 'tiret', '—': 'tiret', '_': 'souligné', '/': 'barre oblique', '\\': 'barre oblique inverse', '|': 'barre verticale',
  '@': 'arobase', '#': 'dièse', '&': 'et commercial', '*': 'étoile', '+': 'plus', '=': 'égal', '<': 'inférieur', '>': 'supérieur',
  '%': 'pour cent', '€': 'euro', '$': 'dollar', '£': 'livre', '~': 'tilde', '^': 'accent circonflexe', '`': 'accent grave', '°': 'degré', '§': 'paragraphe',
};

// One character typed, deleted or under the caret, in words the voice
// says: a letter or a digit as it is, a capital said so, a sign or a space
// by its name. A sign without a name is sent as it is.
export function characterWords(c: string): string {
  if (/^\s$/.test(c)) return 'espace';
  if (signNames[c]) return signNames[c];
  const lower = c.toLocaleLowerCase('fr');
  return lower !== c ? `majuscule ${lower}` : c;
}

// The word that ends before position in text: said at a space or a
// punctuation, as NVDA does.
function wordBefore(text: string, position: number) {
  return text.slice(0, position).match(/[\p{L}\p{N}_'’-]+$/u)?.[0] ?? '';
}

// A field where text is typed and said back: not a password, not read only.
function echoField(el: EventTarget | null): HTMLInputElement | HTMLTextAreaElement | null {
  if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) || el.readOnly || isPassword(el)) return null;
  if (el instanceof HTMLInputElement && !['text', 'search', 'email', 'url', 'tel', 'number', ''].includes(el.type)) return null;
  return el;
}

// What changed from one text to the next: what came in, what went.
export function textChange(previous: string, next: string): {inserted: string; deleted: string} {
  const a = [...previous], b = [...next];
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  return {inserted: b.slice(head, b.length - tail).join(''), deleted: a.slice(head, a.length - tail).join('')};
}

// The word around position in text, for Ctrl and an arrow.
function wordAt(text: string, position: number) {
  const start = text.slice(0, position).search(/\S*$/);
  const end = position + (text.slice(position).match(/^\S*/)?.[0].length ?? 0);
  return text.slice(start, end);
}

// Starts the reader on doc: each focus is said, interrupting what was being
// said, then each change of its state, and the announcements of the page.
// Returns what stops it.
// status says what the bar shows (lib/reader-status), for Insert and Shift
// and B.
export function startScreenReader(speak: (text: string, interrupt: boolean) => void, doc: Document = document, status?: () => string): () => void {
  let observer: MutationObserver | null = null;
  let last = '';
  // What each zone said last: the same sentence rendered again is not said
  // again, a new one is.
  const lastSaid = new WeakMap<Element, string>();
  // A focus moved in the same change as an announcement: the alert comes
  // after the name of what has the focus, it does not cut it.
  let justFocused = false;
  const live = new MutationObserver(records => {
    for (const {region, text, urgent} of announcements(records)) {
      if (isAtomic(region) && lastSaid.get(region) === text) continue;
      lastSaid.set(region, text);
      speak(text, urgent && !justFocused);
    }
  });
  live.observe(doc.body, {childList: true, subtree: true, characterData: true});
  const follow = (el: Element) => {
    observer?.disconnect();
    observer = new MutationObserver(() => {
      const now = stateWords(el).join(', ');
      if (now !== last) {
        last = now;
        if (now) speak(now, true);
      }
    });
    observer.observe(el, {attributes: true, attributeFilter: watched});
  };
  // The window the focus is in: said once, when the focus enters it.
  let dialog: Element | null = null;
  const sentence = (el: Element) => {
    const text = describe(el);
    const now = dialogOf(el);
    if (now === dialog) return text;
    dialog = now;
    if (!now || now === el) return text;
    return joinSentences(joinSentences(describe(now), hintOf(now, false)), text);
  };
  // The text of each field as the reader last saw it (onInput).
  const before = new WeakMap<Element, string>();
  const onFocus = (event: FocusEvent) => {
    const el = event.target;
    if (!(el instanceof Element)) return;
    const field = echoField(el);
    if (field) before.set(field, field.value);
    last = stateWords(el).join(', ');
    const text = sentence(el);
    if (text) {
      speak(text, true);
      justFocused = true;
      setTimeout(() => { justFocused = false; }, 0);
    }
    follow(el);
  };
  doc.addEventListener('focusin', onFocus);
  // The commands, as those of NVDA, read by the page only: in an islet, the
  // keys go to the islet and its own reader. Insert is held as a key of the
  // reader, never let to the page.
  let insert = false;
  const onKey = (event: KeyboardEvent) => {
    if (event.code === 'Insert') { insert = true; event.preventDefault(); return; }
    // Ctrl alone, or with any key: be quiet, as NVDA.
    if (event.key === 'Control') { speak('', true); return; }
    const focus = doc.activeElement && doc.activeElement !== doc.body ? doc.activeElement : null;
    // As NVDA: the time, the battery and the connection the bar shows, where
    // one is.
    if (insert && !event.ctrlKey && !event.altKey && !event.metaKey && (event.key === 'F12' || event.code === 'KeyB' && event.shiftKey || event.code === 'KeyT' && !event.shiftKey)) {
      event.preventDefault();
      event.stopPropagation();
      if (event.key === 'F12') speak(timeWords(new Date()), true);
      else if (event.code === 'KeyB') speak(status?.() || 'Rien à dire', true);
      else speak(whereWords(doc, focus), true);
      return;
    }
    if (insert && !event.ctrlKey && !event.altKey && !event.metaKey && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
      event.preventDefault();
      event.stopPropagation();
      if (event.key === 'ArrowUp') {
        // Again what has the focus, with its window.
        const text = focus ? describe(focus) : '';
        const around = focus && dialogOf(focus);
        speak(around && around !== focus ? joinSentences(joinSentences(describe(around), hintOf(around, true)), text) : text || 'Rien n’a le focus', true);
      } else {
        readFrom(scopeOf(doc, focus), focus).forEach((sentence, i) => speak(sentence, i === 0));
      }
      return;
    }
    if (event.key.toLowerCase() === 'h' && !event.ctrlKey && !event.altKey && !event.metaKey && !insert && !isTyping(focus)) {
      const all = headings(scopeOf(doc, focus));
      const back = event.shiftKey;
      const at = (heading: Element) => focus ? focus.compareDocumentPosition(heading) : Node.DOCUMENT_POSITION_FOLLOWING;
      const target = back
        ? all.filter(heading => heading !== focus && at(heading) & Node.DOCUMENT_POSITION_PRECEDING && !(at(heading) & Node.DOCUMENT_POSITION_CONTAINS)).pop()
        : all.find(heading => heading !== focus && at(heading) & Node.DOCUMENT_POSITION_FOLLOWING);
      event.preventDefault();
      event.stopPropagation();
      if (!(target instanceof HTMLElement)) { speak(back ? 'Pas de titre plus haut' : 'Pas d’autre titre plus bas', true); return; }
      // A title takes the focus without entering the order of Tab: Tab goes
      // on from there.
      if (!target.hasAttribute('tabindex')) target.tabIndex = -1;
      target.focus();
    }
  };
  const onKeyUp = (event: KeyboardEvent) => { if (event.code === 'Insert') insert = false; };
  // The window left with Insert held: never stuck. Back in it, its view is
  // said again, as one comes back from an islet.
  const onBlur = () => { insert = false; dialog = null; };
  // The echo of what is typed in a field, as NVDA: each character, what is
  // deleted, and under the caret as it moves; each cuts the one before, so
  // that fast typing never waits behind its voice. Never in a password.
  // What changed is found by the text itself, before and after: an input
  // method (IBus) gives the word being composed, not the last key. The
  // text of each field, as last said (before).
  const onBeforeInput = (event: Event) => {
    const field = echoField(event.target);
    if (field && !before.has(field)) before.set(field, field.value);
  };
  const onInput = (event: Event) => {
    const field = echoField(event.target);
    if (!field) return;
    const {inserted, deleted} = textChange(before.get(field) ?? '', field.value);
    before.set(field, field.value);
    if (inserted && [...inserted].length === 1 && /[\s\p{P}]/u.test(inserted)) {
      // The end of a word: the word, said by the voice; a punctuation
      // spelled first. A word of one letter, spelled as it was typed, is not
      // said again: the same sound twice.
      const ended = wordBefore(field.value, (field.selectionStart ?? field.value.length) - inserted.length);
      const word = [...ended].length > 1 ? ended : '';
      if (!/\s/.test(inserted)) speak(characterWords(inserted), true);
      if (word) speak(word, /\s/.test(inserted));
      else if (/\s/.test(inserted)) speak(characterWords(inserted), true);
      return;
    }
    const text = inserted || deleted;
    if (text) speak([...text].length === 1 ? characterWords(text) : text, true);
  };
  const onCaret = (event: KeyboardEvent) => {
    const field = echoField(event.target);
    if (!field || event.shiftKey || event.altKey || event.metaKey || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    const word = event.ctrlKey;
    // Once the caret has moved.
    setTimeout(() => {
      if (doc.activeElement !== field) return;
      const at = field.selectionStart ?? 0;
      const said = word ? wordAt(field.value, at) : [...field.value.slice(at)][0];
      speak(said ? (word ? said : characterWords(said)) : 'fin', true);
    }, 0);
  };
  doc.addEventListener('keydown', onKey, true);
  doc.addEventListener('keyup', onKeyUp, true);
  doc.addEventListener('beforeinput', onBeforeInput, true);
  doc.addEventListener('input', onInput, true);
  doc.addEventListener('keydown', onCaret);
  doc.defaultView?.addEventListener('blur', onBlur);
  // What has the focus already, after « Lecteur d’écran activé », not over it.
  if (doc.activeElement && doc.activeElement !== doc.body) {
    const text = sentence(doc.activeElement);
    if (text) speak(text, false);
    follow(doc.activeElement);
  }
  return () => {
    doc.removeEventListener('focusin', onFocus);
    doc.removeEventListener('keydown', onKey, true);
    doc.removeEventListener('keyup', onKeyUp, true);
    doc.removeEventListener('beforeinput', onBeforeInput, true);
    doc.removeEventListener('input', onInput, true);
    doc.removeEventListener('keydown', onCaret);
    doc.defaultView?.removeEventListener('blur', onBlur);
    observer?.disconnect();
    live.disconnect();
  };
}

// The keys Alt and S, which turn the screen reader on or off, as Alt and a
// digit go to a view. Read by the page of Osixia Atoll only: in an islet,
// they go to the islet and its own reader. Not Windows, Alt and S as in
// GNOME: WebKitGTK never gives the Windows key as held with the next one.
export function isReaderKeys(event: KeyboardEvent) {
  return event.altKey && !event.metaKey && !event.ctrlKey && !event.shiftKey && event.code === 'KeyS';
}
