import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { EnergyPage } from '@/components/pages/energy';
import { TooltipProvider } from '@/components/ui/tooltip';
import { SettingsChoice, SettingsChoices } from '@/components/settings-group';
import { Progress } from '@/components/ui/progress';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { Slider } from '@/components/ui/slider';
import { characterWords, describe as say, startScreenReader } from '@/lib/screen-reader';

test('a switch says its name, what it is and its state', () => {
  const view = render(<button role="switch" aria-checked="true" aria-label="Wi-Fi"/>);
  assert.equal(say(view.container.querySelector('button')!), 'Wi-Fi, interrupteur, activé');
  view.unmount();
});

test('a slider announces its label and unit, then the new value', async () => {
  const slider = (value: number) => <><span id="voice">Vitesse de la voix</span>
    <Slider aria-labelledby="voice" value={[value]} valueText={level => `${level} pour cent`}/></>;
  const view = render(slider(100));
  const {said, stop} = listen();
  act(() => view.container.querySelector<HTMLElement>('[role="slider"]')!.focus());
  view.rerender(slider(110));
  await settle();
  stop();
  assert.deepEqual(said, [['Vitesse de la voix, curseur, 100 pour cent', true], ['110 pour cent', true]]);
  view.unmount();
});

test('the battery charge is announced when focused', () => {
  const view = render(<Progress aria-label="Charge de la batterie" value={42}
    getValueLabel={value => `${value} pour cent`} tabIndex={0}/>);
  const {said, stop} = listen();
  act(() => view.container.querySelector<HTMLElement>('[role="progressbar"]')!.focus());
  stop();
  assert.deepEqual(said, [['Charge de la batterie, 42 pour cent', true]]);
  view.unmount();
});

test('the energy page exposes battery health and the active profile to Tab', () => {
  const state = {
    power: {source: 'battery', battery: {measured: true, percentage: 98, health: 83},
      activeProfile: 'balanced', canSet: false, profiles: [{id: 'balanced', available: true}, {id: 'power-saver', available: true}]},
    display: {screenOff: 5, screenOffChoices: [5]},
  } as unknown as import('@/bridge').State;
  const view = render(<TooltipProvider><EnergyPage state={state} busy={false} run={async () => {}}/></TooltipProvider>);
  const health = view.container.querySelector<HTMLElement>('[aria-label="Santé de la batterie"][tabindex="0"]')!;
  const profile = view.container.querySelector<HTMLElement>('[aria-label="Profil d’énergie actif, Équilibré"][tabindex="0"]')!;
  const economy = view.container.querySelector<HTMLElement>('[role="radio"]')!;
  assert.equal(say(economy), 'Profil d’énergie, Économie, profil actif Équilibré, bouton radio, indisponible');
  assert.ok(economy.compareDocumentPosition(profile) & Node.DOCUMENT_POSITION_FOLLOWING);
  const {said, stop} = listen();
  act(() => health.focus());
  act(() => profile.focus());
  stop();
  assert.deepEqual(said, [
    ['Santé de la batterie, 83 pour cent de sa capacité d’origine', true],
    ['Profil d’énergie actif, Équilibré', true],
  ]);
  view.unmount();
});

test('an energy profile announces the confirmed selection on the focused button', async () => {
  const profiles = (value: string) => <ToggleGroup type="single" value={value}>
    <ToggleGroupItem value="power-saver">Économie d’énergie</ToggleGroupItem>
    <ToggleGroupItem value="balanced">Équilibré</ToggleGroupItem>
  </ToggleGroup>;
  const view = render(profiles('power-saver'));
  const {said, stop} = listen();
  const balanced = view.container.querySelectorAll<HTMLElement>('[role="radio"]')[1];
  act(() => balanced.focus());
  view.rerender(profiles('balanced'));
  await settle();
  stop();
  assert.equal(document.activeElement, balanced);
  assert.deepEqual(said[said.length - 1], ['sélectionné, 2 sur 2', true]);
  view.unmount();
});

test('audio devices announce the visible name of the focused choice', () => {
  const view = render(<SettingsChoices aria-label="Sorties son" value="speakers" onValueChange={() => {}}>
    <SettingsChoice id="speaker-choice" value="speakers" title="Haut-parleurs intégrés"/>
    <SettingsChoice id="headset-choice" value="headset" title="Casque USB"/>
  </SettingsChoices>);
  const [speakers, headset] = view.container.querySelectorAll('[role="radio"]');
  assert.match(say(speakers), /^Haut-parleurs intégrés, bouton radio, sélectionné/);
  assert.match(say(headset), /^Casque USB, bouton radio/);
  view.unmount();
});

test('a tab says its place among the others', () => {
  const view = render(<div role="tablist"><button role="tab" aria-selected="false">Clair</button><button role="tab" aria-selected="true">Sombre</button><button role="tab" aria-selected="false">Automatique</button></div>);
  assert.equal(say(view.container.querySelectorAll('button')[1]), 'Sombre, onglet, sélectionné, 2 sur 3');
  view.unmount();
});

test('a field says its label and its text, never a password', () => {
  const view = render(<><label htmlFor="name">Nom</label><input id="name" defaultValue="Debian"/>
    <label htmlFor="secret">Code</label><input id="secret" type="password" defaultValue="1234"/></>);
  assert.equal(say(view.container.querySelector('#name')!), 'Nom, champ de texte, Debian');
  const secret = say(view.container.querySelector('#secret')!);
  assert.ok(!secret.includes('1234'), secret);
  assert.equal(secret, 'Code, saisie masquée');
  view.unmount();
});

test('the focus is said, then a change of its state, until stopped', async () => {
  const view = render(<button role="switch" aria-checked="false" aria-label="Bluetooth"/>);
  const said: [string, boolean][] = [];
  const stop = startScreenReader((text, interrupt) => said.push([text, interrupt]));
  const button = view.container.querySelector('button')!;
  act(() => button.focus());
  act(() => button.setAttribute('aria-checked', 'true'));
  await new Promise(resolve => setTimeout(resolve, 0));
  stop();
  act(() => button.setAttribute('aria-checked', 'false'));
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.deepEqual(said, [['Bluetooth, interrupteur, désactivé', true], ['activé', true]]);
  view.unmount();
});

// Lets the reader see the changes of the page (MutationObserver) and the
// end of a focus (setTimeout).
const settle = () => new Promise(resolve => setTimeout(resolve, 0));

function listen() {
  const said: [string, boolean][] = [];
  const stop = startScreenReader((text, interrupt) => said.push([text, interrupt]));
  return {said, stop};
}

test('a message that appears is said, an alert first of all', async () => {
  function Form({failure, pending}: {failure?: string; pending?: boolean}) {
    return <div>
      {pending && <p role="status"><svg role="status" aria-label="Chargement"/>Copie en cours…</p>}
      {failure && <p role="alert">{failure}</p>}
    </div>;
  }
  const view = render(<Form/>);
  const {said, stop} = listen();
  view.rerender(<Form pending/>);
  await settle();
  view.rerender(<Form failure="Code erroné : tapez le nouveau code."/>);
  await settle();
  stop();
  assert.deepEqual(said, [['Copie en cours…', false], ['Code erroné : tapez le nouveau code.', true]]);
  view.unmount();
});

test('a zone says its new text, once, never what it hides', async () => {
  function Count({text}: {text: string}) {
    return <><p aria-hidden>Retour dans 29 s.</p><p role="status">{text}<span aria-hidden> ⊞</span></p></>;
  }
  const view = render(<Count text=""/>);
  const {said, stop} = listen();
  view.rerender(<Count text="Retour automatique dans 30 secondes."/>);
  await settle();
  view.rerender(<Count text="Retour automatique dans 30 secondes."/>);
  await settle();
  view.rerender(<Count text="Retour automatique dans 20 secondes."/>);
  await settle();
  stop();
  assert.deepEqual(said, [['Retour automatique dans 30 secondes.', false], ['Retour automatique dans 20 secondes.', false]]);
  view.unmount();
});

test('a log says only what was added, an assertive zone interrupts', async () => {
  function Zones({lines, moved}: {lines: string[]; moved: string}) {
    return <>
      <ul aria-live="polite">{lines.map(line => <li key={line}>{line}</li>)}</ul>
      <div role="status" aria-live="assertive" aria-atomic>{moved}</div>
    </>;
  }
  const view = render(<Zones lines={['Copié depuis Internet.']} moved=""/>);
  const {said, stop} = listen();
  view.rerender(<Zones lines={['Copié depuis Internet.', 'Collé dans Debian.']} moved=""/>);
  await settle();
  view.rerender(<Zones lines={['Copié depuis Internet.', 'Collé dans Debian.']} moved="Internet est déposé en 2e place."/>);
  await settle();
  stop();
  assert.deepEqual(said, [['Collé dans Debian.', false], ['Internet est déposé en 2e place.', true]]);
  view.unmount();
});

test('a new page keeps its zones silent, the focus is not cut', async () => {
  function Page({shown, failure}: {shown: boolean; failure?: string}) {
    return <div>{shown && <section><h1>Écran</h1><p role="status">Le réseau voit « Ordinateur ».</p><button>Modifier</button></section>}
      {failure && <><p role="alert">{failure}</p><input aria-label="Code" autoFocus/></>}</div>;
  }
  const view = render(<Page shown={false}/>);
  const {said, stop} = listen();
  view.rerender(<Page shown/>);
  await settle();
  view.rerender(<Page shown failure="Code erroné."/>);
  await settle();
  stop();
  assert.deepEqual(said, [['Code, champ de texte, vide', true], ['Code erroné.', false]]);
  view.unmount();
});

test('once stopped, nothing more is announced', async () => {
  const view = render(<p role="status"></p>);
  const {said, stop} = listen();
  stop();
  view.rerender(<p role="status">Enregistré.</p>);
  await settle();
  assert.deepEqual(said, []);
  view.unmount();
});

test('a window says its title and its question once, as the focus enters it', async () => {
  const view = render(<Dialog>
    <DialogTrigger>Retirer</DialogTrigger>
    <DialogContent>
      <DialogHeader><DialogTitle>Retirer Debian ?</DialogTitle>
        <DialogDescription>Ce qui y est enregistré sera perdu.</DialogDescription></DialogHeader>
      <DialogFooter><button>Annuler</button><button>Retirer</button></DialogFooter>
    </DialogContent>
  </Dialog>);
  const {said, stop} = listen();
  const trigger = view.container.querySelector('button')!;
  act(() => trigger.focus());
  act(() => trigger.click());
  await settle();
  const buttons = [...document.querySelectorAll('[role="dialog"] button')] as HTMLElement[];
  act(() => buttons.find(b => b !== document.activeElement)!.focus());
  await settle();
  stop();
  assert.deepEqual(said.map(([text]) => text), [
    'Retirer, bouton, fermé',
    'Retirer Debian ?, fenêtre, Ce qui y est enregistré sera perdu. Annuler, bouton',
    'Retirer, bouton',
  ]);
  view.unmount();
});

test('a popover without a title is no window to say', async () => {
  const view = render(<div role="dialog"><button>Plus fort</button><div role="dialog" aria-label="Son"><button>Couper</button></div></div>);
  const {said, stop} = listen();
  const [louder, mute] = [...view.container.querySelectorAll('button')];
  act(() => mute.focus());
  act(() => louder.focus());
  act(() => mute.focus());
  await settle();
  stop();
  assert.deepEqual(said.map(([text]) => text), ['Son, fenêtre. Couper, bouton', 'Plus fort, bouton', 'Son, fenêtre. Couper, bouton']);
  view.unmount();
});

const press = (key: string, options: KeyboardEventInit = {}) => {
  const target = document.activeElement ?? document.body;
  const down = new KeyboardEvent('keydown', {key, bubbles: true, cancelable: true, ...options});
  act(() => { target.dispatchEvent(down); });
  return down;
};
const hold = (code: string, held: () => void) => {
  press(code, {code});
  held();
  act(() => { document.dispatchEvent(new KeyboardEvent('keyup', {key: code, code, bubbles: true})); });
};

test('Ctrl silences; Insert and up says the focus again', () => {
  const view = render(<button role="switch" aria-checked="true" aria-label="Wi-Fi"/>);
  const {said, stop} = listen();
  act(() => view.container.querySelector('button')!.focus());
  said.length = 0;
  press('Control', {code: 'ControlLeft', ctrlKey: true});
  hold('Insert', () => { assert.ok(press('ArrowUp').defaultPrevented); });
  // Released, the arrows are the page's again.
  assert.ok(!press('ArrowUp').defaultPrevented);
  stop();
  assert.deepEqual(said, [['', true], ['Wi-Fi, interrupteur, activé', true]]);
  view.unmount();
});

test('Insert and down reads from the focus to the end, the window only', () => {
  const view = render(<div>
    <p>Avant</p>
    <div role="dialog" aria-label="Retirer Debian ?">
      <p>Ce qui y est <b>enregistré</b> sera perdu.</p>
      <button>Annuler</button>
      <p hidden>Caché</p>
      <p>Après</p>
    </div>
  </div>);
  const {said, stop} = listen();
  act(() => (view.container.querySelector('button') as HTMLElement).focus());
  said.length = 0;
  hold('Insert', () => press('ArrowDown'));
  stop();
  assert.deepEqual(said, [['Annuler, bouton. Après', true]]);
  view.unmount();
});

test('a long page is read in the sentences the voice keeps', async () => {
  const {readFrom} = await import('@/lib/screen-reader');
  const view = render(<div>{Array.from({length: 200}, (_, i) => <p key={i}>Phrase numéro {i} de la page.</p>)}</div>);
  const sentences = readFrom(view.container, null);
  assert.ok(sentences.length <= 16 && sentences[0].length < 120, String(sentences.length));
  assert.ok(sentences[0].startsWith('Phrase numéro 0 de la page.'));
  view.unmount();
});

test('H and Shift H go from title to title, never while typing', () => {
  const view = render(<div>
    <h2>Wi-Fi</h2><button>Activer</button><h2>Bluetooth</h2><input aria-label="Nom"/>
  </div>);
  const {said, stop} = listen();
  const [activate] = [...view.container.querySelectorAll('button')] as HTMLElement[];
  act(() => activate.focus());
  said.length = 0;
  press('h');
  assert.equal(document.activeElement?.textContent, 'Bluetooth');
  press('h');
  press('H', {shiftKey: true});
  assert.equal(document.activeElement?.textContent, 'Wi-Fi');
  act(() => (view.container.querySelector('input') as HTMLElement).focus());
  assert.ok(!press('h').defaultPrevented);
  stop();
  assert.deepEqual(said.map(([text]) => text).slice(0, 3), ['Bluetooth, titre de niveau 2', 'Pas d’autre titre plus bas', 'Wi-Fi, titre de niveau 2']);
  view.unmount();
});

test('a compact view says its title, its keys the first times, again when back', () => {
  try { localStorage.clear(); } catch { /* none */ }
  const view = render(<main aria-labelledby="t" data-reader-hint="Alt 2 : centre de contrôle."><h1 id="t">Sur cet écran</h1><button>Debian</button><button>Ubuntu</button></main>);
  const {said, stop} = listen();
  const [debian, ubuntu] = [...view.container.querySelectorAll('button')] as HTMLElement[];
  for (let i = 0; i < 4; i++) {
    act(() => debian.focus());
    act(() => ubuntu.focus());
    act(() => { window.dispatchEvent(new Event('blur')); });
  }
  stop();
  const texts = said.map(([text]) => text);
  assert.equal(texts[0], 'Sur cet écran. Alt 2 : centre de contrôle. Debian, bouton');
  assert.equal(texts[1], 'Ubuntu, bouton');
  assert.equal(texts[6], 'Sur cet écran. Debian, bouton');
  view.unmount();
});

// Types as the browser does: beforeinput, the change, then input.
function type(field: HTMLInputElement, inputType: string, data: string | null, next: string, caret = next.length) {
  act(() => {
    field.dispatchEvent(new InputEvent('beforeinput', {inputType, data, bubbles: true, cancelable: true}));
    field.value = next;
    field.setSelectionRange(caret, caret);
    field.dispatchEvent(new InputEvent('input', {inputType, data, bubbles: true}));
  });
}

test('what is typed is said back, by its name, never in a password', async () => {
  const {PasswordInput} = await import('@/components/password-input');
  const {TooltipProvider} = await import('@/components/ui/tooltip');
  const view = render(<TooltipProvider><input aria-label="Nom"/><PasswordInput aria-label="Code"/></TooltipProvider>);
  const {said, stop} = listen();
  const [name, code] = [...view.container.querySelectorAll('input')];
  act(() => name.focus());
  said.length = 0;
  type(name, 'insertText', 'D', 'D');
  type(name, 'insertText', ' ', 'D ');
  type(name, 'insertText', ',', 'D ,');
  name.setSelectionRange(3, 3);
  type(name, 'deleteContentBackward', null, 'D ');
  type(name, 'insertFromPaste', 'Debian', 'D Debian');
  // Revealed or not, a password stays silent.
  assert.deepEqual(said.map(([text]) => text), ['majuscule d', 'espace', 'virgule', 'virgule', 'Debian']);
  act(() => code.focus());
  said.length = 0;
  type(code, 'insertText', '7', '7');
  act(() => { (view.container.querySelector('[aria-label="Afficher"]') as HTMLElement).click(); });
  act(() => code.focus());
  type(code, 'insertText', '3', '73');
  stop();
  assert.ok(!said.some(([text]) => /7|3/.test(text)), JSON.stringify(said));
  view.unmount();
});

test('the caret says the character, or the word with Ctrl, it reaches', async () => {
  const view = render(<input aria-label="Nom" defaultValue="Wi-Fi maison"/>);
  const {said, stop} = listen();
  const field = view.container.querySelector('input')!;
  act(() => field.focus());
  said.length = 0;
  field.setSelectionRange(2, 2);
  press('ArrowRight');
  await settle();
  field.setSelectionRange(8, 8);
  press('ArrowLeft', {ctrlKey: true});
  await settle();
  field.setSelectionRange(12, 12);
  press('End');
  await settle();
  stop();
  assert.deepEqual(said.map(([text]) => text), ['tiret', 'maison', 'fin']);
  view.unmount();
});

test('an input method that gives the word being composed is said by its last character', () => {
  const view = render(<input aria-label="Nom"/>);
  const {said, stop} = listen();
  const field = view.container.querySelector('input')!;
  act(() => field.focus());
  said.length = 0;
  type(field, 'insertCompositionText', 'b', 'b');
  type(field, 'insertCompositionText', 'bo', 'bo');
  type(field, 'insertFromComposition', 'bo', 'bo');
  type(field, 'insertText', 'n', 'bon');
  stop();
  assert.deepEqual(said.map(([text]) => text), ['b', 'o', 'n']);
  view.unmount();
});

test('the word typed is said at a space or a punctuation, after it', () => {
  const view = render(<input aria-label="Nom"/>);
  const {said, stop} = listen();
  const field = view.container.querySelector('input')!;
  act(() => field.focus());
  said.length = 0;
  type(field, 'insertText', 'O', 'O');
  type(field, 'insertText', 'k', 'Ok');
  type(field, 'insertText', ' ', 'Ok ');
  type(field, 'insertText', ' ', 'Ok  ');
  type(field, 'insertText', 'l', 'Ok  l');
  type(field, 'insertText', 'à', 'Ok  là');
  type(field, 'insertText', '!', 'Ok  là!');
  // A word of one letter, just spelled, is not said again.
  type(field, 'insertText', 'a', 'Ok  là!a');
  type(field, 'insertText', ' ', 'Ok  là!a ');
  type(field, 'insertText', 'y', 'Ok  là!a y');
  type(field, 'insertText', ',', 'Ok  là!a y,');
  stop();
  assert.deepEqual(said, [['majuscule o', true], ['k', true], ['Ok', true], ['espace', true], ['l', true], ['à', true], ['point d’exclamation', true], ['là', false],
    ['a', true], ['espace', true], ['y', true], ['virgule', true]]);
  view.unmount();
});

test('Insert and F12, Shift B or T say the time, what the bar shows, where one is', async () => {
  const {timeWords} = await import('@/lib/reader-status');
  const view = render(<div><h1>Son</h1><div role="dialog" aria-label="Retirer Debian ?"><button>Annuler</button></div><button>Plus fort</button></div>);
  const said: [string, boolean][] = [];
  const stop = startScreenReader((text, interrupt) => said.push([text, interrupt]), document, () => 'Batterie 80 %.');
  const [cancel, louder] = [...view.container.querySelectorAll('button')] as HTMLElement[];
  act(() => louder.focus());
  said.length = 0;
  hold('Insert', () => {
    press('F12', {code: 'F12'});
    press('B', {code: 'KeyB', shiftKey: true});
    press('t', {code: 'KeyT'});
  });
  const first = said.map(([text]) => text);
  assert.match(first[0], /^\d+ h \d\d, /);
  assert.deepEqual(first.slice(1), ['Batterie 80 %.', 'Son']);
  act(() => cancel.focus());
  said.length = 0;
  hold('Insert', () => press('t', {code: 'KeyT'}));
  stop();
  assert.match(timeWords(new Date(2026, 10, 20, 14, 5)), /^14 h 05, vendredi 20 novembre$/);
  assert.deepEqual(said.map(([text]) => text), ['Retirer Debian ?, fenêtre']);
  view.unmount();
});

test('the bar in words: the battery, the connection, the Internet', async () => {
  const {statusWords} = await import('@/lib/reader-status');
  const state = {power: {battery: {measured: true, percentage: 80, charging: true, onMains: true, minutes: 0}, source: 'battery'},
    networks: [{name: 'Maison', active: true}], ethernet: [], internet: 'limited'} as unknown as import('@/bridge').State;
  assert.equal(statusWords(state), 'Batterie 80 %, en charge. Wi-Fi Maison, Internet ne répond pas.');
  const ipv6 = {...state, internet: 'ipv6Only' as const};
  assert.match(statusWords(ipv6), /Internet inaccessible pour Atoll sur ce réseau IPv6/);
  const {internetDown, internetText} = await import('@/components/network-control');
  assert.equal(internetDown(ipv6), true);
  assert.match(internetText(ipv6), /IPv6.*Essayez un autre réseau/);
  assert.equal(statusWords({...state, networks: [], power: {battery: null, source: 'mains'}} as unknown as import('@/bridge').State), 'Sur secteur. Aucune connexion.');
});

test('a character alone is said by its name: a capital, a sign, a space', () => {
  assert.deepEqual(['a', 'É', '7', '?', '@', ' ', '€', 'ß'].map(characterWords),
    ['a', 'majuscule é', '7', 'point d’interrogation', 'arobase', 'espace', 'euro', 'ß']);
});
