import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import type { BarState, InputsReturning, State } from '@/bridge';
import { OsixiaAtollBar } from '@/components/osixia-atoll-bar';
import { ReturningAdvice, returningWords } from '@/components/inputs-returning';
import { SiteHeader } from '@/components/site-header';
import { TooltipProvider } from '@/components/ui/tooltip';

const words: [InputsReturning, string][] = [
  [{keyboard: true, mouse: false, late: false}, 'Clavier en reconnexion…'],
  [{keyboard: false, mouse: true, late: false}, 'Souris en reconnexion…'],
  [{keyboard: true, mouse: true, late: false}, 'Clavier et souris en reconnexion…'],
  [{keyboard: true, mouse: false, late: true}, 'Appuyez sur une touche du clavier'],
  [{keyboard: false, mouse: true, late: true}, 'Bougez la souris'],
  [{keyboard: true, mouse: true, late: true}, 'Réveillez le clavier et la souris'],
];

// The bar and the header say the same; a button only once there is
// something to do (ARCHITECTURE.md 11.6.4).
test('a Bluetooth keyboard or mouse on its way back shows in the bar and the header', () => {
  for (const [returning, said] of words) {
    assert.equal(returningWords(returning), said);
    const bar = {shown: null, indicators: {A: {network: 'none', usb: 'none', bluetooth: 'none', camera: 'none'}}, power: {source: 'mains'}, audio: {available: true, volume: 50, muted: false}, microphone: {available: true, volume: 50, muted: false}, returning} as unknown as BarState;
    const header = {admin: {}, devices: [], environments: [], environmentColors: {}, persons: [], returning} as unknown as State;
    for (const page of [<OsixiaAtollBar output="A" snapshot={{connected: true, state: bar} as never}/>, <TooltipProvider><SiteHeader panel="home" navigate={() => {}} state={header} busy={false} run={action => action()}/></TooltipProvider>]) {
      const view = render(page);
      try {
        assert.ok(document.body.textContent?.includes(said), said);
        assert.equal(!!document.querySelector(`button[aria-label="${said} · voir quoi faire"]`), returning.late);
      } finally { view.unmount(); }
    }
  }
});

test('the advice shows only once it is long', () => {
  for (const late of [false, true]) {
    const view = render(<ReturningAdvice returning={{keyboard: true, mouse: false, late}}/>);
    try { assert.equal(document.body.textContent?.includes('éteignez-le puis rallumez-le'), late); } finally { view.unmount(); }
  }
});
