import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { act } from 'react';
import { render } from '@/test/dom';
import { PowerKeyQuestion } from '@/components/power-key-dialog';
import { TooltipProvider } from '@/components/ui/tooltip';

const button = (text: string) => [...document.querySelectorAll('button')].find(b => b.textContent === text) as HTMLButtonElement | undefined;

// Outside the session, the power key asks « Éteindre ? » with its countdown;
// « Éteindre » confirms, violet, nothing being lost.
test('the power key asks to turn off, with its countdown', () => {
  let confirmed = 0, cancelled = 0;
  const offAt = Date.now() + 42_000;
  const view = render(<TooltipProvider><PowerKeyQuestion state={{offAt, off: false}} unfinished={false} onCancel={() => cancelled++} onConfirm={() => confirmed++}/></TooltipProvider>);
  try {
    const dialog = document.querySelector('[role="dialog"]');
    assert.ok(dialog);
    assert.match(dialog.textContent ?? '', /Éteindre \?/);
    assert.match(dialog.textContent ?? '', /L’ordinateur s’éteint dans 4[12] s\./);
    assert.doesNotMatch(dialog.textContent ?? '', /installation/);
    const off = button('Éteindre');
    assert.ok(off);
    assert.equal(off.dataset.variant, 'default');
    assert.equal(button('Annuler')?.dataset.variant, 'ghost');
    act(() => off.click());
    assert.equal(confirmed, 1);
    act(() => button('Annuler')!.click());
    assert.equal(cancelled, 1);
    view.rerender(<TooltipProvider><PowerKeyQuestion state={{offAt: 0, off: true}} unfinished={false} onCancel={() => cancelled++} onConfirm={() => confirmed++}/></TooltipProvider>);
    assert.match(document.querySelector('[role="dialog"]')?.textContent ?? '', /L’ordinateur s’éteint\./);
    assert.equal(button('Éteindre')?.disabled, true);
    view.rerender(<TooltipProvider><PowerKeyQuestion state={{offAt: 0, off: false}} unfinished={false} onCancel={() => cancelled++} onConfirm={() => confirmed++}/></TooltipProvider>);
    assert.equal(document.querySelector('[role="dialog"]'), null);
  } finally { view.unmount(); }
});

// During the installation, it says the installation is to do again, and
// « Éteindre » is red.
test('the power key during the installation says it is to do again', () => {
  const view = render(<TooltipProvider><PowerKeyQuestion state={{offAt: Date.now() + 60_000, off: false}} unfinished onCancel={() => {}} onConfirm={() => {}}/></TooltipProvider>);
  try {
    const dialog = document.querySelector('[role="dialog"]');
    assert.match(dialog?.textContent ?? '', /L’installation n’est pas finie : il faudra la refaire\./);
    assert.match(dialog?.textContent ?? '', /L’ordinateur s’éteint dans (60|59) s\./);
    assert.equal(button('Éteindre')?.dataset.variant, 'destructive');
  } finally { view.unmount(); }
});
