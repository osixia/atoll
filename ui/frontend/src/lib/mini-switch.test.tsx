import { render } from '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { holdMiniFrame, setMiniFrame } from '@/lib/mini-switch';

// As App: React keeps the same element from the frame of a compact view to
// the full window.
function Window({mini}: {mini: boolean}) {
  if (mini) return <><div ref={setMiniFrame}>Afficher</div><span/></>;
  return <div data-slot="full-window">Mes îlots</div>;
}

test('the full window does not keep the height held under a menu', () => {
  const view = render(<Window mini/>);
  try {
    const frame = view.container.firstElementChild as HTMLElement;
    holdMiniFrame(204, true);
    assert.equal(frame.style.height, '204px');
    view.rerender(<Window mini={false}/>);
    const full = view.container.querySelector<HTMLElement>('[data-slot="full-window"]')!;
    assert.equal(full, frame, 'the element is reused, or this test shows nothing');
    assert.equal(full.style.height, '');
  } finally { view.unmount(); }
});
