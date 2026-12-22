import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { PageFailure } from './page-guard';

test('the fallback offers a single retry without the failed page', () => {
  let retries = 0;
  const view = render(<PageFailure retry={() => retries++}/>);
  const buttons = view.container.querySelectorAll('button');
  assert.equal(buttons.length, 1);
  assert.equal(buttons[0].textContent, 'Réessayer');
  buttons[0].click();
  assert.equal(retries, 1);
  view.unmount();
});

test('the preview shows the fallback without crashing', async () => {
  location.hash = 'erreur-affichage';
  const { VaultPage } = await import('./vault-page');
  const view = render(<VaultPage/>);
  assert.equal(view.container.querySelector('[role="alert"] h1')?.textContent, 'Un problème est survenu.');
  assert.ok(view.container.querySelector('[aria-label="Page de l’aperçu"]'));
  view.unmount();
});
