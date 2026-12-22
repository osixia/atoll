import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { OrganizationFileSection } from '@/components/organization-file';
import type { State } from '@/bridge';

const button = () => [...document.querySelectorAll('button')].find(b => b.textContent === 'Importer un fichier d’organisation…');

const shown = (extra: Partial<State>) => {
  const view = render(<OrganizationFileSection state={{devices: [], ...extra} as unknown as State} busy={false} run={async action => action()}/>);
  try { return button(); } finally { view.unmount(); }
};

// Without an MDM, the administrator imports a new organization file from
// the organisation, a violet button that starts it; with an MDM, its file
// comes with its documents: nothing to import.
test('the import of an organization file, without an MDM alone', () => {
  const admin = {available: true, protected: true, open: true, until: 0, retryAfter: 0};
  const found = shown({admin} as unknown as Partial<State>);
  assert.ok(found);
  assert.equal(found.dataset.variant, 'default');
  assert.equal(shown({admin, locked: {name: 'all'}} as unknown as Partial<State>), undefined);
  assert.equal(shown({} as unknown as Partial<State>), undefined);
});
