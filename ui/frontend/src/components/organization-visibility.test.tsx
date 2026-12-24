import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { OrganizationVisibility, organizationSeesWords } from '@/components/organization-visibility';
import type { State } from '@/bridge';

const sees = (extra: Partial<State>) => {
  const view = render(<OrganizationVisibility state={{...extra} as unknown as State}/>);
  try { return document.body.textContent ?? ''; } finally { view.unmount(); }
};

test('without an MDM, nothing is said of what the organisation sees', () => {
  assert.equal(sees({}), '');
});

test('with an MDM, the person reads all her organisation sees, and what it never does', () => {
  // The journal, only with the secure journal on (ARCHITECTURE.md 13.2).
  const without = sees({organizationSees: 'state'});
  assert.ok(without.includes(organizationSeesWords.state));
  assert.ok(without.includes(organizationSeesWords.refused));
  assert.ok(without.includes(organizationSeesWords.asked));
  assert.ok(!without.includes(organizationSeesWords.journal));
  assert.ok(!without.includes(organizationSeesWords.security));
  const text = sees({organizationSees: 'state', secureJournal: true});
  assert.ok(text.includes('Ce que voit votre organisation'));
  assert.ok(text.includes(organizationSeesWords.state));
  assert.ok(text.includes('tous vos îlots'));
  assert.ok(text.includes(organizationSeesWords.journal));
  assert.ok(text.includes('le nom des fichiers'));
  assert.ok(text.includes(organizationSeesWords.security));
  for (const word of ['votre espace', 'un code tapé', 'un réseau privé', 'une mise à jour']) assert.ok(text.includes(word));
  assert.ok(text.includes(organizationSeesWords.never));
  assert.ok(!text.includes('Diffusion Restreinte'));
});
