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

test('with an MDM, the person reads what her organisation sees, and what it never does', () => {
  const text = sees({organizationSees: 'state'});
  assert.ok(text.includes('Ce que voit votre organisation'));
  assert.ok(text.includes(organizationSeesWords.state));
  assert.ok(text.includes(organizationSeesWords.never));
  assert.ok(!text.includes('Diffusion Restreinte'));
});

test('in Diffusion Restreinte, she reads that it sees every islet, the names of the files sent and the devices', () => {
  const text = sees({organizationSees: 'restricted'});
  assert.ok(text.includes(organizationSeesWords.state));
  assert.ok(text.includes(organizationSeesWords.restricted));
  assert.ok(text.includes('tous vos îlots'));
  assert.ok(text.includes(organizationSeesWords.never));
});
