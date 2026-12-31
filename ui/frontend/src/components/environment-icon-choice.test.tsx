import { act } from 'react';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { EnvironmentIconChoice } from '@/components/environment-icon-choice';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { api, EnvironmentStatus, State } from '@/bridge';

const environment = {id: 'islet-00000001', name: 'Travail', color: '#ea580c', icon: 'briefcase'} as unknown as EnvironmentStatus;
const choice = (imposed: {icons: string[]; colors: string[]}) => <TooltipProvider><EnvironmentIconChoice environment={environment}
  state={{appearanceImposed: imposed, admin: {available: true, protected: true, open: false}} as unknown as State} busy={false} run={action => action()}/></TooltipProvider>;
const labelled = (label: string) => document.querySelector<HTMLButtonElement>(`[aria-label="${label}"]`);
const trigger = 'Changer l’icône et la couleur de Travail';

test('the icon of an islet opens the choice of its icon and of its colour', async () => {
  const colors: string[] = [];
  window.go = {desktop: {API: {SetEnvironmentColor: async (_: string, color: string) => { colors.push(color); }} as unknown as ReturnType<typeof api>}};
  const view = render(choice({icons: [], colors: []}));
  try {
    await act(async () => labelled(trigger)!.click());
    assert.ok(labelled('Icône d’origine'));
    await act(async () => labelled('Couleur #2563eb')!.click());
    assert.deepEqual(colors, ['#2563eb']);
  } finally { view.unmount(); delete window.go; }
});

test('one imposed leaves the other to choose; both imposed, nothing opens', async () => {
  let view = render(choice({icons: [environment.id], colors: []}));
  try {
    await act(async () => labelled(trigger)!.click());
    assert.ok(!labelled('Icône d’origine') && labelled('Couleur d’origine'));
  } finally { view.unmount(); }
  view = render(choice({icons: [environment.id], colors: [environment.id]}));
  try { assert.ok(labelled(trigger)!.disabled); } finally { view.unmount(); }
});
