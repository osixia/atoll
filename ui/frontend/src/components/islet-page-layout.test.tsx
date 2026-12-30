import { act } from 'react';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '@/test/dom';
import { IsletPageLayout } from '@/components/islet-page-layout';
import { TooltipProvider } from '@/components/ui/tooltip';
import { isletSettings, type EnvironmentStatus, type State } from '@/bridge';

const environment = {id: 'a', name: 'Travail', color: '#ea580c', icon: 'briefcase', state: 'stopped', operation: ''} as unknown as EnvironmentStatus;
const state = {
  environments: [environment], devices: [], environmentAudio: {}, environmentPeripherals: {}, environmentMaxScreens: {}, environmentMultiScreen: {},
  environmentNetwork: {}, environmentRules: {}, environmentGroups: {}, fileSending: {}, clipboardSending: {}, startup: {}, screens: [], environmentScreens: {}, output: '', admin: {available: false, protected: false, open: false, retryAfter: 0},
} as unknown as State;

test('the archipelago of an islet is under its name and leads to it, only when there are several', async () => {
  const visited: string[] = [];
  const page = (archipelago?: {group: string; name: string}) => <TooltipProvider><IsletPageLayout environment={environment} archipelago={archipelago}
    panel={isletSettings('a')} state={state} busy={false} run={async action => action()} navigate={panel => visited.push(panel)}>{null}</IsletPageLayout></TooltipProvider>;
  const link = () => [...document.querySelectorAll('button')].find(b => b.textContent === 'Bureau');
  const view = render(page({group: 'work', name: 'Bureau'}));
  try {
    await act(async () => link()!.click());
    assert.deepEqual(visited, ['home']);
    view.rerender(page());
    assert.equal(link(), undefined);
  } finally { view.unmount(); }
});
