import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isIsletPanel } from '@/bridge';

test('the page of an islet carries the identifier the agent draws', () => {
  for (const id of ['islet-a1b2c3d4', 'islet-00000000', 'islet-zzzzzzzz']) assert.ok(isIsletPanel(id), id);
  for (const id of ['islet-1', 'islet-999', 'islet-A1b2c3d4', 'islet-a1b2c3d', 'islet-a1b2c3d45', 'debian', 'islet-a1b2c3d4/settings', 42]) assert.ok(!isIsletPanel(id), String(id));
});
