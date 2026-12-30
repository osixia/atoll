import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { viewOfKeys } from './bridge';

const keys = (code: string, more = {}) => ({code, altKey: true, ctrlKey: false, metaKey: false, ...more});

test('Alt and a digit go to a view, from the row or the keypad', () => {
  assert.equal(viewOfKeys(keys('Digit1')), 'environment');
  assert.equal(viewOfKeys(keys('Digit2')), 'control');
  assert.equal(viewOfKeys(keys('Numpad3')), 'full');
});

test('no view without Alt, nor with Ctrl or another digit', () => {
  assert.equal(viewOfKeys(keys('Digit1', {altKey: false})), undefined);
  assert.equal(viewOfKeys(keys('Digit1', {ctrlKey: true})), undefined);
  assert.equal(viewOfKeys(keys('Digit4')), undefined);
});
