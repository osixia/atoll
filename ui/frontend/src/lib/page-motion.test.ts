import '@/test/dom';
import assert from 'node:assert/strict';
import test from 'node:test';
import { isletSettings, type Panel } from '../bridge';
import { pageMotion, type PageMotion } from './page-motion';

const islet = 'islet-abcd2345';

test('a page comes in by its place: the tabs in their order, a card into its page and out', () => {
  const cases: [Panel, Panel, PageMotion][] = [
    ['home', 'settings', 'forward'], ['about', 'settings', 'back'], ['home', 'about', 'forward'],
    ['sound', 'home', 'back'], [islet, 'network', 'forward'],
    ['settings', 'sound', 'into'], ['sound', 'settings', 'out'],
    ['home', islet, 'into'], [islet, 'home', 'out'], [isletSettings(islet), 'home', 'out'],
    ['about', 'questions', 'into'], ['sound', 'network', 'beside'],
  ];
  for (const [from, to, motion] of cases) assert.equal(pageMotion(from, to), motion, `${from} → ${to}`);
});
