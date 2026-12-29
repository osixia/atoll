import '@/test/dom';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { questionGroups } from '@/components/about-questions';

// The screens of the interface, but the questions themselves and the tests.
function sources(dir: string): string[] {
  return readdirSync(dir, {withFileTypes: true}).flatMap(entry => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sources(path);
    return /\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name) && entry.name !== 'about-questions.tsx' ? [readFileSync(path, 'utf8')] : [];
  });
}

// Every label an answer quotes, between « and », is written by a screen:
// renamed there, the answer has to follow.
test('the answers quote only labels the screens write', () => {
  const screens = sources('src').join('\n');
  for (const q of questionGroups.flatMap(g => g.questions)) {
    for (const [, label] of [...q.steps ?? [], q.note ?? ''].join(' ').matchAll(/« ([^»]+) »/g)) {
      assert.ok(screens.includes(label), `${q.id}: « ${label} » is on no screen`);
    }
  }
});
