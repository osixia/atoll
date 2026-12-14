import { test } from 'node:test';
import assert from 'node:assert/strict';
import { snapshotEvents } from './snapshot-events';

test('hidden changes are read once when shown and an in-flight burst gets one trailing read', async () => {
  let hidden = true;
  const reads: Array<() => void> = [];
  const events = snapshotEvents(() => new Promise<void>(done => reads.push(done)), () => hidden);
  for (let i = 0; i < 10; i++) events.changed();
  assert.equal(reads.length, 0);
  hidden = false;
  events.resume();
  for (let i = 0; i < 10; i++) events.changed();
  assert.equal(reads.length, 1);
  reads[0]();
  await Promise.resolve();
  assert.equal(reads.length, 2);
  events.changed();
  events.stop();
  reads[1]();
  await Promise.resolve();
  assert.equal(reads.length, 2);
});

test('a lock or view takes priority and a stale completion cannot release its pending read', async () => {
  let hidden = false;
  const reads: Array<() => void> = [];
  const events = snapshotEvents(() => new Promise<void>(done => reads.push(done)), () => hidden);
  events.changed();
  events.changed();
  hidden = true;
  const lock = events.now();
  assert.equal(reads.length, 2);
  hidden = false;
  events.changed();
  reads[0]();
  await Promise.resolve();
  assert.equal(reads.length, 2);
  reads[1]();
  await lock;
  assert.equal(reads.length, 3);
  reads[2]();
});

test('a failed read still delivers the next change', async () => {
  let calls = 0;
  const events = snapshotEvents(async () => { if (!calls++) throw new Error('unavailable'); }, () => false);
  const first = events.now();
  events.changed();
  await assert.rejects(first, /unavailable/);
  assert.equal(calls, 2);
});
