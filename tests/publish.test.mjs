import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkBundle } from '../tools/publish.mjs';
import { MIN_RUNWAY } from '../tools/schedule.mjs';
import { addDays } from '../public/js/rules.mjs';

const today = '2026-12-24';
const bundle = n => ({
  cases: [{ id: 'a', reviewed: true }, { id: 'h', reviewed: true }],
  schedule: { start: addDays(today, -10), days: Array.from({ length: 10 + n }, () => ({ analyst: 'a', hunter: 'h' })) },
});

test('publishing needs MIN_RUNWAY days', () => {
  assert.equal(checkBundle(bundle(MIN_RUNWAY), today), MIN_RUNWAY);
  assert.throws(() => checkBundle(bundle(MIN_RUNWAY - 1), today), /minimum 60/);
});

test('a deploy build passes on a short runway and fails only when today has no case', () => {
  assert.equal(checkBundle(bundle(1), today, 1), 1);
  assert.throws(() => checkBundle(bundle(0), today, 1), /runway from 2026-12-24 is 0 days/);
});

test('an unapproved scheduled case fails at any runway', () => {
  const b = bundle(5);
  b.cases[0].reviewed = false;
  assert.throws(() => checkBundle(b, today, 1), /not approved/);
});
