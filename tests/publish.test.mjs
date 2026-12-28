import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkBundle } from '../tools/publish.mjs';
import { MIN_RUNWAY, ALERT_RUNWAY } from '../tools/schedule.mjs';
import { addDays } from '../public/js/rules.mjs';

const today = '2026-12-24';
// 10 days already played, then `n` fresh days from today, then `repeats` days that play the first cases again.
const bundle = (n, repeats = 0) => {
  const fresh = Array.from({ length: 10 + n }, (_, i) => ({ analyst: `a${i}`, hunter: `h${i}` }));
  return {
    cases: fresh.flatMap(d => [d.analyst, d.hunter]).map(id => ({ id, reviewed: true })),
    schedule: { start: addDays(today, -10), days: [...fresh, ...fresh.slice(0, repeats)] },
  };
};

test('publishing needs MIN_RUNWAY fresh days, and repeats do not count', () => {
  assert.equal(checkBundle(bundle(MIN_RUNWAY), today), MIN_RUNWAY);
  assert.throws(() => checkBundle(bundle(MIN_RUNWAY - 1, 30), today), /minimum 60/);
});

test('the weekly alert needs ALERT_RUNWAY fresh days, and repeats do not count', () => {
  assert.equal(checkBundle(bundle(ALERT_RUNWAY, 30), today, ALERT_RUNWAY), ALERT_RUNWAY);
  assert.throws(() => checkBundle(bundle(ALERT_RUNWAY - 1, 30), today, ALERT_RUNWAY), /minimum 75/);
});

test('a deploy build passes on a short runway and during repeats, and fails only when today has no case', () => {
  assert.equal(checkBundle(bundle(1), today, 0), 1);
  assert.equal(checkBundle(bundle(0, 5), today, 0), 0);
  assert.throws(() => checkBundle(bundle(0), today, 0), /no case is scheduled for 2026-12-24/);
});

test('an unapproved scheduled case fails at any runway', () => {
  const b = bundle(5);
  b.cases[0].reviewed = false;
  assert.throws(() => checkBundle(b, today, 0), /not approved/);
});
