import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkBundle, deployBundle } from '../tools/publish.mjs';
import { ALERT_RUNWAY, HORIZON } from '../tools/schedule.mjs';
import { addDays } from '../public/js/rules.mjs';

const today = '2026-12-24';
// 10 days already played, then `n` fresh days from today, then `repeats` days that play the first cases again.
const bundle = (n, repeats = 0) => {
  const fresh = Array.from({ length: 10 + n }, (_, i) => ({ analyst: `a${i}`, hunter: `h${i}` }));
  return {
    cases: fresh.flatMap(d => [d.analyst, d.hunter]).map(id => ({ id, mode: id[0] === 'a' ? 'analyst' : 'hunter', culprit: `G${id}`, reviewed: true })),
    schedule: { start: addDays(today, -10), days: [...fresh, ...fresh.slice(0, repeats)] },
  };
};

test('publishing takes a short runway, so a small batch of cases can end the repeats', () => {
  assert.equal(checkBundle(bundle(5, 30), today), 5);
});

test('the weekly alert needs ALERT_RUNWAY fresh days, and repeats do not count', () => {
  assert.equal(checkBundle(bundle(ALERT_RUNWAY, 30), today, ALERT_RUNWAY), ALERT_RUNWAY);
  assert.throws(() => checkBundle(bundle(ALERT_RUNWAY - 1, 30), today, ALERT_RUNWAY), /minimum 75/);
});

test('a deploy fills the schedule for a year, also when it is deployed after the published cases ran out', () => {
  const b = bundle(10), played = b.schedule.days;
  const { schedule } = deployBundle(b, today);
  assert.deepEqual(schedule.days.slice(0, 20), played);
  assert.equal(schedule.days.length, 10 + HORIZON);
  const late = addDays(today, 40), again = deployBundle(b, late).schedule;
  assert.equal(checkBundle(b, late), 0);
  assert.deepEqual(again.days.slice(0, 10 + HORIZON), schedule.days, 'a later deploy keeps every day an earlier one shipped');
  assert.equal(again.days.length, 50 + HORIZON);
});

test('a deploy fails when today has no case', () => {
  const b = bundle(5);
  assert.throws(() => deployBundle(b, addDays(today, -11)), /no case is scheduled for 2026-12-13/);
  assert.throws(() => deployBundle({ ...b, cases: b.cases.slice(0, 4), schedule: { start: today, days: [] } }, addDays(today, 3)), /no case is scheduled/);
});

test('a deploy never repeats its way into an unapproved case', () => {
  const b = bundle(5), extra = { id: 'aX', mode: 'analyst', culprit: 'GX' };
  const plays = c => deployBundle({ ...b, cases: [...b.cases, c] }, today).schedule.days.some(d => d.analyst === 'aX');
  assert.ok(plays({ ...extra, reviewed: true }));
  assert.ok(!plays({ ...extra, reviewed: false }));
});

test('an unapproved scheduled case fails at any runway', () => {
  const b = bundle(5);
  b.cases[0].reviewed = false;
  assert.throws(() => checkBundle(b, today), /not approved/);
});
