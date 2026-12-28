import { test } from 'node:test';
import assert from 'node:assert/strict';
import { extend, runway, GAP, HORIZON } from '../tools/schedule.mjs';
import { addDays } from '../public/js/rules.mjs';

// 16 culprits per mode (8 shared across modes), 40 cases each: the gap rule and the cross-mode rule both bite.
const mk = (mode, n, actors) => Array.from({ length: n }, (_, i) => ({ id: `c-${mode[0]}${String(i).padStart(7, '0')}`, mode, culprit: actors[i % actors.length] }));
const g = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => 'G' + (a + i));
const cases = [...mk('analyst', 40, g(1, 16)), ...mk('hunter', 40, g(9, 24))];
const byCase = Object.fromEntries(cases.map(c => [c.id, c]));
const today = '2026-12-10';
// 20 one-case culprits per mode and none shared: 20 fresh days, then repeats. `added` holds 16 new culprits per mode.
const small = [...mk('analyst', 20, g(101, 120)), ...mk('hunter', 20, g(201, 220))];
const added = [...small, ...mk('analyst', 36, g(121, 156)).slice(20), ...mk('hunter', 36, g(221, 256)).slice(20)];
const uneven = [...small, ...added.filter(c => c.mode === 'hunter').slice(20)];  // hunter still has fresh cases when analyst repeats

test('the schedule fills the horizon; no culprit repeats within the gap per mode, and the modes never share a culprit on a day', () => {
  const s = extend(null, cases, today);
  assert.equal(s.start, today);
  s.days.forEach((d, i) => {
    assert.notEqual(byCase[d.analyst].culprit, byCase[d.hunter].culprit);
    for (const m of ['analyst', 'hunter']) {
      const recent = s.days.slice(Math.max(0, i - GAP), i).map(x => byCase[x[m]].culprit);
      assert.ok(!recent.includes(byCase[d[m]].culprit), `day ${i} ${m}`);
    }
  });
  assert.equal(s.days.length, HORIZON);
  assert.equal(new Set(s.days.slice(0, 30).flatMap(d => [d.analyst, d.hunter])).size, 60, 'fresh cases play once each first');
});

test('a mode repeats only when no fresh case fits, and then plays the case played longest ago', () => {
  const s = extend(null, small, today);
  assert.equal(new Set(s.days.slice(0, 20).flatMap(d => [d.analyst, d.hunter])).size, 40);
  assert.deepEqual(s.days.slice(20), s.days.slice(0, -20), 'the same 20 days in the same order');

  const { days } = extend(null, cases, today);
  days.forEach((d, i) => {
    const lastPlay = id => days.slice(0, i).findLastIndex(x => x.analyst === id || x.hunter === id);
    for (const m of ['analyst', 'hunter']) {
      const blocked = new Set(days.slice(Math.max(0, i - GAP), i).map(x => byCase[x[m]].culprit));
      if (m === 'hunter') blocked.add(byCase[d.analyst].culprit);
      const older = cases.filter(c => c.mode === m && !blocked.has(c.culprit) && lastPlay(c.id) < lastPlay(d[m]));
      assert.deepEqual(older, [], `day ${i} ${m}`);
    }
  });
});

test('the analyst case leaves the hunter mode a culprit to play', () => {
  // 15 hunter culprits and a gap of 14: from day 14 on, one hunter culprit fits each day and the analyst must avoid it.
  const tight = [...mk('analyst', 16, g(1, 16)), ...mk('hunter', 15, g(1, 15))];
  const of = Object.fromEntries(tight.map(c => [c.id, c.culprit])), { days } = extend(null, tight, today);
  assert.equal(days.length, HORIZON);
  assert.ok(days.every(d => of[d.analyst] !== of[d.hunter]));
});

test('new cases replace the coming repeats, but no fresh day and no day up to today', () => {
  const s = extend(null, small, today), isNew = d => !small.some(c => c.id === d.analyst || c.id === d.hunter);
  const early = extend(s, added, addDays(today, 5));
  assert.deepEqual(early.days.slice(0, 20), s.days.slice(0, 20));
  assert.ok(early.days.slice(20, 36).every(isNew));
  const during = extend(s, added, addDays(today, 30));
  assert.deepEqual(during.days.slice(0, 31), s.days.slice(0, 31));
  assert.ok(during.days.slice(31, 47).every(isNew));
});

test('rerunning changes nothing; served days stay put when a case loses approval', () => {
  const s = extend(null, cases, today);
  assert.deepEqual(extend(s, cases, today), s);
  const first = extend(null, uneven, today);
  for (const n of [0, 1, 25, 100]) {
    const next = extend(first, uneven, addDays(today, n));
    assert.deepEqual(next.days.slice(0, HORIZON), first.days, `${n} days later the schedule only grows`);
    assert.equal(next.days.length, HORIZON + n);
  }
  const later = addDays(today, 3);
  const gone = s.days[1].analyst;
  const t = extend(s, cases.filter(c => c.id !== gone), later);
  assert.equal(t.days[1].analyst, gone, 'a served day never changes');
  const futureGone = s.days[6].hunter;
  const u = extend(s, cases.filter(c => c.id !== futureGone), later);
  assert.deepEqual(u.days.slice(0, 6), s.days.slice(0, 6));
  assert.ok(!u.days.some(d => d.hunter === futureGone));
});

test('runway counts days from today, and a lapsed schedule gets repeats up to today, then fresh cases', () => {
  const s = { start: today, days: extend(null, cases, today).days.slice(0, 5) };
  assert.equal(runway(s, today), 5);
  assert.equal(runway(s, addDays(today, 9)), 0);
  // 20 cases per mode played out, 10 days of repeats went by, then 16 new cases per mode arrive.
  const over = { start: today, days: extend(null, small, today).days.slice(0, 20) }, now = addDays(today, 29);
  const live = extend(over, small, addDays(today, 3)), resumed = extend(over, added, now);
  assert.deepEqual(resumed.days.slice(0, 30), live.days.slice(0, 30), 'the days that went by are the repeats players got');
  assert.equal(runway(resumed, addDays(now, 1)), 16, 'every new case plays after today');
});

test('runway counts the days until the first repeat in either mode, also after repeats were played', () => {
  const s = extend(null, small, today);
  assert.deepEqual([0, 19, 20, 25].map(n => runway(s, addDays(today, n))), [20, 1, 0, 0]);
  const u = extend(null, uneven, today);
  assert.equal(new Set(u.days.slice(0, 36).map(d => d.hunter)).size, 36, 'hunter plays on fresh cases while analyst repeats');
  assert.equal(runway(u, today), 20);
  const t = extend(s, added, addDays(today, 30));
  assert.deepEqual([30, 31].map(n => runway(t, addDays(today, n))), [16, 16], 'a repeat playing today does not hide the fresh cases after it');
});
