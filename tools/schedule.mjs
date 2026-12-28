// Schedules one case per mode per day from approved cases. Safe to rerun: days up to today never change,
// later days are kept up to the first repeat or unapproved case, then the schedule is filled to HORIZON days from today.
//   node tools/schedule.mjs            write data/schedule.json from approved cases, starting today
//   node tools/schedule.mjs --drafts [--start YYYY-MM-DD]   write data/schedule.drafts.json from every draft (local dev and tests only)
// Rules: no culprit repeats within 14 days in a mode; the two modes never share a culprit on a day. A case plays once while
// fresh ones fit the rules. After that the case played longest ago repeats, until newly approved cases replace the coming repeats.
import { readFileSync, writeFileSync, renameSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { daysBetween, dayOf, isDay } from '../public/js/rules.mjs';
import { buildPool, buildCases } from './export.mjs';

// Below MIN_RUNWAY days of fresh cases the tools warn; below ALERT_RUNWAY the weekly runway check (runway.yml) goes red.
export const GAP = 14, MIN_RUNWAY = 60, ALERT_RUNWAY = 75, HORIZON = 365;

// schedule = { start: day, days: [{ analyst: caseId, hunter: caseId } | null] }   day i = start + i
// A repeat day plays a case that an earlier day already played, in either mode.
const isRepeat = (days, i) => !!days[i] && days.slice(0, i).some(d => d && (d.analyst === days[i].analyst || d.hunter === days[i].hunter));

export function extend(schedule, cases, today) {
  const ok = new Set(cases.map(c => c.id)), byCase = Object.fromEntries(cases.map(c => [c.id, c]));
  const start = schedule?.start ?? today;
  const old = schedule?.days ?? [];
  const frozen = Math.max(0, daysBetween(start, today) + 1);
  let keep = old.findIndex((d, i) => i >= frozen && (!(d && ok.has(d.analyst) && ok.has(d.hunter)) || isRepeat(old, i)));
  if (keep < 0) keep = old.length;
  const days = old.slice(0, keep);
  const culprit = id => byCase[id]?.culprit;
  const order = id => createHash('sha256').update(id).digest('hex');
  const sorted = [...cases].sort((a, b) => order(a.id).localeCompare(order(b.id)));
  const last = new Map(days.flatMap((d, i) => (d ? [[d.analyst, i], [d.hunter, i]] : [])));  // case id -> the day it last played
  // The cases a mode may play next, best first: fresh ones, then the one played longest ago.
  const options = m => {
    const recent = new Set(days.slice(-GAP).map(d => d && culprit(d[m])));
    // Days between the end of an old schedule and today were played as repeats (tools/build.mjs), so no fresh case goes there.
    const lapsed = old.length && days.length < frozen;
    const mine = sorted.filter(c => c.mode === m && (last.has(c.id) || !lapsed)), left = {};
    for (const c of mine) if (!last.has(c.id)) left[c.culprit] = (left[c.culprit] || 0) + 1;
    // Among fresh cases prefer the culprit with the most left, so a busy group does not strand its cases at the end.
    return mine.filter(c => !recent.has(c.culprit))
      .sort((a, b) => (last.get(a.id) ?? -1) - (last.get(b.id) ?? -1) || left[b.culprit] - left[a.culprit]);
  };
  while (days.length < daysBetween(start, today) + HORIZON) {
    const hunters = options('hunter'), rival = a => hunters.find(h => h.culprit !== a.culprit);
    const analyst = options('analyst').find(rival);  // skips a culprit that would leave the hunter mode nothing to play
    if (!analyst) break;
    const day = { analyst: analyst.id, hunter: rival(analyst).id };
    for (const id of Object.values(day)) last.set(id, days.length);
    days.push(day);
  }
  return { start, days };
}
// Days of fresh cases until the next repeat day, or until the schedule ends. A repeat playing today is skipped: today can no
// longer change, and it must not block publishing the fresh cases that follow it.
export function runway({ start, days }, today) {
  const now = daysBetween(start, today), from = isRepeat(days, now) ? now + 1 : now, end = days.findIndex((_, i) => i >= from && isRepeat(days, i));
  return Math.max(0, (end < 0 ? days.length : end) - from);
}

if (import.meta.main) {
  const args = process.argv.slice(2), drafts = args.includes('--drafts');
  const file = new URL(`../data/schedule${drafts ? '.drafts' : ''}.json`, import.meta.url);
  const today = dayOf();
  const current = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;
  const byId = Object.fromEntries(buildPool().actors.map(a => [a.id, a]));
  const cases = buildCases().filter(c => drafts || c.reviewed);
  const startArg = args[args.indexOf('--start') + 1];
  const base = drafts && args.includes('--start') && isDay(startArg) ? { start: startArg, days: [] } : current;
  const next = extend(base, cases, today);
  writeFileSync(new URL(file.href + '.tmp'), JSON.stringify(next, null, 1) + '\n');
  renameSync(new URL(file.href + '.tmp'), file);
  const n = runway(next, today);
  console.log(`${drafts ? 'draft ' : ''}schedule: ${next.days.length} days from ${next.start}, ${n} days of fresh cases from ${today}${n < MIN_RUNWAY ? `, under ${MIN_RUNWAY}: approve more` : ''}`);
}
