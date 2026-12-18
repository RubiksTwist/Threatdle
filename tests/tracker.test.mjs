import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { play, possible, shownClue, homeOf, fold } from '../public/js/rules.mjs';

// Runs the tracker the way the page does: public pool facts only, and only what /api/guess returned.
const read = p => JSON.parse(readFileSync(new URL('../' + p, import.meta.url), 'utf8'));
// The cases hold the answers, so they stay out of git: a fresh clone or CI skips the tests that need them.
const server = read('data/pool.json').actors, cases = existsSync(new URL('../data/cases.json', import.meta.url)) ? read('data/cases.json').cases : null;
const needsCases = { skip: !cases && 'needs the private data/cases.json (node tools/export.mjs)' };
const serverById = Object.fromEntries(server.map(a => [a.id, a]));
const pub = read('public/pool.json').actors, byId = Object.fromEntries(pub.map(a => [a.id, a]));
function rng(seed) { let s = seed; return () => { s = (s * 1103515245 + 12345) % 2 ** 31; return s / 2 ** 31; }; }

test('shown clues never carry tool ids', () => {
  assert.deepEqual(shownClue({ kind: 'tool', text: 't', facts: { tools: ['S1'], home: 'RU' } }), { kind: 'tool', text: 't', facts: { home: 'RU' } });
});

test('on every drafted case the culprit is never ruled out, and the suspect list only shrinks', needsCases, () => {
  const R = rng(42);
  for (const kase of cases) {
    const cands = kase.mode === 'analyst' ? pub.filter(a => a.roster) : pub;
    for (let run = 0; run < 3; run++) {
      const guesses = [];
      let last = Infinity;
      for (;;) {
        const g = play(kase.mode, kase, guesses, serverById);
        if (g.status !== 'playing') break;
        const left = possible(kase.mode, cands, g.clues, g.rows, byId);
        assert.ok(left.some(a => a.id === kase.culprit), `${kase.id}: culprit ruled out after ${guesses.length} guesses`);
        assert.ok(left.length <= last, `${kase.id}: the list grew`);
        last = left.length;
        // Guess a still-possible suspect that is not the culprit while one exists, so rows pile up.
        const wrong = left.filter(a => a.id !== kase.culprit && !guesses.includes(a.id));
        guesses.push(wrong.length ? wrong[Math.floor(R() * wrong.length)].id : kase.culprit);
      }
    }
  }
});

for (const mode of ['analyst', 'hunter']) {
  test(`in ${mode} a row rules out the group guessed and the homes it disproves, and nothing else`, needsCases, () => {
    const kase = cases.find(c => c.mode === mode);
    const list = mode === 'analyst' ? pub.filter(a => a.roster) : pub;
    const clues = play(mode, kase, [], serverById).clues;
    const before = possible(mode, list, clues, [], byId);
    const wrong = before.find(a => a.id !== kase.culprit && a.home);
    const g = play(mode, kase, [wrong.id], serverById);
    const after = possible(mode, list, clues, g.rows, byId);
    const green = g.rows[0].cells.find(c => c.k === 'home').tone === 'hit', sameHome = a => homeOf(fold(a, clues)) === homeOf(wrong);
    assert.ok(after.some(a => a.id === kase.culprit) && !after.some(a => a.id === wrong.id));
    assert.ok(after.every(a => sameHome(a) === green), green ? 'only that home stays' : 'that home is out');
    assert.ok(after.length < before.length, `${before.length} -> ${after.length}`);
  });
}

test('reading the rows (the simulated ideal player) rules out a group whose own comparison would differ', needsCases, () => {
  const kase = cases.find(c => c.mode === 'hunter');
  const before = possible('hunter', pub, play('hunter', kase, [], serverById).clues, [], byId).length;
  const wrong = pub.find(a => a.id !== kase.culprit && a.home && a.type && a.since);
  const g = play('hunter', kase, [wrong.id], serverById);
  const after = possible('hunter', pub, g.clues.slice(0, 1), g.rows, byId, true);
  assert.ok(after.some(a => a.id === kase.culprit), 'the culprit stays');
  assert.ok(after.length < before - 1, `${before} -> ${after.length}`);
});
