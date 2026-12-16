// Checks that every clue quote in the drafts is copied exactly from its article. check-cases.mjs cannot: the article bodies are
// not in the repo. A quote is checked against its case's article, or against source.articleId when the clue quotes another one.
//   node tools/check-quotes.mjs <bodies.jsonl.gz> [more bodies files ...]
// Bodies files are OPTIC dumps of { article_id, body_text } lines. Quotes whose article is in none of them are counted, not failed.
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { buildCases } from './export.mjs';

const files = process.argv.slice(2);
if (!files.length) { console.error('usage: node tools/check-quotes.mjs <bodies.jsonl.gz> [...]'); process.exit(1); }
const bodies = new Map();
for (const f of files)
  for (const line of gunzipSync(readFileSync(f)).toString('utf8').split('\n')) if (line) { const o = JSON.parse(line); bodies.set(o.article_id, o.body_text || ''); }

// The usual near miss: a non-breaking space or a curly quote retyped as a plain one.
const loose = s => s.normalize('NFKC').replace(/[‘’]/g, "'").replace(/[“”]/g, '"').replace(/\s+/g, ' ');
let checked = 0, missing = 0;
const bad = [];
for (const c of buildCases())
  for (const [i, k] of c.clues.entries()) {
    const body = bodies.get(k.source?.articleId || c.article);
    if (body === undefined) { missing++; continue; }
    checked++;
    const q = k.source?.quote || '';
    if (!q || !body.includes(q)) bad.push(`${c.id} clue ${i + 1}: ${!q ? 'no quote' : loose(body).includes(loose(q)) ? 'differs only in spaces or quote marks' : 'not in the article'}`);
  }
for (const b of bad) console.log(`FAIL ${b}`);
console.log(`${checked} quotes checked, ${bad.length} failing; ${missing} not checked (article not in the bodies given)`);
if (bad.length) process.exitCode = 1;
