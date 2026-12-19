// Local play on draft cases: writes build/private.json from data/cases.json and data/schedule.drafts.json, so wrangler dev
// serves the draft schedule. Run `npm run schedule:drafts` first. `node tools/build.mjs` puts the real bundle back.
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';

const read = p => JSON.parse(readFileSync(new URL('../' + p, import.meta.url), 'utf8'));
const bundle = { cases: read('data/cases.json').cases, schedule: read('data/schedule.drafts.json') };
mkdirSync(new URL('../build/', import.meta.url), { recursive: true });
writeFileSync(new URL('../build/private.json', import.meta.url), JSON.stringify(bundle));
console.log(`build/private.json: ${bundle.cases.length} draft cases, ${bundle.schedule.days.length} days from ${bundle.schedule.start}`);
