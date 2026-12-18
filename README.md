# Threatdle

A daily guessing game about real hacking cases. Each day has two cases, one per mode:

- **SOC Analyst** (easy): name the culprit from the Most Wanted roster. No guess limit; the score is the number of guesses.
- **Threat Hunter** (hard): name the culprit from every ATT&CK group, in 6 guesses.

The design contract is `docs/two-modes-design.md`.

## Working on it
- `npm test`: unit tests for the rules core, the API and the scheduler.
- `npm run check`: checks every drafted case (shape, facts, leaks, copied vendor text, the SOC Analyst elimination ladder).
- `npm run export`: rebuilds `data/pool.json`, `public/pool.json`, `data/cases.json` and `data/review.md`.
- `node tools/approve.mjs <case id> ...`, then `npm run export` and `npm run schedule`: approve reviewed cases and schedule them.
- Local play on draft cases: `npm run schedule:drafts`, then `THREATDLE_DRAFTS=1 netlify dev --offline`, then `npm run e2e` for the Playwright run at 390 and 1440 with axe. Screenshots land in `tests/screenshots/`.
- `npm run build` fetches the answers from R2 into `build/private.json` and fails unless they verify and the approved schedule covers 60 days. `THREATDLE_DRAFTS` only works under `netlify dev`.

Writing new cases: `docs/drafting-cases.md`.

## The answers stay out of git
This repo is public. Everything that ties a case or a day to its culprit is gitignored and lives only on the editors' disks and in Cloudflare R2: `data/cases.json`, `data/drafts/`, `data/review.md`, `data/schedule.json`, `data/schedule.drafts.json`, the e2e screenshots and `build/private.json`, the copy the build fetches. `data/approved.json` (case ids and hashes) is committed.

To publish, after approve, export and schedule:

```sh
export R2_ACCOUNT_ID=... R2_BUCKET=... R2_ACCESS_KEY_ID=... R2_SECRET_ACCESS_KEY=...
node tools/publish.mjs --dry-run   # prints the bundle and its sha256, uploads nothing
node tools/publish.mjs             # uploads cases + schedule to threatdle/two-modes/private.json
```

`THREATDLE_BUNDLE_KEY` overrides the object key in both publish and build. `GAME_RUNTIME_BUNDLE_KEY` is v1's key and is no longer read.

## Deploying
The site is a Cloudflare Worker named `threatdle`, configured in `wrangler.jsonc`. `worker/index.mjs` serves the API, `public/` is the static site, `public/_headers` sets the security headers, and finishes live in the D1 database `threatdle` (schema in `migrations/`). The answers are bundled into the Worker code at build time and are never a static asset.

Builds run on our machines with `npm run deploy`. Never connect this repo to Workers Builds: Cloudflare's build service costs build minutes and would need the R2 credentials.

1. Merge to `main` and check out `main` with no uncommitted changes. `npm run deploy` refuses anything else, and also refuses when `main` differs from `origin/main`.
2. Export a Cloudflare API token that can edit Workers and D1 and read R2, and the account id:

   ```sh
   export CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=...
   ```

3. To pin this deploy to one bundle, export `GAME_RUNTIME_BUNDLE_SHA256` with the sha256 that `tools/publish.mjs` printed. Leave it unset to skip the pin.
4. Run `npm run deploy`. It runs `npm run build` (bucket `threatdle-runtime`, or `R2_BUCKET`), applies new D1 migrations, then runs `wrangler deploy`.
