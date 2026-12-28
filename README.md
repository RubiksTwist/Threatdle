# Threatdle

A daily guessing game about real hacking cases. Each day has two cases, one per mode:

- **SOC Analyst** (easy): name the culprit from the Most Wanted roster. No guess limit; the score is the number of guesses.
- **Threat Hunter** (hard): name the culprit from every ATT&CK group, in 6 guesses.

The design contract is `docs/two-modes-design.md`.

## Working on it
- `npm test`: unit tests for the rules core, the API and the scheduler.
- `npm run check`: checks every drafted case (shape, facts, leaks, copied vendor text, the SOC Analyst elimination ladder).
- `npm run export`: rebuilds `data/pool.json`, `public/pool.json`, `data/cases.json` and `data/review.md`.
- `node tools/approve.mjs <case id> ...`, then `npm run export` and `npm run schedule`: approve reviewed cases and schedule them for 365 days. When fresh cases run out, the case played longest ago repeats. New cases replace the coming repeats, never a day up to today.
- Local play on draft cases: `npm run schedule:drafts`, then `npm run dev:drafts` (writes the drafts to `build/private.json` and starts `wrangler dev` on port 8787), then `npm run e2e` for the Playwright run at 390 and 1440 with axe. Screenshots land in `tests/screenshots/`.
- `npm run build` fetches the answers from R2 into `build/private.json` and fails unless they verify and the approved schedule has a case for today. It fills the schedule with repeats for a year, so the game goes on when nothing new is published. Under 60 days of fresh cases it only warns. It also replaces a drafts bundle left by `npm run dev:drafts`.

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

GitHub Actions is the only deploy path (`.github/workflows/ci.yml`):

- Every pull request and every push to `main` runs `npm test`.
- Every push to `main` then runs `node tools/build.mjs`, applies new D1 migrations, and runs `wrangler deploy`. Deploys never overlap. A newer push replaces a deploy that is still waiting to start.
- Every Monday `.github/workflows/runway.yml` runs `node tools/build.mjs --alert`, which fails when the schedule in R2 has under 75 days of fresh cases left. It never deploys. A red run means approve and publish more cases.

Never connect this repo to Workers Builds. Cloudflare's build service costs build minutes and would need the R2 credentials. There is no deploy command for your own machine.

The deploy job needs these repository settings (**Settings > Secrets and variables > Actions**):

- Secret `CLOUDFLARE_API_TOKEN`: a token that can edit Workers and D1 and read R2.
- Variable `CLOUDFLARE_ACCOUNT_ID`: the Cloudflare account id.
- Variable `GAME_RUNTIME_BUNDLE_SHA256` (optional): pins deploys to one bundle. A deploy fails unless the bundle in R2 has this sha256. Leave it unset to skip the pin.

The deploy reads the bundle from bucket `threatdle-runtime` at the default object key. Publish with `R2_BUCKET=threatdle-runtime` and without `THREATDLE_BUNDLE_KEY`.

To ship new answers (while cases repeat, do `npm run schedule` and all three steps on the same New York day, because a later deploy would swap days that already played):

1. Run `node tools/publish.mjs`. It uploads the bundle and prints its sha256.
2. If you pin deploys, set the variable: `gh variable set GAME_RUNTIME_BUNDLE_SHA256 --body <sha256>`.
3. Merge any pull request to `main`, or re-run the deploy job of the latest `main` run: `gh run rerun <run id>`. The deploy fetches the bundle that is in R2 at that moment.
