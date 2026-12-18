// Deploys threatdle to Cloudflare from this machine: build, D1 migrations, then wrangler deploy.
//   npm run deploy
// Refuses unless you are on main, with no uncommitted changes to tracked files, and main matches origin/main,
// so only reviewed code ships. Needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID (see README.md).
// Builds never run on Cloudflare: do not connect this repo to Workers Builds.
import { execFileSync } from 'node:child_process';

const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const run = (cmd, ...args) => execFileSync(cmd, args, { stdio: 'inherit' });

try {
  const branch = git('rev-parse', '--abbrev-ref', 'HEAD');
  if (branch !== 'main') throw new Error(`on ${branch}, not main`);
  if (git('status', '--porcelain', '--untracked-files=no')) throw new Error('tracked files have uncommitted changes');
  git('fetch', '-q', 'origin', 'main');
  if (git('rev-parse', 'HEAD') !== git('rev-parse', 'origin/main')) throw new Error('main does not match origin/main');
  run(process.execPath, 'tools/build.mjs');
  run('npx', 'wrangler', 'd1', 'migrations', 'apply', 'threatdle', '--remote');
  run('npx', 'wrangler', 'deploy');
} catch (e) {
  console.error(`deploy failed: ${e.message}`);
  process.exit(1);
}
