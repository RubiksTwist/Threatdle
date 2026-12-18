// The D1 store meets the contract netlify/lib/game.mjs relies on. Runs on a local D1 built from migrations/ by wrangler.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getPlatformProxy } from 'wrangler';
import { solves } from '../worker/solves.mjs';

const dir = mkdtempSync(join(tmpdir(), 'threatdle-d1-'));
execFileSync('npx', ['wrangler', 'd1', 'migrations', 'apply', 'threatdle', '--local', '--persist-to', dir], { stdio: 'ignore', env: { ...process.env, CI: '1' } });
const proxy = await getPlatformProxy({ persist: { path: join(dir, 'v3') }, remoteBindings: false });
after(async () => { await proxy.dispose(); rmSync(dir, { recursive: true, force: true }); });

test('list returns every key under the prefix and nothing else', async () => {
  const store = solves(proxy.env.DB);
  const inside = ['analyst/2026-12-02/player-aaaa.solved.3.1', 'analyst/2026-12-02/player-bbbb.cold.6.2', 'analyst/2026-12-02/zzzz-zzzz.solved.1.3'];
  const outside = ['analyst/2026-12-01/player-aaaa.solved.1.1', 'analyst/2026-12-03/player-aaaa.solved.1.1', 'hunter/2026-12-02/player-aaaa.solved.1.1',
    'analyst/2026-12-02', 'analyst/2026-12-020/player-aaaa.solved.1.1'];
  for (const k of [...outside, ...inside]) await store.set(k, '');
  assert.deepEqual((await store.list('analyst/2026-12-02/')).sort(), inside.sort());
  assert.deepEqual(await store.list('analyst/2026-12-04/'), []);
});

test('setting a key again neither throws nor duplicates it', async () => {
  const store = solves(proxy.env.DB), key = 'hunter/2026-12-05/player-cccc.solved.2.9';
  await store.set(key, '');
  await store.set(key, '');
  assert.deepEqual(await store.list('hunter/2026-12-05/'), [key]);
});
