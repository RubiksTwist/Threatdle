// The build, run by the deploy job in .github/workflows/ci.yml. Fetches the private bundle (tools/publish.mjs uploads it)
// from R2 through the Cloudflare API into build/private.json, which wrangler bundles into the Worker code. Needs
// CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID; R2_BUCKET overrides the bucket. Fails closed: nothing deploys without
// the credentials, a bundle whose sha256 matches GAME_RUNTIME_BUNDLE_SHA256 when that is set, and an approved schedule
// covering 60 days.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dayOf } from '../public/js/rules.mjs';
import { MIN_RUNWAY } from './schedule.mjs';
import { bundleKey, checkBundle, sha256 } from './publish.mjs';

try {
  const missing = ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID'].filter(k => !process.env[k]);
  if (missing.length) throw new Error(`missing ${missing.join(', ')}. Set them in the environment (see README.md).`);
  const { CLOUDFLARE_API_TOKEN: token, CLOUDFLARE_ACCOUNT_ID: account } = process.env;
  const bucket = process.env.R2_BUCKET || 'threatdle-runtime', key = bundleKey();
  const url = `https://api.cloudflare.com/client/v4/accounts/${account}/r2/buckets/${bucket}/objects/${key.split('/').map(encodeURIComponent).join('/')}`;
  const res = await fetch(url, { headers: { authorization: `Bearer ${token}` } });
  if (!res.ok) throw new Error(`r2://${bucket}/${key}: HTTP ${res.status}`);
  const text = await res.text();
  const want = process.env.GAME_RUNTIME_BUNDLE_SHA256?.trim().toLowerCase(), got = sha256(text);
  if (want && got !== want) throw new Error(`r2://${bucket}/${key} has sha256 ${got}, GAME_RUNTIME_BUNDLE_SHA256 is ${want}`);
  const today = dayOf(), n = checkBundle(JSON.parse(text), today);
  mkdirSync(new URL('../build/', import.meta.url), { recursive: true });
  writeFileSync(new URL('../build/private.json', import.meta.url), text);
  console.log(`fetched r2://${bucket}/${key} (sha256 ${got}${want ? ', pinned' : ''}); runway from ${today}: ${n} days (minimum ${MIN_RUNWAY})`);
} catch (e) {
  console.error(`build failed: ${e.message}`);
  process.exit(1);
}
