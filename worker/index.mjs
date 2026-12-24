// The Cloudflare Worker: the game API on D1, and the static site from public/.
// The answers come from build/private.json, which tools/build.mjs fetches from R2 and wrangler bundles into this code.
// It is never a static asset. Every request reaches this Worker first: www and http go to https://threatdle.com, /api/* is the game, the rest is public/.
import pool from '../data/pool.json' with { type: 'json' };
import bundle from '../build/private.json' with { type: 'json' };
import { createGame } from '../src/game.mjs';
import { solves } from './solves.mjs';
import { asset } from './assets.mjs';

const game = createGame({ pool, cases: bundle.cases, schedule: bundle.schedule });

const json = ({ status, body }) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
});

async function guess(req, store) {
  const text = await req.text();
  if (text.length > 8192) return json({ status: 413, body: { error: 'body too large' } });
  let body;
  try { body = JSON.parse(text); } catch { return json({ status: 400, body: { error: 'body must be JSON' } }); }
  return json(await game.guess(body, Date.now(), store));
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), store = solves(env.DB);
    // www and http go to https://threatdle.com. workers.dev and wrangler dev (npm run dev:drafts) are left alone.
    if (url.hostname === 'www.threatdle.com' || (url.hostname === 'threatdle.com' && url.protocol === 'http:')) {
      url.hostname = 'threatdle.com';
      url.protocol = 'https:';
      return Response.redirect(url.href, 301);
    }
    if (url.pathname === '/api/guess' && req.method === 'POST') return guess(req, store);
    if (url.pathname === '/api/today' && req.method === 'GET') return json(await game.today(url.searchParams.get('mode'), Date.now(), store));
    if (url.pathname.startsWith('/api/')) return json({ status: 404, body: { error: 'not found' } });
    return asset(req, env.ASSETS);
  },
};
