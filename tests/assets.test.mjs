import { test } from 'node:test';
import assert from 'node:assert/strict';
import { asset } from '../worker/assets.mjs';

const assets = (type, init = {}) => ({ fetch: async () => new Response('body', { ...init, headers: { 'content-type': type, 'cache-control': 'max-age=60', ...init.headers } }) });
const get = new Request('https://threatdle.com/');

test('HTML pages are sent as UTF-8 with their status, body and other headers kept', async () => {
  const res = await asset(get, assets('text/html', { status: 200, headers: { etag: '"abc"' } }));
  assert.equal(res.headers.get('content-type'), 'text/html; charset=utf-8');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('etag'), '"abc"');
  assert.equal(res.headers.get('cache-control'), 'max-age=60');
  assert.equal(await res.text(), 'body');
});

test('a missing page keeps its 404 and gains the charset', async () => {
  const res = await asset(get, assets('text/html', { status: 404 }));
  assert.equal(res.status, 404);
  assert.equal(res.headers.get('content-type'), 'text/html; charset=utf-8');
});

test('other types and an HTML type that already names a charset are left alone', async () => {
  for (const type of ['text/css', 'application/javascript', 'image/png', 'text/html; charset=iso-8859-1']) {
    assert.equal((await asset(get, assets(type))).headers.get('content-type'), type);
  }
});
