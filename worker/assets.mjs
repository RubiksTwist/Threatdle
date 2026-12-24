// Serves public/ through the ASSETS binding. The asset server sends HTML as bare "text/html", so this adds the charset.
export async function asset(req, assets) {
  const res = await assets.fetch(req);
  if (res.headers.get('content-type') !== 'text/html') return res;
  const out = new Response(res.body, res);
  out.headers.set('content-type', 'text/html; charset=utf-8');
  return out;
}
