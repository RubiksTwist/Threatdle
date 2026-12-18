// Draws public/images/share.png, the 1200x630 card that link previews show (og:image, twitter:image).
// Rerun after changing the logo, fonts or wording: node tools/share-image.mjs
import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const pub = p => new URL('../public/' + p, import.meta.url);
const b64 = p => readFileSync(pub(p)).toString('base64');
const font = (family, file) => `@font-face{font-family:"${family}";src:url(data:font/woff2;base64,${b64('fonts/' + file)}) format("woff2")}`;

const html = `<!doctype html><html><head><style>
${font('Special Elite', 'special-elite.woff2')}${font('Inter', 'inter.woff2')}${font('Archivo Narrow', 'archivo-narrow.woff2')}
*{box-sizing:border-box;margin:0}
body{width:1200px;height:630px;background:#14130f;display:grid;place-items:center;font-family:Inter,sans-serif}
.file{position:relative;width:1080px;height:510px;background:#ecdfc2;border-radius:10px;box-shadow:0 18px 50px rgba(0,0,0,.6);display:flex;align-items:center;gap:56px;padding:0 70px}
.file::before{content:"";position:absolute;top:-26px;left:60px;width:260px;height:34px;background:#e2d3b1;border-radius:10px 10px 0 0}
.seal{flex:none;width:250px;height:250px;border-radius:50%;background:#fff;display:grid;place-items:center;overflow:hidden;border:6px solid #1d1b16}
.seal img{width:280px;height:280px;margin:12px 0 0 -6px}
h1{font:400 104px/1 "Special Elite",monospace;color:#1d1b16;letter-spacing:-1px}
.tag{font:700 44px/1.1 "Archivo Narrow",sans-serif;color:#b3261e;margin-top:14px;text-transform:uppercase;letter-spacing:1px}
.what{font:500 27px/1.35 Inter,sans-serif;color:#5a5243;margin-top:26px;max-width:620px;text-wrap:balance}
.stamp{position:absolute;right:46px;top:34px;transform:rotate(8deg);border:4px solid #b3261e;color:#b3261e;font:400 30px/1 "Special Elite",monospace;padding:8px 16px;border-radius:4px;opacity:.85}
</style></head><body><div class="file">
<div class="seal"><img src="data:image/png;base64,${b64('images/logo.png')}" alt=""></div>
<div><h1>Threatdle</h1><p class="tag">Who hacked them?</p><p class="what">A daily guessing game about real hacking cases. Read the clues, name the hacker group.</p></div>
<p class="stamp">NEW CASE DAILY</p>
</div></body></html>`;

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 } });
await page.setContent(html);
await page.evaluate(() => document.fonts.ready);
await page.screenshot({ path: fileURLToPath(pub('images/share.png')) });
await browser.close();
console.log('wrote public/images/share.png');
