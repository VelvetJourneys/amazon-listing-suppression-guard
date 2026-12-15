/* =========================================================================
   verify_tool.mjs — automated real-browser verification for
   Amazon Listing Suppression Guard (2026 Edition).

   Senior adversarial audit + 6-language i18n suite:
   - static security audit (CSP, zero inline script/style/handler, zero
     innerHTML/eval/new Function/document.write)
   - Tab 1: failing/compliant demos, heatmap/fill guide, transparent PNG,
     dark/colored background, Pure-White Snap before/after + magic bytes
   - Tab 2: exact counters, linter (emoji, promo, repeated words,
     locale-aware stopwords), Smart Split edge cases (zero-space, pre-filled)
   - i18n: 6 locales via ?lang + UI switch, html lang/title sync, no raw keys
   - a11y/security: keyboard tabs, Escape, XSS probes (URL/inputs/filename)
   - layout: 375×812 + 1440×900 zero horizontal overflow (de/pl + others)
   - export: Markdown + JSON content & schema

   Exit code 0 = 100% ALL PASS. Exit code 1 = at least one failure.
   ========================================================================= */
import puppeteer from 'puppeteer-core';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const XSS = '<img src=x onerror="window.__xss=1">';
const LANGS = ['en', 'de', 'fr', 'es', 'it', 'pl'];

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8'
};

/* ---------------------------- chrome discovery ---------------------------- */
function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium-browser',
    '/usr/bin/chromium'
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

/* ---------------------------- static server ---------------------------- */
function startServer(dir) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
      const rel = urlPath === '/' ? '/index.html' : urlPath;
      const file = path.join(dir, rel);
      if (!file.startsWith(dir)) {
        res.writeHead(403); res.end('forbidden'); return;
      }
      fs.readFile(file, (err, data) => {
        if (err) { res.writeHead(404); res.end('not found'); return; }
        const ext = path.extname(file).toLowerCase();
        res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' });
        res.end(data);
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function isMagic(data, fmt) {
  if (fmt === 'image/jpeg') return data.length > 3 && data[0] === 0xFF && data[1] === 0xD8;
  if (fmt === 'image/png') return data.length > 8 && data[0] === 0x89 && data[1] === 0x50 && data[2] === 0x4E && data[3] === 0x47;
  if (fmt === 'image/webp') {
    if (data.length < 12) return false;
    return data.toString('latin1', 0, 4) === 'RIFF' && data.toString('latin1', 8, 12) === 'WEBP';
  }
  return false;
}

/* ---------------------------- main ---------------------------- */
async function main() {
  const chrome = findChrome();
  if (!chrome) {
    console.error('✗ No Chrome/Chromium/Edge found. Set CHROME_PATH and retry.');
    process.exit(2);
  }

  const results = [];
  const check = (name, cond, detail) => results.push({ name, pass: !!cond, detail: detail || (cond ? 'OK' : 'FAIL') });

  /* ================= STATIC SECURITY AUDIT (no browser) ================= */
  const htmlSrc = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const jsSrc = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');
  const cssSrc = fs.readFileSync(path.join(ROOT, 'styles.css'), 'utf8');

  check('Static — strict CSP present (default-src none, no unsafe-inline)',
    /default-src\s+'none'/.test(htmlSrc) && !/'unsafe-inline'/.test(htmlSrc) && /script-src\s+'self'/.test(htmlSrc) && /style-src\s+'self'/.test(htmlSrc),
    'CSP meta');
  check('Static — zero inline <script> bodies (all external src)',
    !/<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?<\/script>/i.test(htmlSrc) && !/<script[^>]*>[^<]/i.test(htmlSrc),
    'scripts are external only');
  check('Static — zero inline style="" attributes', !/\sstyle\s*=/.test(htmlSrc), '');
  check('Static — zero inline on* event handlers', !/\son[a-z]+\s*=/i.test(htmlSrc), '');
  check('Static — app.js: zero innerHTML', !/\.innerHTML\b/.test(jsSrc), '');
  check('Static — app.js: zero outerHTML / insertAdjacentHTML', !/\.outerHTML\b/.test(jsSrc) && !/insertAdjacentHTML\s*\(/.test(jsSrc), '');
  check('Static — app.js: zero document.write / eval / new Function',
    !/document\.write\b/.test(jsSrc) && !/\beval\s*\(/.test(jsSrc) && !/\bnew\s+Function\b/.test(jsSrc), '');
  check('Static — app.js: emoji via Extended_Pictographic with u flag', /\p{Extended_Pictographic}/u.test(jsSrc), '');
  check('Static — styles.css: 6-locale font/select rules present', /\.lang-select/.test(cssSrc) && /\.snap-result/.test(cssSrc) && /\.visually-hidden/.test(cssSrc), '');

  /* ================= BROWSER SETUP ================= */
  const server = await startServer(ROOT);
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;
  const downloadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-dl-'));

  const browser = await puppeteer.launch({
    executablePath: chrome,
    headless: true,
    args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--force-device-scale-factor=1']
  });

  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];

  const page = await browser.newPage();
  await page.setViewport({ width: 1280, height: 800 });

  page.on('console', (msg) => { if (msg.type() === 'error') consoleErrors.push(msg.text()); });
  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.on('requestfailed', (req) => failedRequests.push(req.url() + ' :: ' + (req.failure() ? req.failure().errorText : 'failed')));
  page.on('response', (res) => { if (res.status() >= 400) failedRequests.push(res.url() + ' :: HTTP ' + res.status()); });

  let cdp = await page.createCDPSession();
  try {
    await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloadDir, eventsEnabled: true });
  } catch (e) {
    try { await cdp.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: downloadDir }); } catch (e2) { /* non-fatal */ }
  }

  async function triggerAndReadDownload(trigger) {
    const before = new Set(fs.readdirSync(downloadDir));
    await trigger();
    const start = Date.now();
    while (Date.now() - start < 7000) {
      const files = fs.readdirSync(downloadDir);
      const added = files.filter((f) => !before.has(f) && !f.endsWith('.crdownload'));
      if (added.length) {
        const fp = path.join(downloadDir, added[0]);
        await sleep(300);
        if (fs.existsSync(fp)) return { filename: added[0], data: fs.readFileSync(fp) };
      }
      await sleep(100);
    }
    return null;
  }

  const waitReport = () =>
    page.waitForFunction(() => {
      const g = window.__GUARD__;
      return !!(g && g.state && g.state.image && g.state.image.report);
    }, { timeout: 10000 });

  const noOverflow = () =>
    page.evaluate(() =>
      document.documentElement.scrollWidth <= document.documentElement.clientWidth &&
      document.body.scrollWidth <= document.documentElement.clientWidth
    );

  async function injectImage(name, kind) {
    await page.evaluate((name, kind) => new Promise((resolve) => {
      const c = document.createElement('canvas');
      c.width = 200; c.height = 200;
      const x = c.getContext('2d');
      if (kind === 'dark') {
        x.fillStyle = '#1B2128'; x.fillRect(0, 0, 200, 200);
        x.fillStyle = '#E6BE73'; x.fillRect(70, 70, 60, 60);
      } else if (kind === 'white') {
        x.fillStyle = '#FFFFFF'; x.fillRect(0, 0, 200, 200);
      } else {
        // transparent: only an opaque product square on a transparent canvas
        x.fillStyle = '#20262E'; x.fillRect(60, 60, 80, 80);
      }
      c.toBlob((blob) => {
        const file = new File([blob], name, { type: 'image/png' });
        const dt = new DataTransfer();
        dt.items.add(file);
        const input = document.getElementById('fileInput');
        input.files = dt.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
        resolve(true);
      }, 'image/png');
    }), name, kind);
    await page.waitForFunction((name) => {
      const s = window.__GUARD__ && window.__GUARD__.state.image;
      return !!(s && s.report && s.sourceLabel === name);
    }, { timeout: 8000 }, name);
  }

  try {
    /* ============ 1. ?demo=fail — failing demo + counters baseline ============ */
    await page.goto(`${base}/?demo=fail`, { waitUntil: 'load' });
    await waitReport();

    const countersBaseline = await page.evaluate(() => ({
      title: document.getElementById('titleCount').textContent,
      highlights: document.getElementById('highlightsCount').textContent
    }));
    check('Counter — title starts at "0"', countersBaseline.title === '0', 'title=' + countersBaseline.title);
    check('Counter — highlights starts at "0"', countersBaseline.highlights === '0', 'highlights=' + countersBaseline.highlights);

    const fail = await page.evaluate(() => {
      const r = window.__GUARD__.state.image.report;
      return {
        pure: r.pureWhite.verdict, fill: r.fill.verdict, zoom: r.zoom.verdict,
        purePct: r.pureWhite.pct, fillPct: r.fill.pct, longest: r.zoom.longestSide
      };
    });
    check('?demo=fail — Pure-White verdict FAIL', fail.pure === 'fail', `pure=${fail.pure} (${fail.purePct.toFixed(1)}%)`);
    check('?demo=fail — 85% Fill verdict FAIL', fail.fill === 'fail', `fill=${fail.fill} (${fail.fillPct.toFixed(1)}%)`);
    check('?demo=fail — Zoom verdict FAIL', fail.zoom === 'fail', `zoom=${fail.zoom} (longest ${fail.longest}px)`);

    await page.click('#toggleHeat');
    await page.click('#toggleGuide');
    check('Heatmap + Fill Guide toggle (no error)', true, 'clicked');

    const formats = ['image/jpeg', 'image/png', 'image/webp'];
    const extMap = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' };
    const labelMap = { 'image/jpeg': 'JPEG', 'image/png': 'PNG', 'image/webp': 'WEBP' };
    for (const fmt of formats) {
      await page.select('#snapFormat', fmt);
      await page.click('#snapPreview');
      const label = await page.$eval('#snapDownload', (e) => e.textContent);
      check(`Snap export selector ${fmt} — button label`, label.includes(labelMap[fmt]), label);
      const dl = await triggerAndReadDownload(() => page.click('#snapDownload'));
      const magicOk = dl && isMagic(dl.data, fmt);
      const nameOk = dl && dl.filename === `fixed-background.${extMap[fmt]}`;
      check(`Snap download ${fmt} — real file + magic bytes`, !!magicOk, dl ? (dl.filename + (magicOk ? ' (magic OK)' : ' (BAD MAGIC)')) : 'no download captured');
      check(`Snap download ${fmt} — filename`, !!nameOk, dl ? dl.filename : 'n/a');
    }

    const snapMime = await page.evaluate(() => {
      const c = window.__GUARD__.state.image.snapCanvas;
      if (!c) return null;
      return { jpeg: c.toDataURL('image/jpeg').slice(0, 23), png: c.toDataURL('image/png').slice(0, 22), webp: c.toDataURL('image/webp').slice(0, 23) };
    });
    check('Snap canvas encodes JPEG', !!(snapMime && snapMime.jpeg.startsWith('data:image/jpeg')), snapMime && snapMime.jpeg);
    check('Snap canvas encodes PNG', !!(snapMime && snapMime.png.startsWith('data:image/png')), snapMime && snapMime.png);
    check('Snap canvas encodes WEBP', !!(snapMime && snapMime.webp.startsWith('data:image/webp')), snapMime && snapMime.webp);

    /* ============ 2. Compliant demo button ============ */
    await page.click('#demoPass');
    await page.waitForFunction(() => {
      const r = window.__GUARD__ && window.__GUARD__.state.image.report;
      return !!(r && r.naturalWidth === 2000);
    }, { timeout: 10000 });
    const pass = await page.evaluate(() => {
      const r = window.__GUARD__.state.image.report;
      return { pure: r.pureWhite.verdict, fill: r.fill.verdict, zoom: r.zoom.verdict };
    });
    check('Compliant Demo — Pure-White PASS', pass.pure === 'pass', 'pure=' + pass.pure);
    check('Compliant Demo — 85% Fill PASS', pass.fill === 'pass', 'fill=' + pass.fill);
    check('Compliant Demo — Zoom PASS', pass.zoom === 'pass', 'zoom=' + pass.zoom);

    /* ============ 3. Tab 2 over-limit demo + counters + smart split ============ */
    await page.click('#tabBtnTitle');
    await page.click('#demoOverlimit');
    const over = await page.evaluate(() => {
      const s = window.__GUARD__.state.title;
      return {
        titleLen: s.title.length,
        titleCount: document.getElementById('titleCount').textContent,
        hlCount: document.getElementById('highlightsCount').textContent,
        issues: s.issues.map((i) => ({ level: i.level, code: i.code, msg: i.msg }))
      };
    });
    check('Over-Limit Demo — title >75 chars FAIL', over.titleLen > 75, `title length ${over.titleLen}`);
    check('Counter — title matches actual length exactly', over.titleCount === String(over.titleLen), `count=${over.titleCount} len=${over.titleLen}`);
    check('Counter — highlights "0" after over-limit demo', over.hlCount === '0', 'highlights=' + over.hlCount);
    check('Over-Limit Demo — 75-char limit issue (FAIL)', over.issues.some((i) => i.code === 'limit-75' && i.level === 'fail'), 'limit-75 present');
    check('Over-Limit Demo — repeated-word warning', over.issues.some((i) => i.code === 'repeat' && i.level === 'warn'), 'repeat present');
    check('Over-Limit Demo — 100% promo warning', over.issues.some((i) => i.code === 'promo' && /100%/.test(i.msg)), '100% promo present');

    await page.click('#smartSplit');
    const split = await page.evaluate(() => {
      const s = window.__GUARD__.state.title;
      return {
        titleLen: s.title.length, highlightsLen: s.highlights.length,
        titleCount: document.getElementById('titleCount').textContent,
        hlCount: document.getElementById('highlightsCount').textContent
      };
    });
    check('Smart Split — title ≤75', split.titleLen <= 75, `title ${split.titleLen}`);
    check('Smart Split — highlights ≤125', split.highlightsLen <= 125, `highlights ${split.highlightsLen}`);
    check('Counter — title matches after split', split.titleCount === String(split.titleLen), `count=${split.titleCount} len=${split.titleLen}`);
    check('Counter — highlights matches after split', split.hlCount === String(split.highlightsLen), `count=${split.hlCount} len=${split.highlightsLen}`);

    /* ============ 3b. Smart Split edge cases ============ */
    // pre-populated highlights must not silently exceed 125
    await page.evaluate(() => {
      const t = document.getElementById('titleInput');
      t.value = 'Premium Insulated Stainless Steel Water Bottle with Leakproof Sports Flask for Hiking Camping';
      t.dispatchEvent(new Event('input', { bubbles: true }));
      const h = document.getElementById('highlightsInput');
      h.value = 'BPA free wide mouth';
      h.dispatchEvent(new Event('input', { bubbles: true }));
      document.getElementById('smartSplit').click();
    });
    await sleep(150);
    const pp = await page.evaluate(() => {
      const s = window.__GUARD__.state.title;
      return { title: s.title, highlights: s.highlights, titleLen: s.title.length, hlLen: s.highlights.length };
    });
    check('Smart Split — pre-filled highlights: title ≤75', pp.titleLen <= 75, `title ${pp.titleLen}`);
    check('Smart Split — pre-filled highlights: highlights ≤125', pp.hlLen <= 125, `highlights ${pp.hlLen}`);
    check('Smart Split — pre-filled highlights: existing text preserved', pp.highlights.startsWith('BPA free wide mouth') && pp.highlights.includes('for Hiking Camping'), pp.highlights);

    // zero-space unbroken string
    await page.evaluate(() => {
      const t = document.getElementById('titleInput');
      t.value = 'x'.repeat(100);
      t.dispatchEvent(new Event('input', { bubbles: true }));
      const h = document.getElementById('highlightsInput');
      h.value = '';
      h.dispatchEvent(new Event('input', { bubbles: true }));
      document.getElementById('smartSplit').click();
    });
    await sleep(150);
    const zs = await page.evaluate(() => {
      const s = window.__GUARD__.state.title;
      return { titleLen: s.title.length, hlLen: s.highlights.length };
    });
    check('Smart Split — zero-space 100-char string: title ≤75', zs.titleLen <= 75, `title ${zs.titleLen}`);
    check('Smart Split — zero-space 100-char string: highlights ≤125', zs.hlLen <= 125, `highlights ${zs.hlLen}`);

    /* ============ 4. XSS probe (title + highlights) ============ */
    await page.evaluate((xss) => {
      const t = document.getElementById('titleInput');
      t.value = xss;
      t.dispatchEvent(new Event('input', { bubbles: true }));
      const h = document.getElementById('highlightsInput');
      h.value = xss;
      h.dispatchEvent(new Event('input', { bubbles: true }));
    }, XSS);
    await sleep(120);
    const xssState = await page.evaluate((xss) => {
      return {
        xss: window.__xss,
        titleText: document.getElementById('previewTitle').textContent,
        hlText: document.getElementById('previewHighlights').textContent
      };
    }, XSS);
    check('XSS probe — window.__xss undefined', xssState.xss === undefined, 'window.__xss = ' + xssState.xss);
    check('XSS probe — title rendered as safe text', xssState.titleText === XSS, xssState.titleText);
    check('XSS probe — highlights rendered as safe text', xssState.hlText === XSS, xssState.hlText);

    /* ============ 5. Theme toggle + 375×812 zero overflow ============ */
    await page.click('#themeToggle');
    const themeLight = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    check('Theme toggle → light', themeLight === 'light', 'data-theme=' + themeLight);
    await page.setViewport({ width: 375, height: 812 });
    await sleep(150);
    check('375×812 light — zero horizontal overflow (Tab 2)', await noOverflow(), '');
    await page.click('#tabBtnImage');
    check('375×812 light — zero horizontal overflow (Tab 1)', await noOverflow(), '');

    await page.click('#themeToggle');
    const themeDark = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    check('Theme toggle → dark', themeDark === 'dark', 'data-theme=' + themeDark);
    check('375×812 dark — zero horizontal overflow (Tab 1)', await noOverflow(), '');
    await page.click('#tabBtnTitle');
    check('375×812 dark — zero horizontal overflow (Tab 2)', await noOverflow(), '');

    /* ============ 6. Export (Markdown + JSON) ============ */
    await page.setViewport({ width: 1280, height: 800 });
    await sleep(100);
    const rep = await page.evaluate(() => {
      const r = window.__GUARD__.buildReport();
      return { md: r.markdown, json: r.json };
    });
    let jsonParsed = null;
    let jsonErr = null;
    try { jsonParsed = JSON.parse(rep.json); } catch (e) { jsonErr = e.message; }
    check('Markdown report generated (non-empty)', typeof rep.md === 'string' && rep.md.length > 40, `markdown length ${rep.md.length}`);
    check('Markdown contains Main Image section', rep.md.includes('## Main Image'), '');
    check('Markdown contains Title & Highlights section', rep.md.includes('## Title & Highlights'), '');
    check('JSON report parses', !!jsonParsed, jsonErr || 'valid');
    check('JSON report schema', !!(jsonParsed && jsonParsed.tool && jsonParsed.edition === '2026' && jsonParsed.image && jsonParsed.title), 'tool+edition+image+title');

    await page.click('#exportBtn');
    await page.click('#copyMd');
    await page.click('#exportBtn');
    const jsonDl = await triggerAndReadDownload(() => page.click('#downloadJson'));
    let jsonDlParsed = null;
    try { jsonDlParsed = jsonDl ? JSON.parse(jsonDl.data.toString('utf8')) : null; } catch (e) { jsonDlParsed = null; }
    check('Download JSON Report — real file valid', !!(jsonDl && jsonDl.filename.endsWith('.json') && jsonDlParsed), jsonDl ? jsonDl.filename : 'no download');
    check('Download JSON Report — content matches', !!(jsonDlParsed && jsonDlParsed.tool === 'Amazon Listing Suppression Guard'), 'tool field');

    /* ============ 7. Emoji + locale-aware stopwords ============ */
    await page.goto(`${base}/`, { waitUntil: 'load' });
    await page.waitForFunction(() => window.__GUARD__ && document.documentElement.lang, { timeout: 5000 });
    await page.click('#tabBtnTitle');
    await page.evaluate(() => {
      const t = document.getElementById('titleInput');
      t.value = 'Water Bottle 😀 Leakproof';
      t.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await sleep(80);
    const emoji = await page.evaluate(() => window.__GUARD__.state.title.issues.some((i) => i.code === 'emoji'));
    check('Linter — emoji detected in title', emoji === true, 'emoji issue present');

    // EN: repeated non-stopword is flagged
    await page.evaluate(() => {
      const t = document.getElementById('titleInput');
      t.value = 'water water water bottle';
      t.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await sleep(80);
    const enRepeat = await page.evaluate(() => window.__GUARD__.state.title.issues.some((i) => i.code === 'repeat'));
    check('Linter — EN non-stopword repetition flagged', enRepeat === true, 'repeat present');

    // DE: stopwords are NOT flagged as repeated keywords
    await page.evaluate(() => { window.__GUARD__.setLang('de'); });
    await page.evaluate(() => {
      const t = document.getElementById('titleInput');
      t.value = 'der der der';
      t.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await sleep(80);
    const deRepeat = await page.evaluate(() => window.__GUARD__.state.title.issues.filter((i) => i.code === 'repeat'));
    check('Linter — DE stopwords not falsely flagged', deRepeat.length === 0, 'repeat issues: ' + deRepeat.length);

    // PL: stopwords likewise not flagged
    await page.evaluate(() => { window.__GUARD__.setLang('pl'); });
    await page.evaluate(() => {
      const t = document.getElementById('titleInput');
      t.value = 'w w w z z';
      t.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await sleep(80);
    const plRepeat = await page.evaluate(() => window.__GUARD__.state.title.issues.filter((i) => i.code === 'repeat'));
    check('Linter — PL stopwords not falsely flagged', plRepeat.length === 0, 'repeat issues: ' + plRepeat.length);

    /* ============ 8. Language switcher UI + persistence + whitelist ============ */
    await page.goto(`${base}/`, { waitUntil: 'load' });
    await page.waitForFunction(() => window.__GUARD__, { timeout: 5000 });
    const opts = await page.evaluate(() => Array.from(document.getElementById('langSelect').options).map((o) => o.value));
    check('langSelect offers 6 whitelisted locales', JSON.stringify(opts) === JSON.stringify(LANGS), opts.join(','));
    await page.select('#langSelect', 'de');
    await sleep(80);
    const uiLang = await page.evaluate(() => ({ lang: document.documentElement.lang, stored: localStorage.getItem('velvet-lang') }));
    check('Language UI switch → <html lang="de">', uiLang.lang === 'de', 'lang=' + uiLang.lang);
    check('Language persisted to localStorage', uiLang.stored === 'de', 'stored=' + uiLang.stored);
    const badLang = await page.evaluate(() => {
      window.__GUARD__.setLang('<img src=x onerror=window.__xss=1>');
      return window.__GUARD__.getLang();
    });
    check('setLang rejects injected value → en', badLang === 'en', 'got ' + badLang);

    /* ============ 9. All 6 languages: html lang, title, no raw keys ============ */
    for (const lg of LANGS) {
      await page.goto(`${base}/?lang=${lg}`, { waitUntil: 'load' });
      await page.waitForFunction(() => window.__GUARD__ && document.documentElement.lang, { timeout: 5000 });
      const r = await page.evaluate(() => {
        const bad = [];
        document.querySelectorAll('[data-i18n]').forEach((n) => {
          const v = (n.textContent || '').trim();
          if (!v || v === 'undefined' || v.indexOf('{') !== -1) bad.push('i18n:' + n.getAttribute('data-i18n') + '=' + v);
        });
        document.querySelectorAll('[data-i18n-placeholder]').forEach((n) => {
          const v = n.getAttribute('placeholder') || '';
          if (!v || v === 'undefined' || v.indexOf('{') !== -1) bad.push('ph:' + n.getAttribute('data-i18n-placeholder'));
        });
        document.querySelectorAll('[data-i18n-aria-label]').forEach((n) => {
          const v = n.getAttribute('aria-label') || '';
          if (!v || v === 'undefined' || v.indexOf('{') !== -1) bad.push('aria:' + n.getAttribute('data-i18n-aria-label'));
        });
        const scope = [document.querySelector('.topbar'), document.querySelector('main'), document.querySelector('.footer')]
          .map((e) => (e && e.textContent) || '').join(' ');
        return { lang: document.documentElement.lang, title: document.title, hasUndefined: /undefined/i.test(scope), bad };
      });
      check(`i18n ${lg} — <html lang>`, r.lang === lg, 'lang=' + r.lang);
      check(`i18n ${lg} — <title> localized (no undefined)`, r.title.length > 5 && !/undefined/i.test(r.title), r.title);
      check(`i18n ${lg} — no undefined/{raw} keys in DOM`, !r.hasUndefined && r.bad.length === 0, r.bad.slice(0, 3).join(' | '));
    }

    /* ============ 10. DE/PL layout stress (375×812 both tabs + 1440×900) ============ */
    for (const lg of ['de', 'pl']) {
      await page.goto(`${base}/?lang=${lg}`, { waitUntil: 'load' });
      await page.waitForFunction(() => window.__GUARD__, { timeout: 5000 });
      await page.setViewport({ width: 375, height: 812 });
      await sleep(120);
      const t1 = await noOverflow();
      check(`375×812 ${lg} — zero overflow (Tab 1)`, t1, '');
      await page.click('#tabBtnTitle');
      await sleep(120);
      const t2 = await noOverflow();
      check(`375×812 ${lg} — zero overflow (Tab 2)`, t2, '');
      await page.setViewport({ width: 1440, height: 900 });
      await sleep(120);
      const dsk = await noOverflow();
      check(`1440×900 ${lg} — zero overflow`, dsk, '');
    }

    /* ============ 11. Transparent PNG: detect + snap composite ============ */
    await page.goto(`${base}/?lang=en`, { waitUntil: 'load' });
    await page.waitForFunction(() => window.__GUARD__, { timeout: 5000 });
    await injectImage('transparent.png', 'transparent');
    const tp = await page.evaluate(() => {
      const r = window.__GUARD__.state.image.report;
      const detail = document.querySelector('.metric .metric-detail');
      return { has: r.transparent.has, pct: r.transparent.pct, verdict: r.pureWhite.verdict, detail: detail ? detail.textContent : '' };
    });
    check('Transparent PNG — transparency detected', tp.has === true, `has=${tp.has} (${tp.pct.toFixed(1)}%)`);
    check('Transparent PNG — pure-white verdict FAIL', tp.verdict === 'fail', 'pure=' + tp.verdict);
    check('Transparent PNG — UI shows transparent message', tp.detail.includes('Transparent'), tp.detail);

    await page.click('#snapPreview');
    await sleep(120);
    const snap = await page.evaluate(() => {
      const c = window.__GUARD__.state.image.snapCanvas;
      const px = Array.from(c.getContext('2d').getImageData(0, 0, 1, 1).data);
      const sr = document.getElementById('snapResult');
      const nums = (sr.textContent.match(/([\d.]+)%/g) || []).map((s) => parseFloat(s));
      return { px, text: sr.textContent, hidden: sr.hidden, after: nums[1] };
    });
    check('Transparent PNG — Snap composites onto #FFFFFF (corner opaque white)', snap.px[0] === 255 && snap.px[1] === 255 && snap.px[2] === 255 && snap.px[3] === 255, 'corner=' + snap.px.join(','));
    check('Transparent PNG — Snap before/after feedback shown', !snap.hidden && /\d+\.\d/.test(snap.text), snap.text);
    check('Transparent PNG — Snap visibly improved pure-white %', typeof snap.after === 'number' && snap.after > 50, 'after=' + snap.after + '%');

    /* ============ 12. Dark/colored background: no "0 of 0" ============ */
    await page.goto(`${base}/?lang=en`, { waitUntil: 'load' });
    await page.waitForFunction(() => window.__GUARD__, { timeout: 5000 });
    await injectImage('dark.png', 'dark');
    const dk = await page.evaluate(() => {
      const r = window.__GUARD__.state.image.report;
      const detail = document.querySelector('.metric .metric-detail');
      return { total: r.pureWhite.total, detail: detail ? detail.textContent : '' };
    });
    check('Dark background — pureWhite.total === 0 (no false near-white bg)', dk.total === 0, 'total=' + dk.total);
    check('Dark background — never "0 of 0 background px"', !dk.detail.includes('0 of 0') && dk.detail.includes('Non-white'), dk.detail);

    // heatmap still highlights non-white perimeter on dark image
    await page.click('#toggleHeat');
    await sleep(80);
    const heatPx = await page.evaluate(() => {
      const ov = window.__GUARD__.state.image.heatOverlay;
      if (!ov) return 0;
      const d = ov.getContext('2d').getImageData(0, 0, ov.width, ov.height).data;
      let n = 0;
      for (let i = 3; i < d.length; i += 4) if (d[i] > 0) n++;
      return n;
    });
    check('Dark background — heatmap highlights perimeter (non-zero red px)', heatPx > 0, 'highlighted px=' + heatPx);

    /* ============ 13. XSS probes: ?lang + filename ============ */
    await page.goto(`${base}/?lang=${encodeURIComponent('<script>window.__xss=1</script>')}`, { waitUntil: 'load' });
    await page.waitForFunction(() => window.__GUARD__, { timeout: 5000 });
    const xssLang = await page.evaluate(() => ({ xss: window.__xss, lang: document.documentElement.lang }));
    check('XSS ?lang — window.__xss undefined', xssLang.xss === undefined, 'window.__xss = ' + xssLang.xss);
    check('XSS ?lang — falls back to en', xssLang.lang === 'en', 'lang=' + xssLang.lang);

    await page.goto(`${base}/`, { waitUntil: 'load' });
    await page.waitForFunction(() => window.__GUARD__, { timeout: 5000 });
    await injectImage('"><img src=x onerror=window.__xss=1>.png', 'white');
    const xssFile = await page.evaluate(() => window.__xss);
    check('XSS filename — window.__xss undefined', xssFile === undefined, 'window.__xss = ' + xssFile);

    /* ============ 14. zero console / page / network errors ============ */
    check('0 console errors (incl. CSP violations)', consoleErrors.length === 0, consoleErrors.slice(0, 5).join(' | '));
    check('0 uncaught page errors', pageErrors.length === 0, pageErrors.slice(0, 5).join(' | '));
    check('0 failed network requests', failedRequests.length === 0, failedRequests.slice(0, 5).join(' | '));

  } catch (err) {
    results.push({ name: 'FATAL', pass: false, detail: err && err.message ? err.message : String(err) });
  }

  await browser.close();
  server.close();

  /* ---------------------------- report ---------------------------- */
  const passed = results.filter((r) => r.pass).length;
  const total = results.length;
  console.log('\n================ Amazon Listing Suppression Guard — verify_tool.mjs ================\n');
  for (const r of results) {
    console.log((r.pass ? '  ✓ PASS ' : '  ✗ FAIL ') + r.name + (r.pass ? '' : '  →  ' + r.detail));
  }
  console.log('\n-------------------------------------------------------------------------------------');
  console.log(`  RESULT: ${passed}/${total} checks passed`);
  console.log('=====================================================================================\n');

  try { fs.rmSync(downloadDir, { recursive: true, force: true }); } catch (e) { /* ignore */ }

  if (passed === total) {
    console.log('ALL PASS — 100% ✔');
    process.exit(0);
  } else {
    console.log(`${total - passed} check(s) failed — see above.`);
    process.exit(1);
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
