# Amazon Listing Suppression Guard — 2026 Edition

A **100% browser-local** Amazon listing compliance scanner, built by [Velvet Studio](https://destinations.velvetjourneys.online/work-with-me/). No backend, no upload, no analytics — your product images and titles never leave the tab.

**Live URL:** `https://velvetjourneys.github.io/amazon-listing-suppression-guard/`

## Languages — 6 locales

The full UI is localized into **EN · DE · FR · ES · IT · PL** (English, Deutsch, Français, Español, Italiano, Polski) with zero mixed-language leftovers:

- **Switcher** — a compact `<select>` in the top bar (`aria-label`), persisting the choice to `localStorage`.
- **Deep-link** — `?lang=de|fr|es|it|pl|en` (strictly whitelisted; any invalid or injected value falls back to `en`).
- **Sync** — `document.documentElement.lang` and `<title>` follow the active locale.
- **Locale-aware Tab 2 linter** — language-specific stopwords (DE `der/die/das/und/für/…`, FR `le/la/les/de/du/…`, ES `el/la/los/de/del/…`, IT `il/lo/la/di/del/…`, PL `i/w/z/na/do/…`) so normal prepositions are never false-flagged as keyword stuffing, plus EU promotional triggers (`gratis Versand`, `livraison gratuite`, `envío gratis`, `spedizione gratuita`, `darmowa dostawa`, `Rabatt`, `promocja`, …).

## What it checks

### Tab 1 — Main Image Guard (HTML5 canvas pixel audit)
- **Pure-white background audit** — perimeter band + background flood-fill from the corners, reporting exact % of pure `#FFFFFF` vs off-white (`245–254`) vs non-white (`<245`).
  - PASS `≥ 98.5%` · WARN `92–98.4%` · FAIL `< 92%` (search-suppression risk).
- **Transparent-PNG detection** — sellers who drop a PNG with `alpha < 255` background pixels get an explicit "Transparent background" warning (Amazon requires a solid opaque `#FFFFFF`, not transparency). The audit also handles dark/colored backgrounds cleanly — never a misleading "0 of 0 background px".
- **85% frame-fill calculator** — tight product bounding box, `max(width, height)` longest-dimension rule + area coverage.
  - PASS `85–100%` · WARN `80–84.9%` · FAIL `< 80%`.
- **Zoom / resolution** — PASS `≥ 1600px` longest side · WARN `1000–1599px` · FAIL `< 1000px`.
- **Format / aspect ratio / weight** — JPEG recommended, extreme `>5:1` ratios flagged, `< 10 MB` enforced.
- **2026 AI synthetic-performer disclosure** — one-click reminder of the `contains-synthetic-performer` requirement.
- **Overlays** — crimson **Pure-White Heatmap** (every non-`#FFFFFF` background pixel) and a green/red **85% Fill Guide** with dashed reference frame.
- **Pure-White Background Snap** — 100% local fixer that snaps connected background pixels above a tolerance slider (`235–254`) to exact `RGB(255,255,255)`, with **JPEG / PNG / WEBP** download. Transparent pixels are always composited onto solid `#FFFFFF` before snapping/export, and a live **`Before: X% → After Snap: Y% #FFFFFF`** readout proves the local fix worked before you download.
- **Auto-Fit 85% Frame & Export 2000×2000** — one click detects the product bounding box, scales its longest side to **87% of the frame (1740px)**, fills the canvas with pure white `#FFFFFF`, and downloads `<basename>-amazon-2000px-87pct.jpg/png/webp` with a live **Before/After** comparison — the Amazon-main-image geometry requirement in a single click.
- **Alpha / Transparency check** — any pixel with `alpha < 255` is flagged FAIL (Amazon requires an opaque background).

### Tab 2 — 75-Char Title & Item Highlights Splitter
- Live `X / 75` and `X / 125` counters with color-coded progress bars.
- **2026 Title & Claims Linter**: 75/125 limits, locale-aware non-stopword repetition, prohibited special characters, ALL-CAPS words, emoji/pictographs (`\p{Extended_Pictographic}`), leading/trailing whitespace and double spaces, promotional phrases (incl. safe `100%` regex), EU promo triggers, and Rufus / restricted-medical claims.
- **Smart Split** — moves overflow to Item Highlights at a clean word / `|` / `-` / `,` boundary without losing keywords.
- **Live 375px Amazon mobile search preview** with 2-line clamped title.

### Tab 3 — Batch Main-Image Audit (2–50 SKUs)
- Drag & drop up to **50 JPG / PNG / WEBP** images; each is processed sequentially with an event-loop yield and a live progress bar so the UI never freezes.
- Per-image verdicts (PASS / WARN / FAIL) for pure-white background, 85% fill, zoom/resolution, and transparency, in a sortable results table with a summary bar.
- Files **>25 MB** are skipped with an explicit notice; corrupt/undecodable files report a decode error rather than crashing.
- **CSV export** — UTF-8 BOM, `\r\n` line endings, and CSV Formula-Injection protection (leading `'` on `= + - @ \t \r`) for spreadsheet-safe filenames.

### Tab 4 — 249-Byte Backend Search Terms & 5-Bullet Linter
- Exact **UTF-8 byte counting** (`TextEncoder`) against Amazon's 249-byte Search Terms limit — multibyte characters (e.g. German diacritics) are counted correctly, not as 1 char each.
- **1-Click Clean & Trim** — removes commas, stopwords, title words, duplicates, ASINs, digits, and promo phrases, then trims to ≤249 bytes at a word boundary (never mid-word).
- **5-bullet Key Product Features linter** — per-bullet checks for length, ALL-CAPS, HTML, emoji, promotional phrases, and restricted/medical claims.

## 2026 policy summary

| Rule | Requirement |
|------|-------------|
| Main-image background | Pure white `RGB(255,255,255)`, ≥98.5% pure on perimeter & background |
| Product fill | Product fills ≥85% of the frame (longest dimension) |
| Zoom | Longest side ≥1600px for optimal zoom |
| Title | ≤75 characters |
| Item Highlights | ≤125 characters (new supplemental searchable field) |
| Prohibited | Promo phrases, ALL-CAPS, restricted/medical claims, special chars |
| AI content | Disclose photorealistic AI-generated people/hands |

## Privacy guarantee

Everything runs in your browser via the HTML5 Canvas API and `URL.createObjectURL`. Images are **never uploaded**; object URLs are revoked after load. The app is offline-capable and has zero external CDN dependencies.

## Run locally

```bash
# serve the directory and open index.html (any static server)
python -m http.server 8000
# open http://localhost:8000/?demo=fail  (instant failing demo)
# open http://localhost:8000/?demo=pass  (instant compliant demo)
# open http://localhost:8000/?lang=de    (German UI — de|fr|es|it|pl|en)
```

### Automated verification

```bash
npm install puppeteer-core
npm run verify
```

`verify_tool.mjs` boots a headless Chromium against a temporary local server and runs **207 assertions** across:

- **Static security** — strict CSP, zero inline `<script>`/`style=`/`on*=` handlers, zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`/`new Function`.
- **Tab 1** — failing + compliant demos, heatmap & fill guide, **transparent-PNG detection + Snap composite onto `#FFFFFF`**, dark/colored background (never "0 of 0"), Pure-White Snap `Before/After`, **Auto-Fit 85% → 2000×2000 export** (PNG magic bytes, 87% after-fill, `-amazon-2000px-87pct` filename), JPEG/PNG/WEBP magic bytes + filename.
- **Tab 2** — exact `0 → over-limit → ≤75/≤125` counter match, linter (emoji, promo, repeated words, **locale-aware stopwords**), Smart Split edge cases (zero-space string, pre-populated highlights).
- **Tab 3 Batch** — 50-file cap, >25 MB skip, hostile-filename handling, 6-image audit verdicts, summary bar, and **CSV export** (UTF-8 BOM, CRLF, formula-injection guard).
- **Tab 4 Backend** — 249-byte UTF-8 diacritic counting, Clean & Trim at word boundary, and the 5-bullet linter (ALL-CAPS / HTML / emoji / medical / promo / length) in every locale.
- **i18n** — all 6 locales via `?lang=` and UI switch, `<html lang>`/`<title>` sync, zero `undefined`/raw keys in the DOM, `375×812` + `1440×900` zero horizontal overflow across **all 6 locales × all 4 tabs**.
- **Design** — dark & light theme contrast sweep (≥4.5:1 WCAG AA) and font-size floor (≥13px) on every visible element.
- **Security probes** — XSS via `?lang`, title, highlights, and uploaded filename → `window.__xss === undefined`.
- **Export** — valid Markdown + JSON content/schema, zero console/page/network errors.
- **Independent Python verification** — `verify_python.py` re-checks the emitted artifacts with **Pillow** (2000×2000 auto-fit PNG: exact size, white corners, 84–90% fill, preserved aspect ratio) and the stdlib **csv** module (UTF-8 BOM, header, per-file verdicts, formula-injection guard), run via `spawnSync` so Node and Python agree.

## Security posture

- **Strict CSP** (no `'unsafe-inline'` for scripts or styles).
- **Zero `innerHTML`** — all user-supplied strings render via `textContent` / `createElement`.
- **ReDoS-free** — every regex is linear-time; the `100%` check uses `/\b100\s*%(?!\w)/i`.
- **Memory-safe** — images are analyzed on a capped 1200px canvas, object URLs are revoked, and canvas buffers are replaced (never accumulated) across repeated uploads.

## License

MIT — see [LICENSE](LICENSE).
