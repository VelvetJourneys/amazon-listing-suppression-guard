/* =========================================================================
   Amazon Listing Suppression Guard — 2026 Edition (v1.2)
   100% client-side, zero-backend, zero-upload, offline-capable.

   Security invariants (audited):
   - No innerHTML anywhere. All DOM text uses textContent / createElement.
   - No inline scripts or inline style attributes (strict CSP compatible).
   - All regexes are linear-time (no nested quantifiers -> no ReDoS).
   - objectURLs are revoked after image load; canvas buffers are replaced,
     never accumulated, across repeated uploads.

   i18n (audited): 6 locales (en/de/fr/es/it/pl), ?lang= whitelist, localStorage
   persistence, documentElement.lang + <title> sync, locale-aware stopwords,
   EU promo triggers, backend term promo + medical linters.

   v1.2 modules: Auto-Fit 85% -> 2000×2000 export, Batch Image Audit (2-50 SKU,
   formula-safe CSV), 249-byte UTF-8 Backend Terms + 5-Bullet linter.
   ========================================================================= */
(function () {
  'use strict';

  /* ---------------------------- helpers ---------------------------- */
  function $(id) { return document.getElementById(id); }
  function el(tag, className, text) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function roundRect(ctx, x, y, w, h, r) {
    if (typeof ctx.roundRect === 'function') {
      ctx.beginPath();
      ctx.roundRect(x, y, w, h, r);
      return;
    }
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  /* ---------------------------- constants ---------------------------- */
  var ANALYSIS_CAP = 1200;
  var SNAP_CAP = 2000;
  var AUTOFIT_TARGET = 2000;
  var AUTOFIT_FILL = 0.87;        // longest object side = 87% of 2000 = 1740px
  var AUTOFIT_BG_THRESHOLD = 20;  // per-channel tolerance around corner ref
  var BATCH_MAX_FILES = 50;
  var BATCH_MAX_BYTES = 25 * 1024 * 1024;
  var TRANSPARENT_PIXEL = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==';
  var VERDICT_EN = { pass: 'PASS', warn: 'WARN', fail: 'FAIL' };
  var EMOJI_RE = /\p{Extended_Pictographic}/u;
  var ASIN_RE = /\bB0[A-Z0-9]{8}\b/;

  var ACRONYMS = new Set(['usb', 'led', 'bpa', 'spf', 'uv', 'lcd', 'oled', 'hdmi', 'hepa', 'usda']);
  var PROHIBITED_CHARS = ['!', '$', '?', '_', '{', '}', '^', '¬', '¦', '~', '#', '<', '>', '|', '*', ';'];
  var DELIMS = new Set([' ', '-', ',', '|']);

  var PROMO_RULES = [
    { re: /\bbest seller\b/i, label: '"best seller"' },
    { re: /\bbestseller\b/i, label: '"bestseller"' },
    { re: /\bfree shipping\b/i, label: '"free shipping"' },
    { re: /\bnumber one\b/i, label: '"number one"' },
    { re: /\btop rated\b/i, label: '"top rated"' },
    { re: /\bhot item\b/i, label: '"hot item"' },
    { re: /\bsale\b/i, label: '"sale"' },
    { re: /\bdiscount\b/i, label: '"discount"' },
    { re: /\bcheap\b/i, label: '"cheap"' },
    { re: /\bguaranteed\b/i, label: '"guaranteed"' }
  ];

  var RESTRICTED_RULES = [
    { re: /\bcures\b/i, label: '"cures"' },
    { re: /\btreats\b/i, label: '"treats"' },
    { re: /\bprevents disease\b/i, label: '"prevents disease"' },
    { re: /\bfda approved\b/i, label: '"FDA approved"' },
    { re: /\bantibacterial\b/i, label: '"antibacterial"' },
    { re: /\bantimicrobial\b/i, label: '"antimicrobial"' },
    { re: /kills\s*99\s*%/i, label: '"kills 99%"' },
    { re: /\bclinically proven\b/i, label: '"clinically proven"' }
  ];

  /* backend-term promotional words per locale (word-level) */
  var BACKEND_PROMO = {
    en: [
      { re: /\bbest\b/i, w: 'best' },
      { re: /\bbest seller\b/i, w: 'best seller' },
      { re: /\bcheap\b/i, w: 'cheap' },
      { re: /\bcheapest\b/i, w: 'cheapest' },
      { re: /\bfree shipping\b/i, w: 'free shipping' },
      { re: /\bsale\b/i, w: 'sale' },
      { re: /\bdiscount\b/i, w: 'discount' },
      { re: /\bpromotion\b/i, w: 'promotion' },
      { re: /\bnew\b/i, w: 'new' }
    ],
    de: [
      { re: /\bbeste\b/i, w: 'beste' },
      { re: /\bbillig\b/i, w: 'billig' },
      { re: /\bgratis versand\b/i, w: 'gratis Versand' },
      { re: /\bkostenloser versand\b/i, w: 'kostenloser Versand' },
      { re: /\bsale\b/i, w: 'Sale' },
      { re: /\brabatt\b/i, w: 'Rabatt' },
      { re: /\bangebot\b/i, w: 'Angebot' },
      { re: /\bneu\b/i, w: 'neu' }
    ],
    fr: [
      { re: /\bmeilleur\b/i, w: 'meilleur' },
      { re: /\bbon marché\b/i, w: 'bon marché' },
      { re: /\blivraison gratuite\b/i, w: 'livraison gratuite' },
      { re: /\bsoldes\b/i, w: 'soldes' },
      { re: /\bpromo\b/i, w: 'promo' },
      { re: /\bnouveau\b/i, w: 'nouveau' },
      { re: /\bréduction\b/i, w: 'réduction' }
    ],
    es: [
      { re: /\bmejor\b/i, w: 'mejor' },
      { re: /\bbarato\b/i, w: 'barato' },
      { re: /\benvío gratis\b/i, w: 'envío gratis' },
      { re: /\boferta\b/i, w: 'oferta' },
      { re: /\brebajas\b/i, w: 'rebajas' },
      { re: /\bnuevo\b/i, w: 'nuevo' },
      { re: /\bdescuento\b/i, w: 'descuento' }
    ],
    it: [
      { re: /\bmigliore\b/i, w: 'migliore' },
      { re: /\beconomico\b/i, w: 'economico' },
      { re: /\bspedizione gratuita\b/i, w: 'spedizione gratuita' },
      { re: /\bofferta\b/i, w: 'offerta' },
      { re: /\bsaldi\b/i, w: 'saldi' },
      { re: /\bnuovo\b/i, w: 'nuovo' },
      { re: /\bsconto\b/i, w: 'sconto' }
    ],
    pl: [
      { re: /\bnajlepszy\b/i, w: 'najlepszy' },
      { re: /\btani\b/i, w: 'tani' },
      { re: /\bdarmowa dostawa\b/i, w: 'darmowa dostawa' },
      { re: /\bpromocja\b/i, w: 'promocja' },
      { re: /\bnowy\b/i, w: 'nowy' },
      { re: /\bwyprzedaż\b/i, w: 'wyprzedaż' },
      { re: /\bzniżka\b/i, w: 'zniżka' }
    ]
  };

  /* bullet medical / guarantee triggers per locale */
  var BULLET_MEDICAL = {
    en: [
      { re: /\bcure\b/i, w: 'cure' },
      { re: /\bcures\b/i, w: 'cures' },
      { re: /\bheal\b/i, w: 'heal' },
      { re: /\btreat\b/i, w: 'treat' },
      { re: /\btreats\b/i, w: 'treats' },
      { re: /\bfda approved\b/i, w: 'FDA approved' },
      { re: /\b100% guaranteed\b/i, w: '100% guaranteed' },
      { re: /\bguaranteed\b/i, w: 'guaranteed' },
      { re: /\bprevents disease\b/i, w: 'prevents disease' }
    ],
    de: [
      { re: /\bheilt\b/i, w: 'heilt' },
      { re: /\bheilen\b/i, w: 'heilen' },
      { re: /\bbehandelt\b/i, w: 'behandelt' },
      { re: /\bbehandeln\b/i, w: 'behandeln' },
      { re: /\b100% garantiert\b/i, w: '100 % garantiert' },
      { re: /\bgarantiert\b/i, w: 'garantiert' },
      { re: /\bvorbeugt\b/i, w: 'vorbeugt' }
    ],
    fr: [
      { re: /\bguérit\b/i, w: 'guérit' },
      { re: /\bguérir\b/i, w: 'guérir' },
      { re: /\bsoigne\b/i, w: 'soigne' },
      { re: /\btraite\b/i, w: 'traite' },
      { re: /\bgaranti à 100%\b/i, w: 'garanti à 100 %' },
      { re: /\bgaranti\b/i, w: 'garanti' }
    ],
    es: [
      { re: /\bcura\b/i, w: 'cura' },
      { re: /\bsana\b/i, w: 'sana' },
      { re: /\btrata\b/i, w: 'trata' },
      { re: /\bgarantizado al 100%\b/i, w: 'garantizado al 100 %' },
      { re: /\bgarantizado\b/i, w: 'garantizado' }
    ],
    it: [
      { re: /\bcura\b/i, w: 'cura' },
      { re: /\bguarisce\b/i, w: 'guarisce' },
      { re: /\btratta\b/i, w: 'tratta' },
      { re: /\bgarantito al 100%\b/i, w: 'garantito al 100 %' },
      { re: /\bgarantito\b/i, w: 'garantito' }
    ],
    pl: [
      { re: /\bleczy\b/i, w: 'leczy' },
      { re: /\buzdrawia\b/i, w: 'uzdrawia' },
      { re: /\bgwarantowany w 100%\b/i, w: 'gwarantowany w 100 %' },
      { re: /\bgwarantowany\b/i, w: 'gwarantowany' }
    ]
  };

  /* locale-aware stopwords (accent-safe — matched with \p{L} tokenizer) */
  var STOPWORDS = {
    en: new Set(['a', 'an', 'and', 'for', 'in', 'of', 'on', 'or', 'the', 'to', 'with', 'by']),
    de: new Set(['der', 'die', 'das', 'und', 'für', 'mit', 'von', 'im', 'in', 'ein', 'eine']),
    fr: new Set(['le', 'la', 'les', 'de', 'du', 'des', 'et', 'pour', 'avec', 'en']),
    es: new Set(['el', 'la', 'los', 'las', 'de', 'del', 'y', 'para', 'con', 'en']),
    it: new Set(['il', 'lo', 'la', 'i', 'gli', 'le', 'di', 'del', 'e', 'per', 'con', 'in']),
    pl: new Set(['i', 'w', 'z', 'na', 'do', 'dla', 'o', 'od', 'po', 'ze'])
  };

  /* EU promotional phrases per locale (added on top of EN PROMO_RULES) */
  var EU_PROMO = {
    de: [
      { re: /\bgratis versand\b/i, label: '"gratis Versand"' },
      { re: /\bkostenloser versand\b/i, label: '"kostenloser Versand"' },
      { re: /\brabatt\b/i, label: '"Rabatt"' },
      { re: /\bangebot\b/i, label: '"Angebot"' }
    ],
    fr: [
      { re: /\blivraison gratuite\b/i, label: '"livraison gratuite"' }
    ],
    es: [
      { re: /\benvío gratis\b/i, label: '"envío gratis"' }
    ],
    it: [
      { re: /\bspedizione gratuita\b/i, label: '"spedizione gratuita"' }
    ],
    pl: [
      { re: /\bdarmowa dostawa\b/i, label: '"darmowa dostawa"' },
      { re: /\bpromocja\b/i, label: '"promocja"' }
    ]
  };

  /* ---------------------------- i18n ---------------------------- */
  var LOCALES = {
    en: {
      title: 'Amazon Listing Suppression Guard — 2026 Edition',
      badgeEdition: '2026 Policy Edition',
      brandSub: 'Main image pixel audit · title & backend terms linter · Velvet Studio',
      badgePrivacy: '🔒 100% Browser-Local · Zero Upload',
      themeToLight: 'Theme: Light',
      themeToDark: 'Theme: Dark',
      exportBtn: 'Export Audit',
      exportCopyMd: 'Copy Markdown Report',
      exportDownloadJson: 'Download JSON Report',
      langLabel: 'Language',
      tabImage: 'Main Image Guard',
      tabImageSub: 'Pure-White & 85% Fill Canvas Scanner',
      tabTitle: '75-Char Title & Highlights',
      tabTitleSub: '2026 Title Splitter + Mobile 375px Preview',
      tabBatch: 'Batch Image Audit',
      tabBatchSub: '2–50 SKU · CSV Export',
      tabBackend: 'Backend Terms & Bullets',
      tabBackendSub: '249-byte UTF-8 · 5-Bullet Linter',
      panel1Head: 'Main Image Compliance Scanner',
      panel1Sub: 'HTML5 canvas pixel audit of the Amazon 2026 main image policy — pure-white background, 85% frame fill, zoom resolution, transparency.',
      panel2Head: '2026 Title (≤75 Chars) & Item Highlights (≤125 Chars) Splitter',
      panel2Sub: 'Compliance linter, overflow smart-split, and a live 375px Amazon mobile search preview.',
      panelBatchHead: 'Batch Main-Image Audit (2–50 SKU)',
      panelBatchSub: 'Drag up to 50 product images for a full local pass — pure-white, fill, zoom, transparency — then export a formula-safe CSV.',
      panelBackendHead: 'Backend Search Terms & 5-Bullet Compliance',
      panelBackendSub: 'Exact UTF-8 byte counting for Amazon Search Terms (249-byte limit) plus a 5-bullet Key Product Features linter.',
      dropzoneAria: 'Upload main image',
      dzTitle: 'Drop an image here',
      dzSub: 'or click to browse · JPG, PNG, WEBP, GIF',
      demoFail: 'Load Failing Demo',
      demoFailTag: 'Off-White + 60% Fill',
      demoPass: 'Load Compliant Demo',
      demoPassTag: 'Pure White + 89% Fill',
      aiSyntheticLabel: 'Image contains photorealistic people / hands generated entirely by AI',
      aiNote1: '2026 Amazon requirement: tag metadata ',
      aiNote2: ' or tick ',
      aiNote3: 'AI-generated people',
      aiNote4: ' during upload.',
      canvasEmpty: 'Load an image to begin the audit',
      toggleHeat: 'Pure-White Heatmap',
      toggleGuide: '85% Fill Guide',
      snapHead: 'Pure-White Background Snap',
      snapBadge: '100% Local Fixer',
      snapSub1: 'Snap connected background pixels above threshold to exact ',
      snapSub2: ' — nothing ever leaves this browser.',
      snapToleranceLabel: 'Tolerance',
      snapPreviewBtn: 'Preview Pure-White Snap',
      snapFormatLabel: 'Download format',
      snapFormatJpeg: 'JPEG — 95% quality (Amazon Recommended)',
      snapFormatPng: 'PNG — Lossless #FFFFFF edges',
      snapFormatWebp: 'WEBP — 95% quality',
      snapDownloadJpeg: 'Download Fixed JPEG',
      snapDownloadPng: 'Download Fixed PNG',
      snapDownloadWebp: 'Download Fixed WEBP',
      autoFitHead: 'Auto-Fit 85% Frame & Export 2000×2000',
      autoFitBadge: 'Seller Central Ready',
      autoFitSub1: 'Auto-detect the product, scale it to 87% of the frame (1740px), and export a clean ',
      autoFitSub2: ' pure-white image.',
      autoFitFormatLabel: 'Export format',
      autoFitBtn: 'Auto-Fit 85% & Export 2000×2000',
      autoFitResultHead: 'Auto-Fit Complete — Seller Central Ready',
      autoFitFillLine: 'Fill: {before}% → {after}%',
      autoFitSizeLine: 'Size: {w0}×{h0} → 2000×2000',
      autoFitZoomLine: 'Zoom Ready: {v}',
      autoFitPureLine: 'Pure White: 100%',
      metricEmpty: 'Load an image to see compliance metrics.',
      metricPureWhite: 'Pure-White Background',
      metricFill: '85% Frame Fill',
      metricZoom: 'Zoom / Resolution',
      metricFormat: 'Format · Aspect · Weight',
      metricAlpha: 'Transparency / Alpha',
      pureWhiteValue: '{pct}% pure #FFFFFF',
      pureWhiteDetail: '{pct}% pure · {n} off/non-white of {total} background px',
      pureWhiteDarkDetail: 'Non-white perimeter ({pct}% pure #FFFFFF) · dark/colored background detected',
      pureWhiteTransparentDetail: 'Transparent background detected — Amazon requires solid #FFFFFF.',
      fillValue: '{pct}% longest dim',
      fillDetail: 'Area coverage {area}% · Amazon 85% longest-dimension rule',
      zoomDetail: 'Longest side {n} px · optimal ≥1600',
      zoomValueFail: 'Longest side {n}px — below 1000px disables Amazon Zoom (FAIL).',
      zoomValueWarn: 'Longest side {n}px — ≥1600px recommended for zoom (WARN).',
      zoomValuePass: 'Longest side {n}px — zoom enabled (PASS).',
      alphaValueSolid: 'Solid · Opaque',
      alphaValueTransparent: '{pct}% transparent',
      alphaDetailPass: 'No transparency — solid opaque background.',
      alphaDetailFail: 'Transparent / semi-transparent pixels detected — Amazon requires solid #FFFFFF. Auto-Fit / Background Snap fixes this.',
      formatDetailAspect: 'Aspect {ar} · {size}',
      formatDetailAspectExtreme: 'Aspect {ar} (extreme) · {size}',
      fieldTitleLabel: 'Product Title (Item Name)',
      fieldHighlightsLabel: 'Item Highlights (2026 Supplemental Field)',
      titlePlaceholder: 'Enter product title…',
      highlightsPlaceholder: 'Materials, features, use cases…',
      counterSuffix75: ' / 75 chars',
      counterSuffix125: ' / 125 chars',
      demoOverlimit: 'Load Over-Limit 200-Char Demo',
      smartSplit: 'Smart Split Overflow → Item Highlights',
      linterEmpty: 'No issues detected.',
      previewLabel: 'Live 375px Amazon Mobile Search Preview',
      previewTitleDefault: 'Your product title appears here',
      previewHighlightsDefault: 'Item highlights snippet',
      ctaText: 'Need compliant main images or mobile-first Amazon A+ packs in 48h?',
      ctaLink: 'Work with Velvet Studio',
      sistersText: 'Free sister tools:',
      colophon: '© 2026 Velvet Studio · MIT License · No data leaves this browser.',
      verdictPass: 'PASS',
      verdictWarn: 'WARN',
      verdictFail: 'FAIL',
      formatJpeg: 'JPEG (recommended)',
      formatPng: 'PNG',
      formatWebp: 'WEBP',
      formatGif: 'GIF',
      formatCanvas: 'Canvas (procedural)',
      toastImageFirst: 'Load an image first.',
      toastSnapApplied: 'Snap preview applied at threshold {n}.',
      toastExportFailed: 'Export failed — format unsupported.',
      toastDownloaded: 'Downloaded {file}',
      toastMarkdownCopied: 'Markdown report copied.',
      toastCopyFailed: 'Copy failed — use Export again.',
      toastJsonDownloaded: 'JSON report downloaded.',
      toastOverlimitLoaded: 'Over-limit demo loaded.',
      toastSplitApplied: 'Split applied: Title ≤75, overflow moved to Highlights.',
      toastSplitAlready: 'Title already within 75 chars.',
      toastSplitOverflow: 'Split applied, but Highlights may exceed 125 — check the limit.',
      errorUnsupportedType: 'Unsupported file type "{type}". Upload JPG, PNG, WEBP, or GIF.',
      errorDecode: 'Could not decode that image — it may be corrupt or unsupported.',
      lintLimit75: 'Exceeds 2026 75-char limit — 14-day Amazon AI auto-rewrite & suppression risk.',
      lintLimit125: 'Item Highlights exceed the 125-char limit.',
      lintRepeat: 'Repeated non-stopword "{word}" appears {n}× (>2) — vary wording to avoid keyword stuffing.',
      lintSpecial: 'Prohibited special character(s) found: {chars}.',
      lintPromo: 'Promotional phrase {phrase} detected — Amazon may suppress or auto-rewrite.',
      lintHash1: 'Promotional "#1" claim detected.',
      lint100: 'Promotional "100%" claim detected.',
      lintCaps: 'ALL CAPS word(s): {words} — avoid shouting-style title.',
      lintRestricted: 'Unverified restricted/medical claim {phrase} — requires substantiation.',
      lintEmoji: 'Emoji/pictograph(s) detected — not allowed in Amazon product titles.',
      lintTrim: 'Leading/trailing whitespace detected — trim the title.',
      lintDoubleSpace: 'Multiple consecutive spaces detected.',
      snapBeforeAfter: 'Before: {before}% → After Snap: {after}% #FFFFFF',
      batchDropAria: 'Upload batch images',
      batchDropTitle: 'Drop up to 50 images here',
      batchDropSub: 'or click to browse · JPG, PNG, WEBP',
      batchLimitNote: 'Up to 50 images · 25 MB each · 100% local',
      batchRunBtn: 'Run Batch Audit',
      batchClearBtn: 'Clear All',
      batchThFilename: 'Filename',
      batchThDimensions: 'Dimensions',
      batchThZoom: 'Zoom',
      batchThPureWhite: 'Pure-White %',
      batchThFill: 'Frame Fill %',
      batchThAlpha: 'Alpha',
      batchThVerdict: 'Verdict',
      batchEmpty: 'Add images and run the audit.',
      batchCsvBtn: 'Download Batch CSV',
      batchProgress: 'Checking {done} / {total}…',
      batchSummaryLine: 'Total {total} · Passed {pass} · Warnings {warn} · Failed {fail}',
      batchErrTooMany: 'Too many files — maximum 50 SKU. Only the first 50 were kept.',
      batchErrTooBig: '{file} exceeds 25 MB — skipped.',
      batchErrUnsupported: 'Unsupported file type — JPG, PNG or WEBP required.',
      batchErrDecode: '{file} could not be decoded — corrupt or unsupported.',
      batchNoFiles: 'Add images and run the audit.',
      batchAlphaYes: 'Yes',
      batchAlphaNo: 'No',
      batchClearDone: 'Batch cleared.',
      batchAdded: 'Added {n} image(s).',
      backendTermsLabel: 'Backend Search Terms (Search Terms)',
      backendTermsPlaceholder: 'Enter search terms separated by spaces…',
      backendBytesSuffix: '/ 249 bytes',
      backendCharsSuffix: 'chars',
      backendStatusOk: 'OK ≤ 249 bytes',
      backendStatusFail: 'FAIL — > 249 bytes (Amazon discards the whole field)',
      backendCleanBtn: '1-Click Clean & Trim to ≤ 249 Bytes',
      backendDemoFail: 'Load Failing Example',
      backendDemoClean: 'Load Clean Example',
      bulletsLabel: '5 Bullet Points (Key Product Features)',
      bulletN: 'Bullet {n}',
      bulletPlaceholder: 'Feature, material, use case…',
      bulletCharsSuffix: '/ 250 chars',
      backendLintComma: 'Commas found — Amazon separates search terms with spaces.',
      backendLintAsin: 'ASIN pattern detected: {asin}.',
      backendLintPromo: 'Promotional term {word} detected.',
      backendCleanDone: 'Cleaned & trimmed to {bytes} bytes.',
      backendCleanNoChange: 'Already within 249 bytes.',
      bulletTooLong: 'Bullet {n} is {len} chars — keep 200–250 or less.',
      bulletTooLongFail: 'Bullet {n} is {len} chars — over 500, may be truncated.',
      bulletAllCaps: 'Bullet {n}: ALL CAPS word(s) — {words}.',
      bulletHtml: 'Bullet {n}: HTML / markup not allowed.',
      bulletEmoji: 'Bullet {n}: emoji / pictographs not allowed.',
      bulletPromo: 'Bullet {n}: promotional phrase {phrase}.',
      bulletMedical: 'Bullet {n}: medical / guarantee claim {phrase}.',
      bulletOk: 'All bullets within limits.'
    },
    de: {
      title: 'Amazon Listing Suppression Guard — Ausgabe 2026',
      badgeEdition: 'Richtlinien-Ausgabe 2026',
      brandSub: 'Pixel-Audit des Hauptbildes · Titel- & Backend-Begriffs-Linter · Velvet Studio',
      badgePrivacy: '🔒 100 % lokal im Browser · Kein Upload',
      themeToLight: 'Design: Hell',
      themeToDark: 'Design: Dunkel',
      exportBtn: 'Audit exportieren',
      exportCopyMd: 'Markdown-Bericht kopieren',
      exportDownloadJson: 'JSON-Bericht herunterladen',
      langLabel: 'Sprache',
      tabImage: 'Hauptbild-Prüfung',
      tabImageSub: 'Canvas-Scanner für reines Weiß & 85 % Füllung',
      tabTitle: 'Titel (75 Z.) & Highlights',
      tabTitleSub: '2026 Titel-Splitter + Mobile 375px-Vorschau',
      tabBatch: 'Stapel-Bildprüfung',
      tabBatchSub: '2–50 SKU · CSV-Export',
      tabBackend: 'Backend-Begriffe & Aufzählungen',
      tabBackendSub: '249-Byte UTF-8 · 5-Punkte-Linter',
      panel1Head: 'Compliance-Scanner für Hauptbilder',
      panel1Sub: 'HTML5-Canvas-Pixel-Audit der Amazon-2026-Hauptbildrichtlinie — reinweißer Hintergrund, 85 % Rahmenfüllung, Zoom-Auflösung, Transparenz.',
      panel2Head: '2026 Splitter für Titel (≤75 Z.) & Item-Highlights (≤125 Z.)',
      panel2Sub: 'Compliance-Linter, intelligente Overflow-Aufteilung und eine Live-Vorschau der mobilen Amazon-Suche (375 px).',
      panelBatchHead: 'Stapel-Audit der Hauptbilder (2–50 SKU)',
      panelBatchSub: 'Bis zu 50 Produktbilder für einen vollständigen lokalen Lauf ablegen — Reinweiß, Füllung, Zoom, Transparenz — dann formelsichere CSV exportieren.',
      panelBackendHead: 'Backend-Suchbegriffe & 5-Punkte-Compliance',
      panelBackendSub: 'Exakte UTF-8-Byte-Zählung für Amazon-Suchbegriffe (249-Byte-Limit) plus ein Linter für 5 Produktmerkmale.',
      dropzoneAria: 'Hauptbild hochladen',
      dzTitle: 'Bild hier ablegen',
      dzSub: 'oder zum Durchsuchen klicken · JPG, PNG, WEBP, GIF',
      demoFail: 'Fehlerhaftes Demo laden',
      demoFailTag: 'Nicht-Weiß + 60 % Füllung',
      demoPass: 'Konformes Demo laden',
      demoPassTag: 'Reines Weiß + 89 % Füllung',
      aiSyntheticLabel: 'Bild enthält fotorealistische, vollständig von KI erzeugte Personen / Hände',
      aiNote1: '2026 Amazon-Anforderung: Metadatum ',
      aiNote2: ' taggen oder ',
      aiNote3: 'KI-generierte Personen',
      aiNote4: ' beim Upload anhaken.',
      canvasEmpty: 'Bild laden, um das Audit zu starten',
      toggleHeat: 'Reinweiß-Heatmap',
      toggleGuide: '85 %-Füllungs-Hilfe',
      snapHead: 'Reinweiß-Hintergrund-Snap',
      snapBadge: '100 % lokaler Fixer',
      snapSub1: 'Verbundene Hintergrundpixel oberhalb des Schwellwerts auf exakt ',
      snapSub2: ' setzen — nichts verlässt diesen Browser.',
      snapToleranceLabel: 'Toleranz',
      snapPreviewBtn: 'Reinweiß-Snap-Vorschau',
      snapFormatLabel: 'Download-Format',
      snapFormatJpeg: 'JPEG — 95 % Qualität (Amazon empfohlen)',
      snapFormatPng: 'PNG — verlustfreie #FFFFFF-Kanten',
      snapFormatWebp: 'WEBP — 95 % Qualität',
      snapDownloadJpeg: 'Korrigiertes JPEG herunterladen',
      snapDownloadPng: 'Korrigiertes PNG herunterladen',
      snapDownloadWebp: 'Korrigiertes WEBP herunterladen',
      autoFitHead: 'Auto-Fit 85 % Rahmen & Export 2000×2000',
      autoFitBadge: 'Bereit für Seller Central',
      autoFitSub1: 'Produkt automatisch erkennen, auf 87 % des Rahmens (1740px) skalieren und ein sauberes ',
      autoFitSub2: ' reinweißes Bild exportieren.',
      autoFitFormatLabel: 'Export-Format',
      autoFitBtn: 'Auto-Fit 85 % & Export 2000×2000',
      autoFitResultHead: 'Auto-Fit abgeschlossen — bereit für Seller Central',
      autoFitFillLine: 'Füllung: {before} % → {after} %',
      autoFitSizeLine: 'Größe: {w0}×{h0} → 2000×2000',
      autoFitZoomLine: 'Zoom bereit: {v}',
      autoFitPureLine: 'Reines Weiß: 100 %',
      metricEmpty: 'Bild laden, um Compliance-Metriken zu sehen.',
      metricPureWhite: 'Reinweißer Hintergrund',
      metricFill: '85 % Rahmenfüllung',
      metricZoom: 'Zoom / Auflösung',
      metricFormat: 'Format · Seitenverhältnis · Gewicht',
      metricAlpha: 'Transparenz / Alpha',
      pureWhiteValue: '{pct} % reines #FFFFFF',
      pureWhiteDetail: '{pct} % rein · {n} nicht-reine von {total} Hintergrundpixeln',
      pureWhiteDarkDetail: 'Nicht-weißer Rand ({pct} % reines #FFFFFF) · dunkler/farbiger Hintergrund erkannt',
      pureWhiteTransparentDetail: 'Transparenter Hintergrund erkannt — Amazon verlangt vollflächig #FFFFFF.',
      fillValue: '{pct} % längste Seite',
      fillDetail: 'Flächenabdeckung {area} % · Amazon-Regel: 85 % der längsten Seite',
      zoomDetail: 'Längste Seite {n} px · optimal ≥1600',
      zoomValueFail: 'Längste Seite {n}px — unter 1000px deaktiviert den Amazon-Zoom (FEHLER).',
      zoomValueWarn: 'Längste Seite {n}px — ≥1600px für Zoom empfohlen (HINWEIS).',
      zoomValuePass: 'Längste Seite {n}px — Zoom aktiviert (BESTANDEN).',
      alphaValueSolid: 'Solide · Deckend',
      alphaValueTransparent: '{pct} % transparent',
      alphaDetailPass: 'Keine Transparenz — solider, deckender Hintergrund.',
      alphaDetailFail: 'Transparente / halbtransparente Pixel erkannt — Amazon verlangt vollflächig #FFFFFF. Auto-Fit / Hintergrund-Snap behebt das.',
      formatDetailAspect: 'Seitenverhältnis {ar} · {size}',
      formatDetailAspectExtreme: 'Seitenverhältnis {ar} (extrem) · {size}',
      fieldTitleLabel: 'Produkttitel (Artikelname)',
      fieldHighlightsLabel: 'Item-Highlights (Ergänzungsfeld 2026)',
      titlePlaceholder: 'Produkttitel eingeben…',
      highlightsPlaceholder: 'Materialien, Merkmale, Anwendungsfälle…',
      counterSuffix75: ' / 75 Zeichen',
      counterSuffix125: ' / 125 Zeichen',
      demoOverlimit: 'Überlanges 200-Zeichen-Demo laden',
      smartSplit: 'Overflow intelligent → Item-Highlights aufteilen',
      linterEmpty: 'Keine Probleme erkannt.',
      previewLabel: 'Live-Vorschau der mobilen Amazon-Suche (375 px)',
      previewTitleDefault: 'Ihr Produkttitel erscheint hier',
      previewHighlightsDefault: 'Auszug der Item-Highlights',
      ctaText: 'Brauchen Sie konforme Hauptbilder oder mobile Amazon-A+-Pakete in 48 h?',
      ctaLink: 'Mit Velvet Studio arbeiten',
      sistersText: 'Kostenlose Schwester-Tools:',
      colophon: '© 2026 Velvet Studio · MIT-Lizenz · Keine Daten verlassen diesen Browser.',
      verdictPass: 'BESTANDEN',
      verdictWarn: 'HINWEIS',
      verdictFail: 'FEHLER',
      formatJpeg: 'JPEG (empfohlen)',
      formatPng: 'PNG',
      formatWebp: 'WEBP',
      formatGif: 'GIF',
      formatCanvas: 'Canvas (prozedural)',
      toastImageFirst: 'Bitte zuerst ein Bild laden.',
      toastSnapApplied: 'Snap-Vorschau bei Schwellwert {n} angewendet.',
      toastExportFailed: 'Export fehlgeschlagen — Format nicht unterstützt.',
      toastDownloaded: '{file} heruntergeladen',
      toastMarkdownCopied: 'Markdown-Bericht kopiert.',
      toastCopyFailed: 'Kopieren fehlgeschlagen — bitte erneut exportieren.',
      toastJsonDownloaded: 'JSON-Bericht heruntergeladen.',
      toastOverlimitLoaded: 'Überlanges Demo geladen.',
      toastSplitApplied: 'Aufteilung angewendet: Titel ≤75, Overflow in Highlights verschoben.',
      toastSplitAlready: 'Titel liegt bereits unter 75 Zeichen.',
      toastSplitOverflow: 'Aufteilung angewendet, aber Highlights könnten 125 überschreiten — Limit prüfen.',
      errorUnsupportedType: 'Nicht unterstützter Dateityp „{type}". JPG, PNG, WEBP oder GIF hochladen.',
      errorDecode: 'Bild konnte nicht dekodiert werden — möglicherweise beschädigt oder nicht unterstützt.',
      lintLimit75: 'Überschreitet das 75-Zeichen-Limit 2026 — 14 Tage Amazon-KI-Autoumschreibung & Unterdrückungsrisiko.',
      lintLimit125: 'Item-Highlights überschreiten das 125-Zeichen-Limit.',
      lintRepeat: 'Wiederholtes Nicht-Stoppwort „{word}" erscheint {n}× (>2) — Formulierung variieren.',
      lintSpecial: 'Verbotene Sonderzeichen gefunden: {chars}.',
      lintPromo: 'Werbesprache {phrase} erkannt — Amazon kann unterdrücken oder auto-umschreiben.',
      lintHash1: 'Werbesprache „#1" erkannt.',
      lint100: 'Werbesprache „100 %" erkannt.',
      lintCaps: 'VERSAL-Wort(e): {words} — Titel nicht in Versalien schreiben.',
      lintRestricted: 'Unbelegte eingeschränkte/medizinische Aussage {phrase} — Nachweis erforderlich.',
      lintEmoji: 'Emoji/Piktogramm(e) erkannt — in Amazon-Produkttiteln nicht erlaubt.',
      lintTrim: 'Führende/abschließende Leerzeichen erkannt — Titel bitte kürzen.',
      lintDoubleSpace: 'Mehrere aufeinanderfolgende Leerzeichen erkannt.',
      snapBeforeAfter: 'Vorher: {before} % → Nach Snap: {after} % #FFFFFF',
      batchDropAria: 'Stapelbilder hochladen',
      batchDropTitle: 'Bis zu 50 Bilder hier ablegen',
      batchDropSub: 'oder zum Durchsuchen klicken · JPG, PNG, WEBP',
      batchLimitNote: 'Bis zu 50 Bilder · je 25 MB · 100 % lokal',
      batchRunBtn: 'Stapel-Audit starten',
      batchClearBtn: 'Alle löschen',
      batchThFilename: 'Dateiname',
      batchThDimensions: 'Abmessungen',
      batchThZoom: 'Zoom',
      batchThPureWhite: 'Reinweiß %',
      batchThFill: 'Rahmenfüllung %',
      batchThAlpha: 'Alpha',
      batchThVerdict: 'Ergebnis',
      batchEmpty: 'Bilder hinzufügen und Audit starten.',
      batchCsvBtn: 'Stapel-CSV herunterladen',
      batchProgress: 'Prüfe {done} / {total}…',
      batchSummaryLine: 'Gesamt {total} · Bestanden {pass} · Hinweise {warn} · Fehler {fail}',
      batchErrTooMany: 'Zu viele Dateien — maximal 50 SKU. Nur die ersten 50 wurden übernommen.',
      batchErrTooBig: '{file} überschreitet 25 MB — übersprungen.',
      batchErrUnsupported: 'Nicht unterstützter Dateityp — JPG, PNG oder WEBP erforderlich.',
      batchErrDecode: '{file} konnte nicht dekodiert werden — beschädigt oder nicht unterstützt.',
      batchNoFiles: 'Bilder hinzufügen und Audit starten.',
      batchAlphaYes: 'Ja',
      batchAlphaNo: 'Nein',
      batchClearDone: 'Stapel geleert.',
      batchAdded: '{n} Bild(er) hinzugefügt.',
      backendTermsLabel: 'Backend-Suchbegriffe (Search Terms)',
      backendTermsPlaceholder: 'Suchbegriffe durch Leerzeichen getrennt eingeben…',
      backendBytesSuffix: '/ 249 Byte',
      backendCharsSuffix: 'Zeichen',
      backendStatusOk: 'OK ≤ 249 Byte',
      backendStatusFail: 'FEHLER — > 249 Byte (Amazon verwirft das gesamte Feld)',
      backendCleanBtn: '1-Klick bereinigen & auf ≤ 249 Byte kürzen',
      backendDemoFail: 'Fehlerhaftes Beispiel laden',
      backendDemoClean: 'Sauberes Beispiel laden',
      bulletsLabel: '5 Aufzählungspunkte (Key Product Features)',
      bulletN: 'Punkt {n}',
      bulletPlaceholder: 'Merkmal, Material, Anwendungsfall…',
      bulletCharsSuffix: '/ 250 Zeichen',
      backendLintComma: 'Kommas gefunden — Amazon trennt Suchbegriffe durch Leerzeichen.',
      backendLintAsin: 'ASIN-Muster erkannt: {asin}.',
      backendLintPromo: 'Werbeausdruck {word} erkannt.',
      backendCleanDone: 'Bereinigt & auf {bytes} Byte gekürzt.',
      backendCleanNoChange: 'Bereits innerhalb von 249 Byte.',
      bulletTooLong: 'Punkt {n} hat {len} Zeichen — 200–250 oder weniger verwenden.',
      bulletTooLongFail: 'Punkt {n} hat {len} Zeichen — über 500, kann gekürzt werden.',
      bulletAllCaps: 'Punkt {n}: VERSAL-Wort(e) — {words}.',
      bulletHtml: 'Punkt {n}: HTML / Markup nicht erlaubt.',
      bulletEmoji: 'Punkt {n}: Emoji / Piktogramme nicht erlaubt.',
      bulletPromo: 'Punkt {n}: Werbesprache {phrase}.',
      bulletMedical: 'Punkt {n}: medizinische / Garantie-Aussage {phrase}.',
      bulletOk: 'Alle Punkte innerhalb der Limits.'
    },
    fr: {
      title: 'Amazon Listing Suppression Guard — Édition 2026',
      badgeEdition: 'Édition règles 2026',
      brandSub: 'Audit pixel de l’image principale · Linter titre & termes backend · Velvet Studio',
      badgePrivacy: '🔒 100 % local au navigateur · Zéro envoi',
      themeToLight: 'Thème : Clair',
      themeToDark: 'Thème : Sombre',
      exportBtn: 'Exporter l’audit',
      exportCopyMd: 'Copier le rapport Markdown',
      exportDownloadJson: 'Télécharger le rapport JSON',
      langLabel: 'Langue',
      tabImage: 'Contrôle image principale',
      tabImageSub: 'Scanner canvas blanc pur & remplissage 85 %',
      tabTitle: 'Titre 75 car. & points forts',
      tabTitleSub: 'Séparateur de titre 2026 + aperçu mobile 375 px',
      tabBatch: 'Audit d’images par lot',
      tabBatchSub: '2–50 SKU · Export CSV',
      tabBackend: 'Termes backend & puces',
      tabBackendSub: '249 octets UTF-8 · Linter 5 puces',
      panel1Head: 'Scanner de conformité de l’image principale',
      panel1Sub: 'Audit pixel HTML5 canvas de la règle image principale Amazon 2026 — fond blanc pur, remplissage 85 %, résolution zoom, transparence.',
      panel2Head: 'Séparateur 2026 Titre (≤75 car.) & points forts (≤125 car.)',
      panel2Sub: 'Linter de conformité, découpage intelligent du surplus et aperçu mobile Amazon 375 px en direct.',
      panelBatchHead: 'Audit par lot des images principales (2–50 SKU)',
      panelBatchSub: 'Déposez jusqu’à 50 images produit pour un passage local complet — blanc pur, remplissage, zoom, transparence — puis exportez un CSV protégé.',
      panelBackendHead: 'Termes de recherche backend et conformité 5 puces',
      panelBackendSub: 'Comptage exact des octets UTF-8 des termes de recherche Amazon (limite 249 octets) plus un linter de 5 puces.',
      dropzoneAria: 'Importer l’image principale',
      dzTitle: 'Déposez une image ici',
      dzSub: 'ou cliquez pour parcourir · JPG, PNG, WEBP, GIF',
      demoFail: 'Charger la démo non conforme',
      demoFailTag: 'Blanc cassé + 60 % remplissage',
      demoPass: 'Charger la démo conforme',
      demoPassTag: 'Blanc pur + 89 % remplissage',
      aiSyntheticLabel: 'L’image contient des personnes / mains photoréalistes entièrement générées par IA',
      aiNote1: 'Exigence Amazon 2026 : taguer la métadonnée ',
      aiNote2: ' ou cocher ',
      aiNote3: 'personnes générées par IA',
      aiNote4: ' lors de l’envoi.',
      canvasEmpty: 'Chargez une image pour lancer l’audit',
      toggleHeat: 'Carte blanc pur',
      toggleGuide: 'Guide remplissage 85 %',
      snapHead: 'Snap fond blanc pur',
      snapBadge: 'Correcteur 100 % local',
      snapSub1: 'Mettre les pixels de fond connectés au-dessus du seuil à ',
      snapSub2: ' exactement — rien ne quitte ce navigateur.',
      snapToleranceLabel: 'Tolérance',
      snapPreviewBtn: 'Aperçu du snap blanc pur',
      snapFormatLabel: 'Format de téléchargement',
      snapFormatJpeg: 'JPEG — qualité 95 % (recommandé Amazon)',
      snapFormatPng: 'PNG — contours #FFFFFF sans perte',
      snapFormatWebp: 'WEBP — qualité 95 %',
      snapDownloadJpeg: 'Télécharger le JPEG corrigé',
      snapDownloadPng: 'Télécharger le PNG corrigé',
      snapDownloadWebp: 'Télécharger le WEBP corrigé',
      autoFitHead: 'Auto-Fit cadre 85 % & export 2000×2000',
      autoFitBadge: 'Prêt pour Seller Central',
      autoFitSub1: 'Détecter automatiquement le produit, le mettre à l’échelle à 87 % du cadre (1740px) et exporter une ',
      autoFitSub2: ' image en blanc pur.',
      autoFitFormatLabel: 'Format d’export',
      autoFitBtn: 'Auto-Fit 85 % & export 2000×2000',
      autoFitResultHead: 'Auto-Fit terminé — prêt pour Seller Central',
      autoFitFillLine: 'Remplissage : {before} % → {after} %',
      autoFitSizeLine: 'Taille : {w0}×{h0} → 2000×2000',
      autoFitZoomLine: 'Zoom prêt : {v}',
      autoFitPureLine: 'Blanc pur : 100 %',
      metricEmpty: 'Chargez une image pour voir les métriques de conformité.',
      metricPureWhite: 'Fond blanc pur',
      metricFill: 'Remplissage 85 %',
      metricZoom: 'Zoom / résolution',
      metricFormat: 'Format · Ratio · Poids',
      metricAlpha: 'Transparence / Alpha',
      pureWhiteValue: '{pct} % de #FFFFFF pur',
      pureWhiteDetail: '{pct} % pur · {n} pixels non purs sur {total} px de fond',
      pureWhiteDarkDetail: 'Périmètre non blanc ({pct} % de #FFFFFF pur) · fond sombre/coloré détecté',
      pureWhiteTransparentDetail: 'Fond transparent détecté — Amazon exige un #FFFFFF opaque.',
      fillValue: '{pct} % côté le plus long',
      fillDetail: 'Couverture de surface {area} % · règle Amazon : 85 % du côté le plus long',
      zoomDetail: 'Côté le plus long {n} px · optimal ≥1600',
      zoomValueFail: 'Côté le plus long {n}px — sous 1000px, le zoom Amazon est désactivé (ÉCHEC).',
      zoomValueWarn: 'Côté le plus long {n}px — ≥1600px recommandé pour le zoom (ATTENTION).',
      zoomValuePass: 'Côté le plus long {n}px — zoom activé (CONFORME).',
      alphaValueSolid: 'Solide · Opaque',
      alphaValueTransparent: '{pct} % transparent',
      alphaDetailPass: 'Aucune transparence — fond opaque et solide.',
      alphaDetailFail: 'Pixels transparents / semi-transparents détectés — Amazon exige un #FFFFFF opaque. Auto-Fit / Snap de fond corrige cela.',
      formatDetailAspect: 'Ratio {ar} · {size}',
      formatDetailAspectExtreme: 'Ratio {ar} (extrême) · {size}',
      fieldTitleLabel: 'Titre du produit (nom de l’article)',
      fieldHighlightsLabel: 'Points forts (champ complémentaire 2026)',
      titlePlaceholder: 'Saisir le titre du produit…',
      highlightsPlaceholder: 'Matériaux, caractéristiques, usages…',
      counterSuffix75: ' / 75 car.',
      counterSuffix125: ' / 125 car.',
      demoOverlimit: 'Charger la démo 200 caractères (hors limite)',
      smartSplit: 'Découper le surplus → points forts',
      linterEmpty: 'Aucun problème détecté.',
      previewLabel: 'Aperçu direct de la recherche mobile Amazon 375 px',
      previewTitleDefault: 'Votre titre de produit apparaît ici',
      previewHighlightsDefault: 'Extrait des points forts',
      ctaText: 'Besoin d’images principales conformes ou de packs Amazon A+ mobile en 48 h ?',
      ctaLink: 'Travailler avec Velvet Studio',
      sistersText: 'Outils compagnons gratuits :',
      colophon: '© 2026 Velvet Studio · Licence MIT · Aucune donnée ne quitte ce navigateur.',
      verdictPass: 'CONFORME',
      verdictWarn: 'ATTENTION',
      verdictFail: 'ÉCHEC',
      formatJpeg: 'JPEG (recommandé)',
      formatPng: 'PNG',
      formatWebp: 'WEBP',
      formatGif: 'GIF',
      formatCanvas: 'Canvas (procédural)',
      toastImageFirst: 'Chargez d’abord une image.',
      toastSnapApplied: 'Aperçu du snap appliqué au seuil {n}.',
      toastExportFailed: 'Échec de l’export — format non pris en charge.',
      toastDownloaded: '{file} téléchargé',
      toastMarkdownCopied: 'Rapport Markdown copié.',
      toastCopyFailed: 'Copie échouée — utilisez Exporter à nouveau.',
      toastJsonDownloaded: 'Rapport JSON téléchargé.',
      toastOverlimitLoaded: 'Démo hors limite chargée.',
      toastSplitApplied: 'Découpage appliqué : titre ≤75, surplus déplacé vers les points forts.',
      toastSplitAlready: 'Le titre est déjà dans la limite de 75 car.',
      toastSplitOverflow: 'Découpage appliqué, mais les points forts peuvent dépasser 125 — vérifiez la limite.',
      errorUnsupportedType: 'Type de fichier non pris en charge « {type} ». Importez un JPG, PNG, WEBP ou GIF.',
      errorDecode: 'Impossible de décoder cette image — elle est peut-être corrompue ou non prise en charge.',
      lintLimit75: 'Dépasse la limite de 75 car. 2026 — risque de réécriture IA automatique et de suppression sous 14 jours.',
      lintLimit125: 'Les points forts dépassent la limite de 125 car.',
      lintRepeat: 'Mot non vide « {word} » répété {n}× (>2) — variez la formulation.',
      lintSpecial: 'Caractère(s) spécial(aux) interdit(s) trouvé(s) : {chars}.',
      lintPromo: 'Formule promotionnelle {phrase} détectée — Amazon peut supprimer ou réécrire.',
      lintHash1: 'Formule promotionnelle « #1 » détectée.',
      lint100: 'Formule promotionnelle « 100 % » détectée.',
      lintCaps: 'Mot(s) en MAJUSCULES : {words} — évitez un titre criard.',
      lintRestricted: 'Allégation restreinte/médicale non vérifiée {phrase} — justification requise.',
      lintEmoji: 'Emoji/pictogramme(s) détecté(s) — non autorisés dans les titres Amazon.',
      lintTrim: 'Espaces de début/fin détectés — supprimez-les du titre.',
      lintDoubleSpace: 'Plusieurs espaces consécutifs détectés.',
      snapBeforeAfter: 'Avant : {before} % → Après snap : {after} % #FFFFFF',
      batchDropAria: 'Importer des images par lot',
      batchDropTitle: 'Déposez jusqu’à 50 images ici',
      batchDropSub: 'ou cliquez pour parcourir · JPG, PNG, WEBP',
      batchLimitNote: 'Jusqu’à 50 images · 25 Mo chacune · 100 % local',
      batchRunBtn: 'Lancer l’audit par lot',
      batchClearBtn: 'Tout effacer',
      batchThFilename: 'Nom de fichier',
      batchThDimensions: 'Dimensions',
      batchThZoom: 'Zoom',
      batchThPureWhite: 'Blanc pur %',
      batchThFill: 'Remplissage %',
      batchThAlpha: 'Alpha',
      batchThVerdict: 'Verdict',
      batchEmpty: 'Ajoutez des images et lancez l’audit.',
      batchCsvBtn: 'Télécharger le CSV du lot',
      batchProgress: 'Vérification {done} / {total}…',
      batchSummaryLine: 'Total {total} · Conformes {pass} · Avertissements {warn} · Échecs {fail}',
      batchErrTooMany: 'Trop de fichiers — maximum 50 SKU. Seuls les 50 premiers ont été conservés.',
      batchErrTooBig: '{file} dépasse 25 Mo — ignoré.',
      batchErrUnsupported: 'Type de fichier non pris en charge — JPG, PNG ou WEBP requis.',
      batchErrDecode: '{file} n’a pas pu être décodé — corrompu ou non pris en charge.',
      batchNoFiles: 'Ajoutez des images et lancez l’audit.',
      batchAlphaYes: 'Oui',
      batchAlphaNo: 'Non',
      batchClearDone: 'Lot effacé.',
      batchAdded: '{n} image(s) ajoutée(s).',
      backendTermsLabel: 'Termes de recherche backend (Search Terms)',
      backendTermsPlaceholder: 'Saisissez les termes séparés par des espaces…',
      backendBytesSuffix: '/ 249 octets',
      backendCharsSuffix: 'car.',
      backendStatusOk: 'OK ≤ 249 octets',
      backendStatusFail: 'ÉCHEC — > 249 octets (Amazon rejette tout le champ)',
      backendCleanBtn: 'Nettoyer et couper à ≤ 249 octets en 1 clic',
      backendDemoFail: 'Charger l’exemple non conforme',
      backendDemoClean: 'Charger l’exemple propre',
      bulletsLabel: '5 puces (caractéristiques clés du produit)',
      bulletN: 'Puce {n}',
      bulletPlaceholder: 'Caractéristique, matériau, usage…',
      bulletCharsSuffix: '/ 250 car.',
      backendLintComma: 'Virgules détectées — Amazon sépare les termes par des espaces.',
      backendLintAsin: 'Motif ASIN détecté : {asin}.',
      backendLintPromo: 'Terme promotionnel {word} détecté.',
      backendCleanDone: 'Nettoyé et coupé à {bytes} octets.',
      backendCleanNoChange: 'Déjà dans la limite de 249 octets.',
      bulletTooLong: 'La puce {n} fait {len} car. — gardez 200–250 ou moins.',
      bulletTooLongFail: 'La puce {n} fait {len} car. — plus de 500, peut être tronquée.',
      bulletAllCaps: 'Puce {n} : mot(s) en MAJUSCULES — {words}.',
      bulletHtml: 'Puce {n} : HTML / balisage non autorisé.',
      bulletEmoji: 'Puce {n} : emoji / pictogrammes non autorisés.',
      bulletPromo: 'Puce {n} : formule promotionnelle {phrase}.',
      bulletMedical: 'Puce {n} : allégation médicale / de garantie {phrase}.',
      bulletOk: 'Toutes les puces dans les limites.'
    },
    es: {
      title: 'Amazon Listing Suppression Guard — Edición 2026',
      badgeEdition: 'Edición normativa 2026',
      brandSub: 'Auditoría de píxeles de la imagen principal · Linter de título y términos backend · Velvet Studio',
      badgePrivacy: '🔒 100 % local en el navegador · Cero subida',
      themeToLight: 'Tema: Claro',
      themeToDark: 'Tema: Oscuro',
      exportBtn: 'Exportar auditoría',
      exportCopyMd: 'Copiar informe Markdown',
      exportDownloadJson: 'Descargar informe JSON',
      langLabel: 'Idioma',
      tabImage: 'Control de imagen principal',
      tabImageSub: 'Escáner canvas de blanco puro y relleno 85 %',
      tabTitle: 'Título (75 car.) y viñetas',
      tabTitleSub: 'Divisor de título 2026 + vista móvil 375 px',
      tabBatch: 'Auditoría de imágenes por lotes',
      tabBatchSub: '2–50 SKU · Exportación CSV',
      tabBackend: 'Términos backend y viñetas',
      tabBackendSub: '249 bytes UTF-8 · Linter de 5 viñetas',
      panel1Head: 'Escáner de conformidad de imagen principal',
      panel1Sub: 'Auditoría de píxeles HTML5 canvas de la política de imagen principal de Amazon 2026 — fondo blanco puro, relleno 85 %, resolución de zoom, transparencia.',
      panel2Head: 'Divisor 2026 de título (≤75 car.) y viñetas (≤125 car.)',
      panel2Sub: 'Linter de conformidad, división inteligente del excedente y vista previa móvil de Amazon de 375 px en vivo.',
      panelBatchHead: 'Auditoría por lotes de imágenes principales (2–50 SKU)',
      panelBatchSub: 'Arrastra hasta 50 imágenes de producto para un pase local completo — blanco puro, relleno, zoom, transparencia — y exporta un CSV seguro.',
      panelBackendHead: 'Términos de búsqueda backend y cumplimiento de 5 viñetas',
      panelBackendSub: 'Conteo exacto de bytes UTF-8 para términos de búsqueda de Amazon (límite de 249 bytes) más un linter de 5 viñetas.',
      dropzoneAria: 'Subir imagen principal',
      dzTitle: 'Suelta una imagen aquí',
      dzSub: 'o haz clic para explorar · JPG, PNG, WEBP, GIF',
      demoFail: 'Cargar demo no conforme',
      demoFailTag: 'Blanco roto + 60 % relleno',
      demoPass: 'Cargar demo conforme',
      demoPassTag: 'Blanco puro + 89 % relleno',
      aiSyntheticLabel: 'La imagen contiene personas / manos fotorrealistas generadas íntegramente por IA',
      aiNote1: 'Requisito Amazon 2026: etiquetar el metadato ',
      aiNote2: ' o marcar ',
      aiNote3: 'personas generadas por IA',
      aiNote4: ' al subir.',
      canvasEmpty: 'Carga una imagen para iniciar la auditoría',
      toggleHeat: 'Mapa de blanco puro',
      toggleGuide: 'Guía de relleno 85 %',
      snapHead: 'Ajuste de fondo blanco puro',
      snapBadge: 'Corrector 100 % local',
      snapSub1: 'Ajustar los píxeles de fondo conectados por encima del umbral a ',
      snapSub2: ' exacto — nada sale de este navegador.',
      snapToleranceLabel: 'Tolerancia',
      snapPreviewBtn: 'Vista previa del ajuste blanco puro',
      snapFormatLabel: 'Formato de descarga',
      snapFormatJpeg: 'JPEG — calidad 95 % (recomendado por Amazon)',
      snapFormatPng: 'PNG — bordes #FFFFFF sin pérdida',
      snapFormatWebp: 'WEBP — calidad 95 %',
      snapDownloadJpeg: 'Descargar JPEG corregido',
      snapDownloadPng: 'Descargar PNG corregido',
      snapDownloadWebp: 'Descargar WEBP corregido',
      autoFitHead: 'Autoajuste al 85 % y exportación 2000×2000',
      autoFitBadge: 'Listo para Seller Central',
      autoFitSub1: 'Detectar el producto automáticamente, escalarlo al 87 % del marco (1740px) y exportar una ',
      autoFitSub2: ' imagen en blanco puro.',
      autoFitFormatLabel: 'Formato de exportación',
      autoFitBtn: 'Autoajuste 85 % y exportar 2000×2000',
      autoFitResultHead: 'Autoajuste completo — listo para Seller Central',
      autoFitFillLine: 'Relleno: {before} % → {after} %',
      autoFitSizeLine: 'Tamaño: {w0}×{h0} → 2000×2000',
      autoFitZoomLine: 'Zoom listo: {v}',
      autoFitPureLine: 'Blanco puro: 100 %',
      metricEmpty: 'Carga una imagen para ver las métricas de conformidad.',
      metricPureWhite: 'Fondo blanco puro',
      metricFill: 'Relleno del 85 %',
      metricZoom: 'Zoom / resolución',
      metricFormat: 'Formato · Proporción · Peso',
      metricAlpha: 'Transparencia / Alfa',
      pureWhiteValue: '{pct} % de #FFFFFF puro',
      pureWhiteDetail: '{pct} % puro · {n} píxeles no puros de {total} px de fondo',
      pureWhiteDarkDetail: 'Perímetro no blanco ({pct} % de #FFFFFF puro) · fondo oscuro/de color detectado',
      pureWhiteTransparentDetail: 'Fondo transparente detectado — Amazon exige un #FFFFFF sólido.',
      fillValue: '{pct} % lado más largo',
      fillDetail: 'Cobertura de área {area} % · regla Amazon: 85 % del lado más largo',
      zoomDetail: 'Lado más largo {n} px · óptimo ≥1600',
      zoomValueFail: 'Lado más largo {n}px — por debajo de 1000px se desactiva el zoom de Amazon (FALLO).',
      zoomValueWarn: 'Lado más largo {n}px — se recomienda ≥1600px para el zoom (AVISO).',
      zoomValuePass: 'Lado más largo {n}px — zoom activado (APROBADO).',
      alphaValueSolid: 'Sólido · Opaco',
      alphaValueTransparent: '{pct} % transparente',
      alphaDetailPass: 'Sin transparencia — fondo opaco sólido.',
      alphaDetailFail: 'Píxeles transparentes / semitransparentes detectados — Amazon exige #FFFFFF sólido. Autoajuste / Ajuste de fondo lo corrige.',
      formatDetailAspect: 'Proporción {ar} · {size}',
      formatDetailAspectExtreme: 'Proporción {ar} (extrema) · {size}',
      fieldTitleLabel: 'Título del producto (nombre del artículo)',
      fieldHighlightsLabel: 'Viñetas (campo complementario 2026)',
      titlePlaceholder: 'Introduce el título del producto…',
      highlightsPlaceholder: 'Materiales, características, usos…',
      counterSuffix75: ' / 75 car.',
      counterSuffix125: ' / 125 car.',
      demoOverlimit: 'Cargar demo de 200 caracteres (fuera de límite)',
      smartSplit: 'Dividir excedente → viñetas',
      linterEmpty: 'No se detectaron problemas.',
      previewLabel: 'Vista previa en vivo de búsqueda móvil Amazon 375 px',
      previewTitleDefault: 'Aquí aparece el título de tu producto',
      previewHighlightsDefault: 'Fragmento de viñetas',
      ctaText: '¿Necesitas imágenes principales conformes o packs Amazon A+ móvil en 48 h?',
      ctaLink: 'Trabajar con Velvet Studio',
      sistersText: 'Herramientas hermanas gratuitas:',
      colophon: '© 2026 Velvet Studio · Licencia MIT · Ningún dato sale de este navegador.',
      verdictPass: 'APROBADO',
      verdictWarn: 'AVISO',
      verdictFail: 'FALLO',
      formatJpeg: 'JPEG (recomendado)',
      formatPng: 'PNG',
      formatWebp: 'WEBP',
      formatGif: 'GIF',
      formatCanvas: 'Canvas (procedural)',
      toastImageFirst: 'Carga primero una imagen.',
      toastSnapApplied: 'Ajuste aplicado con umbral {n}.',
      toastExportFailed: 'Error de exportación — formato no compatible.',
      toastDownloaded: '{file} descargado',
      toastMarkdownCopied: 'Informe Markdown copiado.',
      toastCopyFailed: 'Copia fallida — usa Exportar de nuevo.',
      toastJsonDownloaded: 'Informe JSON descargado.',
      toastOverlimitLoaded: 'Demo fuera de límite cargada.',
      toastSplitApplied: 'División aplicada: título ≤75, excedente movido a viñetas.',
      toastSplitAlready: 'El título ya está dentro del límite de 75 car.',
      toastSplitOverflow: 'División aplicada, pero las viñetas pueden superar 125 — revisa el límite.',
      errorUnsupportedType: 'Tipo de archivo no compatible « {type} ». Sube JPG, PNG, WEBP o GIF.',
      errorDecode: 'No se pudo decodificar la imagen — puede estar dañada o no ser compatible.',
      lintLimit75: 'Supera el límite de 75 car. de 2026 — riesgo de reescritura IA automática y supresión en 14 días.',
      lintLimit125: 'Las viñetas superan el límite de 125 car.',
      lintRepeat: 'Palabra no vacía « {word} » repetida {n}× (>2) — varía la redacción.',
      lintSpecial: 'Carácter(es) especial(es) prohibido(s): {chars}.',
      lintPromo: 'Frase promocional {phrase} detectada — Amazon puede suprimir o reescribir.',
      lintHash1: 'Frase promocional « #1 » detectada.',
      lint100: 'Frase promocional « 100 % » detectada.',
      lintCaps: 'Palabra(s) en MAYÚSCULAS: {words} — evita un título gritón.',
      lintRestricted: 'Afirmación restringida/médica no verificada {phrase} — requiere justificación.',
      lintEmoji: 'Emoji/pictograma(s) detectado(s) — no permitidos en títulos de Amazon.',
      lintTrim: 'Espacios iniciales/finales detectados — recorta el título.',
      lintDoubleSpace: 'Varios espacios consecutivos detectados.',
      snapBeforeAfter: 'Antes: {before} % → Después del ajuste: {after} % #FFFFFF',
      batchDropAria: 'Subir imágenes por lotes',
      batchDropTitle: 'Suelta hasta 50 imágenes aquí',
      batchDropSub: 'o haz clic para explorar · JPG, PNG, WEBP',
      batchLimitNote: 'Hasta 50 imágenes · 25 MB cada una · 100 % local',
      batchRunBtn: 'Ejecutar auditoría por lotes',
      batchClearBtn: 'Borrar todo',
      batchThFilename: 'Nombre de archivo',
      batchThDimensions: 'Dimensiones',
      batchThZoom: 'Zoom',
      batchThPureWhite: 'Blanco puro %',
      batchThFill: 'Relleno %',
      batchThAlpha: 'Alfa',
      batchThVerdict: 'Veredicto',
      batchEmpty: 'Añade imágenes y ejecuta la auditoría.',
      batchCsvBtn: 'Descargar CSV del lote',
      batchProgress: 'Comprobando {done} / {total}…',
      batchSummaryLine: 'Total {total} · Aprobados {pass} · Avisos {warn} · Fallos {fail}',
      batchErrTooMany: 'Demasiados archivos — máximo 50 SKU. Solo se conservaron los primeros 50.',
      batchErrTooBig: '{file} supera 25 MB — omitido.',
      batchErrUnsupported: 'Tipo de archivo no compatible — se requiere JPG, PNG o WEBP.',
      batchErrDecode: '{file} no se pudo decodificar — dañado o no compatible.',
      batchNoFiles: 'Añade imágenes y ejecuta la auditoría.',
      batchAlphaYes: 'Sí',
      batchAlphaNo: 'No',
      batchClearDone: 'Lote borrado.',
      batchAdded: '{n} imagen(es) añadida(s).',
      backendTermsLabel: 'Términos de búsqueda backend (Search Terms)',
      backendTermsPlaceholder: 'Introduce términos separados por espacios…',
      backendBytesSuffix: '/ 249 bytes',
      backendCharsSuffix: 'car.',
      backendStatusOk: 'OK ≤ 249 bytes',
      backendStatusFail: 'FALLO — > 249 bytes (Amazon descarta todo el campo)',
      backendCleanBtn: 'Limpiar y recortar a ≤ 249 bytes en 1 clic',
      backendDemoFail: 'Cargar ejemplo fallido',
      backendDemoClean: 'Cargar ejemplo limpio',
      bulletsLabel: '5 viñetas (características clave del producto)',
      bulletN: 'Viñeta {n}',
      bulletPlaceholder: 'Característica, material, uso…',
      bulletCharsSuffix: '/ 250 car.',
      backendLintComma: 'Comas encontradas — Amazon separa los términos con espacios.',
      backendLintAsin: 'Patrón ASIN detectado: {asin}.',
      backendLintPromo: 'Término promocional {word} detectado.',
      backendCleanDone: 'Limpiado y recortado a {bytes} bytes.',
      backendCleanNoChange: 'Ya está dentro de los 249 bytes.',
      bulletTooLong: 'La viñeta {n} tiene {len} car. — usa 200–250 o menos.',
      bulletTooLongFail: 'La viñeta {n} tiene {len} car. — más de 500, puede truncarse.',
      bulletAllCaps: 'Viñeta {n}: palabra(s) en MAYÚSCULAS — {words}.',
      bulletHtml: 'Viñeta {n}: HTML / marcado no permitido.',
      bulletEmoji: 'Viñeta {n}: emoji / pictogramas no permitidos.',
      bulletPromo: 'Viñeta {n}: frase promocional {phrase}.',
      bulletMedical: 'Viñeta {n}: afirmación médica / de garantía {phrase}.',
      bulletOk: 'Todas las viñetas dentro de los límites.'
    },
    it: {
      title: 'Amazon Listing Suppression Guard — Edizione 2026',
      badgeEdition: 'Edizione normativa 2026',
      brandSub: 'Audit pixel dell’immagine principale · Linter titolo e termini backend · Velvet Studio',
      badgePrivacy: '🔒 100 % locale nel browser · Zero upload',
      themeToLight: 'Tema: Chiaro',
      themeToDark: 'Tema: Scuro',
      exportBtn: 'Esporta audit',
      exportCopyMd: 'Copia report Markdown',
      exportDownloadJson: 'Scarica report JSON',
      langLabel: 'Lingua',
      tabImage: 'Controllo immagine principale',
      tabImageSub: 'Scanner canvas bianco puro e riempimento 85 %',
      tabTitle: 'Titolo 75 car. e punti salienti',
      tabTitleSub: 'Divisore titolo 2026 + anteprima mobile 375 px',
      tabBatch: 'Verifica immagini in batch',
      tabBatchSub: '2–50 SKU · Esportazione CSV',
      tabBackend: 'Termini backend e punti elenco',
      tabBackendSub: '249 byte UTF-8 · Linter 5 punti',
      panel1Head: 'Scanner di conformità immagine principale',
      panel1Sub: 'Audit pixel HTML5 canvas della policy immagine principale Amazon 2026 — sfondo bianco puro, riempimento 85 %, risoluzione zoom, trasparenza.',
      panel2Head: 'Divisore 2026 titolo (≤75 car.) e punti salienti (≤125 car.)',
      panel2Sub: 'Linter di conformità, divisione intelligente dell’eccedenza e anteprima mobile Amazon 375 px in tempo reale.',
      panelBatchHead: 'Audit in batch delle immagini principali (2–50 SKU)',
      panelBatchSub: 'Trascina fino a 50 immagini prodotto per un controllo locale completo — bianco puro, riempimento, zoom, trasparenza — poi esporta un CSV sicuro.',
      panelBackendHead: 'Termini di ricerca backend e conformità 5 punti',
      panelBackendSub: 'Conteggio esatto dei byte UTF-8 per i termini di ricerca Amazon (limite 249 byte) più un linter di 5 punti.',
      dropzoneAria: 'Carica immagine principale',
      dzTitle: 'Trascina qui un’immagine',
      dzSub: 'o clicca per sfogliare · JPG, PNG, WEBP, GIF',
      demoFail: 'Carica demo non conforme',
      demoFailTag: 'Bianco sporco + 60 % riempimento',
      demoPass: 'Carica demo conforme',
      demoPassTag: 'Bianco puro + 89 % riempimento',
      aiSyntheticLabel: 'L’immagine contiene persone / mani fotorealistiche generate interamente da IA',
      aiNote1: 'Requisito Amazon 2026: taggare il metadato ',
      aiNote2: ' o spuntare ',
      aiNote3: 'persone generate da IA',
      aiNote4: ' durante il caricamento.',
      canvasEmpty: 'Carica un’immagine per avviare l’audit',
      toggleHeat: 'Mappa bianco puro',
      toggleGuide: 'Guida riempimento 85 %',
      snapHead: 'Snap sfondo bianco puro',
      snapBadge: 'Correttore 100 % locale',
      snapSub1: 'Porta i pixel di sfondo connessi sopra la soglia a ',
      snapSub2: ' esatto — nulla lascia questo browser.',
      snapToleranceLabel: 'Tolleranza',
      snapPreviewBtn: 'Anteprima snap bianco puro',
      snapFormatLabel: 'Formato di download',
      snapFormatJpeg: 'JPEG — qualità 95 % (consigliato Amazon)',
      snapFormatPng: 'PNG — bordi #FFFFFF senza perdita',
      snapFormatWebp: 'WEBP — qualità 95 %',
      snapDownloadJpeg: 'Scarica JPEG corretto',
      snapDownloadPng: 'Scarica PNG corretto',
      snapDownloadWebp: 'Scarica WEBP corretto',
      autoFitHead: 'Auto-Fit cornice 85 % ed esportazione 2000×2000',
      autoFitBadge: 'Pronto per Seller Central',
      autoFitSub1: 'Rileva automaticamente il prodotto, portalo all’87 % della cornice (1740px) ed esporta un’',
      autoFitSub2: ' immagine in bianco puro.',
      autoFitFormatLabel: 'Formato di esportazione',
      autoFitBtn: 'Auto-Fit 85 % ed esporta 2000×2000',
      autoFitResultHead: 'Auto-Fit completato — pronto per Seller Central',
      autoFitFillLine: 'Riempimento: {before} % → {after} %',
      autoFitSizeLine: 'Dimensioni: {w0}×{h0} → 2000×2000',
      autoFitZoomLine: 'Zoom pronto: {v}',
      autoFitPureLine: 'Bianco puro: 100 %',
      metricEmpty: 'Carica un’immagine per vedere le metriche di conformità.',
      metricPureWhite: 'Sfondo bianco puro',
      metricFill: 'Riempimento 85 %',
      metricZoom: 'Zoom / risoluzione',
      metricFormat: 'Formato · Proporzioni · Peso',
      metricAlpha: 'Trasparenza / Alpha',
      pureWhiteValue: '{pct} % di #FFFFFF puro',
      pureWhiteDetail: '{pct} % puro · {n} pixel non puri su {total} px di sfondo',
      pureWhiteDarkDetail: 'Perimetro non bianco ({pct} % di #FFFFFF puro) · sfondo scuro/colorato rilevato',
      pureWhiteTransparentDetail: 'Sfondo trasparente rilevato — Amazon richiede un #FFFFFF pieno.',
      fillValue: '{pct} % lato più lungo',
      fillDetail: 'Copertura area {area} % · regola Amazon: 85 % del lato più lungo',
      zoomDetail: 'Lato più lungo {n} px · ottimale ≥1600',
      zoomValueFail: 'Lato più lungo {n}px — sotto 1000px disabilita lo zoom Amazon (ERRORE).',
      zoomValueWarn: 'Lato più lungo {n}px — consigliati ≥1600px per lo zoom (AVVISO).',
      zoomValuePass: 'Lato più lungo {n}px — zoom attivato (CONFORME).',
      alphaValueSolid: 'Solido · Opaco',
      alphaValueTransparent: '{pct} % trasparente',
      alphaDetailPass: 'Nessuna trasparenza — sfondo opaco pieno.',
      alphaDetailFail: 'Pixel trasparenti / semi-trasparenti rilevati — Amazon richiede #FFFFFF pieno. Auto-Fit / Snap sfondo lo corregge.',
      formatDetailAspect: 'Proporzioni {ar} · {size}',
      formatDetailAspectExtreme: 'Proporzioni {ar} (estreme) · {size}',
      fieldTitleLabel: 'Titolo del prodotto (nome articolo)',
      fieldHighlightsLabel: 'Punti salienti (campo supplementare 2026)',
      titlePlaceholder: 'Inserisci il titolo del prodotto…',
      highlightsPlaceholder: 'Materiali, caratteristiche, usi…',
      counterSuffix75: ' / 75 car.',
      counterSuffix125: ' / 125 car.',
      demoOverlimit: 'Carica demo 200 caratteri (oltre limite)',
      smartSplit: 'Dividi eccedenza → punti salienti',
      linterEmpty: 'Nessun problema rilevato.',
      previewLabel: 'Anteprima live ricerca mobile Amazon 375 px',
      previewTitleDefault: 'Qui appare il titolo del tuo prodotto',
      previewHighlightsDefault: 'Estratto punti salienti',
      ctaText: 'Servono immagini principali conformi o pacchetti Amazon A+ mobile in 48 h?',
      ctaLink: 'Lavora con Velvet Studio',
      sistersText: 'Strumenti gemelli gratuiti:',
      colophon: '© 2026 Velvet Studio · Licenza MIT · Nessun dato lascia questo browser.',
      verdictPass: 'CONFORME',
      verdictWarn: 'AVVISO',
      verdictFail: 'ERRORE',
      formatJpeg: 'JPEG (consigliato)',
      formatPng: 'PNG',
      formatWebp: 'WEBP',
      formatGif: 'GIF',
      formatCanvas: 'Canvas (procedurale)',
      toastImageFirst: 'Carica prima un’immagine.',
      toastSnapApplied: 'Anteprima snap applicata a soglia {n}.',
      toastExportFailed: 'Esportazione non riuscita — formato non supportato.',
      toastDownloaded: '{file} scaricato',
      toastMarkdownCopied: 'Report Markdown copiato.',
      toastCopyFailed: 'Copia non riuscita — usa di nuovo Esporta.',
      toastJsonDownloaded: 'Report JSON scaricato.',
      toastOverlimitLoaded: 'Demo oltre limite caricata.',
      toastSplitApplied: 'Divisione applicata: titolo ≤75, eccedenza spostata nei punti salienti.',
      toastSplitAlready: 'Il titolo è già entro il limite di 75 car.',
      toastSplitOverflow: 'Divisione applicata, ma i punti salienti possono superare 125 — controlla il limite.',
      errorUnsupportedType: 'Tipo di file non supportato « {type} ». Carica JPG, PNG, WEBP o GIF.',
      errorDecode: 'Impossibile decodificare l’immagine — potrebbe essere danneggiata o non supportata.',
      lintLimit75: 'Supera il limite di 75 car. 2026 — rischio riscrittura IA automatica e soppressione in 14 giorni.',
      lintLimit125: 'I punti salienti superano il limite di 125 car.',
      lintRepeat: 'Parola non vuota « {word} » ripetuta {n}× (>2) — varia la formulazione.',
      lintSpecial: 'Carattere(i) speciale(i) vietato(i): {chars}.',
      lintPromo: 'Frase promozionale {phrase} rilevata — Amazon può sopprimere o riscrivere.',
      lintHash1: 'Frase promozionale « #1 » rilevata.',
      lint100: 'Frase promozionale « 100 % » rilevata.',
      lintCaps: 'Parola/e in MAIUSCOLO: {words} — evita un titolo gridato.',
      lintRestricted: 'Affermazione medica/ristretta non verificata {phrase} — richiede fondamento.',
      lintEmoji: 'Emoji/pittogramma(i) rilevato(i) — non ammessi nei titoli Amazon.',
      lintTrim: 'Spazi iniziali/finali rilevati — elimina gli spazi dal titolo.',
      lintDoubleSpace: 'Più spazi consecutivi rilevati.',
      snapBeforeAfter: 'Prima: {before} % → Dopo snap: {after} % #FFFFFF',
      batchDropAria: 'Carica immagini in batch',
      batchDropTitle: 'Trascina fino a 50 immagini qui',
      batchDropSub: 'o clicca per sfogliare · JPG, PNG, WEBP',
      batchLimitNote: 'Fino a 50 immagini · 25 MB ciascuna · 100 % locale',
      batchRunBtn: 'Avvia verifica batch',
      batchClearBtn: 'Cancella tutto',
      batchThFilename: 'Nome file',
      batchThDimensions: 'Dimensioni',
      batchThZoom: 'Zoom',
      batchThPureWhite: 'Bianco puro %',
      batchThFill: 'Riempimento %',
      batchThAlpha: 'Alpha',
      batchThVerdict: 'Verdetto',
      batchEmpty: 'Aggiungi immagini e avvia la verifica.',
      batchCsvBtn: 'Scarica CSV del batch',
      batchProgress: 'Verifica {done} / {total}…',
      batchSummaryLine: 'Totale {total} · Conformi {pass} · Avvisi {warn} · Errori {fail}',
      batchErrTooMany: 'Troppi file — massimo 50 SKU. Sono stati conservati solo i primi 50.',
      batchErrTooBig: '{file} supera 25 MB — saltato.',
      batchErrUnsupported: 'Tipo di file non supportato — richiesti JPG, PNG o WEBP.',
      batchErrDecode: '{file} non può essere decodificato — danneggiato o non supportato.',
      batchNoFiles: 'Aggiungi immagini e avvia la verifica.',
      batchAlphaYes: 'Sì',
      batchAlphaNo: 'No',
      batchClearDone: 'Batch cancellato.',
      batchAdded: '{n} immagine/i aggiunta/e.',
      backendTermsLabel: 'Termini di ricerca backend (Search Terms)',
      backendTermsPlaceholder: 'Inserisci i termini separati da spazi…',
      backendBytesSuffix: '/ 249 byte',
      backendCharsSuffix: 'car.',
      backendStatusOk: 'OK ≤ 249 byte',
      backendStatusFail: 'ERRORE — > 249 byte (Amazon scarta l’intero campo)',
      backendCleanBtn: 'Pulisci e taglia a ≤ 249 byte in 1 clic',
      backendDemoFail: 'Carica esempio non conforme',
      backendDemoClean: 'Carica esempio pulito',
      bulletsLabel: '5 punti elenco (caratteristiche chiave)',
      bulletN: 'Punto {n}',
      bulletPlaceholder: 'Caratteristica, materiale, uso…',
      bulletCharsSuffix: '/ 250 car.',
      backendLintComma: 'Virgole trovate — Amazon separa i termini con spazi.',
      backendLintAsin: 'Pattern ASIN rilevato: {asin}.',
      backendLintPromo: 'Termine promozionale {word} rilevato.',
      backendCleanDone: 'Pulito e tagliato a {bytes} byte.',
      backendCleanNoChange: 'Già entro i 249 byte.',
      bulletTooLong: 'Il punto {n} ha {len} car. — mantieni 200–250 o meno.',
      bulletTooLongFail: 'Il punto {n} ha {len} car. — oltre 500, può essere troncato.',
      bulletAllCaps: 'Punto {n}: parola/e in MAIUSCOLO — {words}.',
      bulletHtml: 'Punto {n}: HTML / markup non consentito.',
      bulletEmoji: 'Punto {n}: emoji / pittogrammi non ammessi.',
      bulletPromo: 'Punto {n}: frase promozionale {phrase}.',
      bulletMedical: 'Punto {n}: affermazione medica / di garanzia {phrase}.',
      bulletOk: 'Tutti i punti entro i limiti.'
    },
    pl: {
      title: 'Amazon Listing Suppression Guard — Edycja 2026',
      badgeEdition: 'Edycja zasad 2026',
      brandSub: 'Audyt pikseli zdjęcia głównego · Linter tytułu i terminów backend · Velvet Studio',
      badgePrivacy: '🔒 100 % lokalnie w przeglądarce · Zero wysyłania',
      themeToLight: 'Motyw: Jasny',
      themeToDark: 'Motyw: Ciemny',
      exportBtn: 'Eksportuj audyt',
      exportCopyMd: 'Kopiuj raport Markdown',
      exportDownloadJson: 'Pobierz raport JSON',
      langLabel: 'Język',
      tabImage: 'Kontrola zdjęcia głównego',
      tabImageSub: 'Skaner canvas czystej bieli i wypełnienia 85 %',
      tabTitle: 'Tytuł 75 zn. i wyróżnienia',
      tabTitleSub: 'Dzielnik tytułu 2026 + podgląd mobilny 375 px',
      tabBatch: 'Audyt wsadowy obrazów',
      tabBatchSub: '2–50 SKU · Eksport CSV',
      tabBackend: 'Terminy backend i wypunktowania',
      tabBackendSub: '249 bajtów UTF-8 · Linter 5 punktów',
      panel1Head: 'Skaner zgodności zdjęcia głównego',
      panel1Sub: 'Audyt pikseli HTML5 canvas polityki zdjęcia głównego Amazon 2026 — czysto białe tło, wypełnienie 85 %, rozdzielczość zoomu, przezroczystość.',
      panel2Head: 'Dzielnik 2026 tytułu (≤75 zn.) i wyróżnień (≤125 zn.)',
      panel2Sub: 'Linter zgodności, inteligentny podział nadmiaru i podgląd wyszukiwania mobilnego Amazon 375 px na żywo.',
      panelBatchHead: 'Audyt wsadowy zdjęć głównych (2–50 SKU)',
      panelBatchSub: 'Upuść do 50 obrazów produktów, aby wykonać pełny lokalny audyt — czysta biel, wypełnienie, zoom, przezroczystość — a następnie wyeksportuj bezpieczny CSV.',
      panelBackendHead: 'Terminy wyszukiwania backend i zgodność 5 punktów',
      panelBackendSub: 'Dokładne liczenie bajtów UTF-8 terminów wyszukiwania Amazon (limit 249 bajtów) oraz linter 5 punktów.',
      dropzoneAria: 'Wgraj zdjęcie główne',
      dzTitle: 'Upuść obraz tutaj',
      dzSub: 'lub kliknij, aby przeglądać · JPG, PNG, WEBP, GIF',
      demoFail: 'Wczytaj demo niezgodne',
      demoFailTag: 'Złamana biel + 60 % wypełnienia',
      demoPass: 'Wczytaj demo zgodne',
      demoPassTag: 'Czysta biel + 89 % wypełnienia',
      aiSyntheticLabel: 'Obraz zawiera fotorealistyczne osoby / dłonie w całości wygenerowane przez AI',
      aiNote1: 'Wymóg Amazon 2026: oznacz metadane ',
      aiNote2: ' lub zaznacz ',
      aiNote3: 'osoby wygenerowane przez AI',
      aiNote4: ' podczas wysyłania.',
      canvasEmpty: 'Wczytaj obraz, aby rozpocząć audyt',
      toggleHeat: 'Mapa czystej bieli',
      toggleGuide: 'Wskaźnik wypełnienia 85 %',
      snapHead: 'Wyrównanie tła do czystej bieli',
      snapBadge: 'Poprawka 100 % lokalna',
      snapSub1: 'Ustaw połączone piksele tła powyżej progu na dokładnie ',
      snapSub2: ' — nic nie opuszcza tej przeglądarki.',
      snapToleranceLabel: 'Tolerancja',
      snapPreviewBtn: 'Podgląd wyrównania do bieli',
      snapFormatLabel: 'Format pobierania',
      snapFormatJpeg: 'JPEG — jakość 95 % (zalecane przez Amazon)',
      snapFormatPng: 'PNG — bezstratne krawędzie #FFFFFF',
      snapFormatWebp: 'WEBP — jakość 95 %',
      snapDownloadJpeg: 'Pobierz poprawione JPEG',
      snapDownloadPng: 'Pobierz poprawione PNG',
      snapDownloadWebp: 'Pobierz poprawione WEBP',
      autoFitHead: 'Auto-Fit ramki 85 % i eksport 2000×2000',
      autoFitBadge: 'Gotowe do Seller Central',
      autoFitSub1: 'Automatycznie wykryj produkt, przeskaluj do 87 % ramki (1740px) i wyeksportuj czyste ',
      autoFitSub2: ' zdjęcie w czystej bieli.',
      autoFitFormatLabel: 'Format eksportu',
      autoFitBtn: 'Auto-Fit 85 % i eksport 2000×2000',
      autoFitResultHead: 'Auto-Fit zakończony — gotowe do Seller Central',
      autoFitFillLine: 'Wypełnienie: {before} % → {after} %',
      autoFitSizeLine: 'Rozmiar: {w0}×{h0} → 2000×2000',
      autoFitZoomLine: 'Zoom gotowy: {v}',
      autoFitPureLine: 'Czysta biel: 100 %',
      metricEmpty: 'Wczytaj obraz, aby zobaczyć metryki zgodności.',
      metricPureWhite: 'Czysto białe tło',
      metricFill: 'Wypełnienie 85 %',
      metricZoom: 'Zoom / rozdzielczość',
      metricFormat: 'Format · Proporcje · Waga',
      metricAlpha: 'Przezroczystość / Alfa',
      pureWhiteValue: '{pct} % czystego #FFFFFF',
      pureWhiteDetail: '{pct} % czystego · {n} pikseli nieczystych z {total} px tła',
      pureWhiteDarkDetail: 'Niebiały obwód ({pct} % czystego #FFFFFF) · wykryto ciemne/kolorowe tło',
      pureWhiteTransparentDetail: 'Wykryto przezroczyste tło — Amazon wymaga jednolitego #FFFFFF.',
      fillValue: '{pct} % najdłuższy bok',
      fillDetail: 'Pokrycie obszaru {area} % · reguła Amazon: 85 % najdłuższego boku',
      zoomDetail: 'Najdłuższy bok {n} px · optymalnie ≥1600',
      zoomValueFail: 'Najdłuższy bok {n}px — poniżej 1000px wyłącza zoom Amazona (BŁĄD).',
      zoomValueWarn: 'Najdłuższy bok {n}px — zalecane ≥1600px dla zoomu (UWAGA).',
      zoomValuePass: 'Najdłuższy bok {n}px — zoom włączony (ZGODNY).',
      alphaValueSolid: 'Jednolite · Nieprzezroczyste',
      alphaValueTransparent: '{pct} % przezroczyste',
      alphaDetailPass: 'Brak przezroczystości — jednolite, nieprzezroczyste tło.',
      alphaDetailFail: 'Wykryto przezroczyste / półprzezroczyste piksele — Amazon wymaga jednolitego #FFFFFF. Auto-Fit / Wyrównanie tła to naprawia.',
      formatDetailAspect: 'Proporcje {ar} · {size}',
      formatDetailAspectExtreme: 'Proporcje {ar} (skrajne) · {size}',
      fieldTitleLabel: 'Tytuł produktu (nazwa przedmiotu)',
      fieldHighlightsLabel: 'Wyróżnienia (pole uzupełniające 2026)',
      titlePlaceholder: 'Wpisz tytuł produktu…',
      highlightsPlaceholder: 'Materiały, cechy, zastosowania…',
      counterSuffix75: ' / 75 znaków',
      counterSuffix125: ' / 125 znaków',
      demoOverlimit: 'Wczytaj demo 200 znaków (ponad limit)',
      smartSplit: 'Podziel nadmiar → wyróżnienia',
      linterEmpty: 'Nie wykryto problemów.',
      previewLabel: 'Podgląd na żywo wyszukiwania mobilnego Amazon 375 px',
      previewTitleDefault: 'Tutaj pojawi się tytuł Twojego produktu',
      previewHighlightsDefault: 'Fragment wyróżnień',
      ctaText: 'Potrzebujesz zgodnych zdjęć głównych lub pakietów Amazon A+ mobile w 48 h?',
      ctaLink: 'Współpracuj z Velvet Studio',
      sistersText: 'Bezpłatne narzędzia siostrzane:',
      colophon: '© 2026 Velvet Studio · Licencja MIT · Żadne dane nie opuszczają tej przeglądarki.',
      verdictPass: 'ZGODNY',
      verdictWarn: 'UWAGA',
      verdictFail: 'BŁĄD',
      formatJpeg: 'JPEG (zalecane)',
      formatPng: 'PNG',
      formatWebp: 'WEBP',
      formatGif: 'GIF',
      formatCanvas: 'Canvas (proceduralny)',
      toastImageFirst: 'Najpierw wczytaj obraz.',
      toastSnapApplied: 'Podgląd wyrównania zastosowany z progiem {n}.',
      toastExportFailed: 'Eksport nieudany — nieobsługiwany format.',
      toastDownloaded: 'Pobrano {file}',
      toastMarkdownCopied: 'Raport Markdown skopiowany.',
      toastCopyFailed: 'Kopiowanie nieudane — użyj ponownie Eksportu.',
      toastJsonDownloaded: 'Raport JSON pobrany.',
      toastOverlimitLoaded: 'Wczytano demo ponad limit.',
      toastSplitApplied: 'Podział zastosowany: tytuł ≤75, nadmiar przeniesiony do wyróżnień.',
      toastSplitAlready: 'Tytuł mieści się już w limicie 75 zn.',
      toastSplitOverflow: 'Podział zastosowany, ale wyróżnienia mogą przekroczyć 125 — sprawdź limit.',
      errorUnsupportedType: 'Nieobsługiwany typ pliku „{type}". Wgraj JPG, PNG, WEBP lub GIF.',
      errorDecode: 'Nie udało się zdekodować obrazu — może być uszkodzony lub nieobsługiwany.',
      lintLimit75: 'Przekracza limit 75 zn. 2026 — ryzyko automatycznego przepisania przez AI i wygaszenia w ciągu 14 dni.',
      lintLimit125: 'Wyróżnienia przekraczają limit 125 zn.',
      lintRepeat: 'Powtórzone nie-puste słowo „{word}" występuje {n}× (>2) — zróżnicuj sformułowanie.',
      lintSpecial: 'Znaleziono zabronione znaki specjalne: {chars}.',
      lintPromo: 'Wykryto frazę promocyjną {phrase} — Amazon może wygasić lub przepisać.',
      lintHash1: 'Wykryto frazę promocyjną „#1".',
      lint100: 'Wykryto frazę promocyjną „100 %".',
      lintCaps: 'Słowo/a WIELKIMI LITERAMI: {words} — unikaj krzykliwego tytułu.',
      lintRestricted: 'Niezweryfikowane twierdzenie medyczne/objęte ograniczeniami {phrase} — wymaga uzasadnienia.',
      lintEmoji: 'Wykryto emoji/piktogramy — niedozwolone w tytułach Amazon.',
      lintTrim: 'Wykryto spacje na początku/końcu — usuń je z tytułu.',
      lintDoubleSpace: 'Wykryto kilka kolejnych spacji.',
      snapBeforeAfter: 'Przed: {before} % → Po wyrównaniu: {after} % #FFFFFF',
      batchDropAria: 'Wgraj obrazy wsadowo',
      batchDropTitle: 'Upuść tutaj do 50 obrazów',
      batchDropSub: 'lub kliknij, aby przeglądać · JPG, PNG, WEBP',
      batchLimitNote: 'Do 50 obrazów · po 25 MB · 100 % lokalnie',
      batchRunBtn: 'Uruchom audyt wsadowy',
      batchClearBtn: 'Wyczyść wszystko',
      batchThFilename: 'Nazwa pliku',
      batchThDimensions: 'Wymiary',
      batchThZoom: 'Zoom',
      batchThPureWhite: 'Czysta biel %',
      batchThFill: 'Wypełnienie %',
      batchThAlpha: 'Alfa',
      batchThVerdict: 'Werdykt',
      batchEmpty: 'Dodaj obrazy i uruchom audyt.',
      batchCsvBtn: 'Pobierz CSV wsadu',
      batchProgress: 'Sprawdzanie {done} / {total}…',
      batchSummaryLine: 'Łącznie {total} · Zgodne {pass} · Uwagi {warn} · Błędy {fail}',
      batchErrTooMany: 'Za dużo plików — maksymalnie 50 SKU. Zachowano tylko pierwsze 50.',
      batchErrTooBig: '{file} przekracza 25 MB — pominięto.',
      batchErrUnsupported: 'Nieobsługiwany typ pliku — wymagane JPG, PNG lub WEBP.',
      batchErrDecode: '{file} nie mógł zostać zdekodowany — uszkodzony lub nieobsługiwany.',
      batchNoFiles: 'Dodaj obrazy i uruchom audyt.',
      batchAlphaYes: 'Tak',
      batchAlphaNo: 'Nie',
      batchClearDone: 'Wsad wyczyszczony.',
      batchAdded: 'Dodano {n} obraz(ów).',
      backendTermsLabel: 'Terminy wyszukiwania backend (Search Terms)',
      backendTermsPlaceholder: 'Wpisz terminy oddzielone spacjami…',
      backendBytesSuffix: '/ 249 bajtów',
      backendCharsSuffix: 'znaków',
      backendStatusOk: 'OK ≤ 249 bajtów',
      backendStatusFail: 'BŁĄD — > 249 bajtów (Amazon odrzuca całe pole)',
      backendCleanBtn: 'Wyczyść i przytnij do ≤ 249 bajtów jednym kliknięciem',
      backendDemoFail: 'Wczytaj przykład niezgodny',
      backendDemoClean: 'Wczytaj przykład czysty',
      bulletsLabel: '5 punktów (kluczowe cechy produktu)',
      bulletN: 'Punkt {n}',
      bulletPlaceholder: 'Cecha, materiał, zastosowanie…',
      bulletCharsSuffix: '/ 250 znaków',
      backendLintComma: 'Znaleziono przecinki — Amazon oddziela terminy spacjami.',
      backendLintAsin: 'Wykryto wzorzec ASIN: {asin}.',
      backendLintPromo: 'Wykryto termin promocyjny {word}.',
      backendCleanDone: 'Wyczyszczono i przycięto do {bytes} bajtów.',
      backendCleanNoChange: 'Już w limicie 249 bajtów.',
      bulletTooLong: 'Punkt {n} ma {len} znaków — użyj 200–250 lub mniej.',
      bulletTooLongFail: 'Punkt {n} ma {len} znaków — ponad 500, może zostać ucięty.',
      bulletAllCaps: 'Punkt {n}: słowo/a WIELKIMI LITERAMI — {words}.',
      bulletHtml: 'Punkt {n}: HTML / znaczniki niedozwolone.',
      bulletEmoji: 'Punkt {n}: emoji / piktogramy niedozwolone.',
      bulletPromo: 'Punkt {n}: fraza promocyjna {phrase}.',
      bulletMedical: 'Punkt {n}: twierdzenie medyczne / gwarancyjne {phrase}.',
      bulletOk: 'Wszystkie punkty w granicach.'
    }
  };

  var LANG_KEYS = ['en', 'de', 'fr', 'es', 'it', 'pl'];
  var activeLang = 'en';

  function t(key, params) {
    var dict = LOCALES[activeLang] || LOCALES.en;
    var str = dict[key];
    if (str === undefined) str = (LOCALES.en[key] !== undefined) ? LOCALES.en[key] : key;
    if (params) {
      for (var k in params) {
        if (Object.prototype.hasOwnProperty.call(params, k)) {
          str = str.split('{' + k + '}').join(params[k]);
        }
      }
    }
    return str;
  }

  function verdictLabel(v) {
    return t(v === 'warn' ? 'verdictWarn' : (v === 'fail' ? 'verdictFail' : 'verdictPass'));
  }

  /* ---------------------------- DOM refs ---------------------------- */
  var langSelect = $('langSelect');
  var tabList = $('tabList');
  var themeToggle = $('themeToggle');
  var exportBtn = $('exportBtn');
  var exportMenu = $('exportMenu');
  var copyMd = $('copyMd');
  var downloadJson = $('downloadJson');
  var tabBtnImage = $('tabBtnImage');
  var tabBtnTitle = $('tabBtnTitle');
  var tabBtnBatch = $('tabBtnBatch');
  var tabBtnBackend = $('tabBtnBackend');
  var panelImage = $('panel-image');
  var panelTitle = $('panel-title');
  var panelBatch = $('panel-batch');
  var panelBackend = $('panel-backend');
  var dropzone = $('dropzone');
  var fileInput = $('fileInput');
  var fileError = $('fileError');
  var demoFail = $('demoFail');
  var demoPass = $('demoPass');
  var aiSynthetic = $('aiSynthetic');
  var aiDisclosureNote = $('aiDisclosureNote');
  var displayCanvas = $('displayCanvas');
  var canvasEmpty = $('canvasEmpty');
  var toggleHeat = $('toggleHeat');
  var toggleGuide = $('toggleGuide');
  var metrics = $('metrics');
  var snapTolerance = $('snapTolerance');
  var snapToleranceVal = $('snapToleranceVal');
  var snapPreview = $('snapPreview');
  var snapResult = $('snapResult');
  var snapFormat = $('snapFormat');
  var snapDownload = $('snapDownload');
  var autoFitFormat = $('autoFitFormat');
  var autoFitRun = $('autoFitRun');
  var autoFitResult = $('autoFitResult');
  var titleInput = $('titleInput');
  var highlightsInput = $('highlightsInput');
  var titleCount = $('titleCount');
  var highlightsCount = $('highlightsCount');
  var titleProgress = $('titleProgress');
  var highlightsProgress = $('highlightsProgress');
  var demoOverlimit = $('demoOverlimit');
  var smartSplitBtn = $('smartSplit');
  var linter = $('linter');
  var previewImg = $('previewImg');
  var previewTitle = $('previewTitle');
  var previewHighlights = $('previewHighlights');
  var toastEl = $('toast');
  var batchDropzone = $('batchDropzone');
  var batchFileInput = $('batchFileInput');
  var batchRunBtn = $('batchRun');
  var batchClearBtn = $('batchClear');
  var batchError = $('batchError');
  var batchProgressWrap = $('batchProgressWrap');
  var batchProgressFill = $('batchProgressFill');
  var batchProgressText = $('batchProgressText');
  var batchSummary = $('batchSummary');
  var batchTableBody = $('batchTableBody');
  var batchEmptyRow = $('batchEmptyRow');
  var batchCsvBtn = $('batchCsv');
  var backendTerms = $('backendTerms');
  var backendBytesNum = $('backendBytesNum');
  var backendCharsNum = $('backendCharsNum');
  var backendBytes = $('backendBytes');
  var backendStatus = $('backendStatus');
  var backendClean = $('backendClean');
  var backendDemoFail = $('backendDemoFail');
  var backendDemoClean = $('backendDemoClean');
  var backendLinter = $('backendLinter');
  var bulletsLinter = $('bulletsLinter');

  var TABS = [
    { id: 'image', btn: tabBtnImage, panel: panelImage },
    { id: 'title', btn: tabBtnTitle, panel: panelTitle },
    { id: 'batch', btn: tabBtnBatch, panel: panelBatch },
    { id: 'backend', btn: tabBtnBackend, panel: panelBackend }
  ];

  /* ---------------------------- state ---------------------------- */
  var state = {
    theme: 'dark',
    tab: 'image',
    image: {
      loaded: false,
      source: null,
      format: null,
      sizeBytes: null,
      sourceLabel: null,
      naturalWidth: 0,
      naturalHeight: 0,
      report: null,
      baseCanvas: null,
      analysisData: null,
      mask: null,
      aw: 0,
      ah: 0,
      bbox: null,
      heatOverlay: null,
      snapCanvas: null,
      autofitCanvas: null,
      autofitMeta: null,
      thumbnail: ''
    },
    title: { title: '', highlights: '', issues: [] },
    overlays: { heat: false, guide: false },
    displayMode: 'original',
    batch: { files: [], results: [], running: false },
    backend: { issues: [], bulletIssues: [] }
  };
  var batchState = state.batch;

  var DEMO_TITLE = 'Premium Stainless Steel Insulated Water Bottle 32oz Sports Flask 100% Leakproof BPA Free Best Seller for Gym Hiking Travel Office Yoga Camping Water Bottle Stainless Steel Water Bottle Gift';

  var BACKEND_DEMO = {
    en: {
      fail: 'stainless steel water bottle, best water bottle, cheap water bottle, water bottle for gym, water bottle for hiking, water bottle for travel, water bottle for camping, insulated sports flask, leakproof bottle, bpa free, hot and cold drinks, 32oz, wide mouth, gift for him, gift for her, office, yoga, best seller, sale, free shipping, number one, discount, new, promotion, top rated, hot item, guaranteed, best, cheap',
      clean: 'insulated stainless steel water bottle leakproof sports flask gym hiking travel camping'
    },
    de: {
      fail: 'edelstahl trinkflasche, beste trinkflasche, billige wasserflasche, trinkflasche für fitnessstudio, trinkflasche für wandern, trinkflasche für reisen, trinkflasche für camping, isolierte sportflasche, auslaufsicher, bpa frei, heiß und kalt, für büro, für yoga, geschenk, beste, sale, rabatt, angebot, gratis versand, neu, reduziert',
      clean: 'isolierte edelstahl trinkflasche auslaufsicher sportflasche fitnessstudio wandern reisen'
    },
    fr: {
      fail: 'gourde inox, meilleure gourde, gourde pas chère, gourde pour salle de sport, gourde pour randonnée, gourde pour voyage, gourde pour camping, flacon sport isolé, étanche, sans bpa, chaud et froid, bureau, yoga, cadeau, meilleur, soldes, promotion, livraison gratuite, nouveau, réduit',
      clean: 'gourde inox isolée étanche flacon sport randonnée voyage camping'
    },
    es: {
      fail: 'botella acero inoxidable, mejor botella, botella barata, botella para gimnasio, botella para senderismo, botella para viaje, botella para camping, termo deportivo aislado, a prueba de fugas, sin bpa, frío y caliente, oficina, yoga, regalo, mejor, oferta, rebajas, envío gratis, nuevo, descuento',
      clean: 'botella acero inoxidable aislada a prueba de fugas termo deportivo senderismo'
    },
    it: {
      fail: 'borraccia acciaio inox, migliore borraccia, borraccia economica, borraccia per palestra, borraccia per escursioni, borraccia per viaggi, borraccia per campeggio, borraccia sportiva isolata, a prova di perdite, senza bpa, caldo e freddo, ufficio, yoga, regalo, migliore, offerta, saldi, spedizione gratuita, nuovo, sconto',
      clean: 'borraccia acciaio inox isolata a prova di perdite palestra escursioni'
    },
    pl: {
      fail: 'bidon stal nierdzewna, najlepszy bidon, tani bidon, bidon na siłownię, bidon na wędrówki, bidon na podróże, bidon na biwak, izolowana butelka sportowa, szczelny, bez bpa, zimne i gorące, biuro, joga, prezent, najlepszy, promocja, wyprzedaż, darmowa dostawa, nowy, zniżka',
      clean: 'izolowany bidon stal nierdzewna szczelna butelka sportowa siłownia wędrówki'
    }
  };

  /* ---------------------------- toast ---------------------------- */
  var toastTimer = null;
  function toast(msg) {
    toastEl.textContent = msg;
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toastEl.hidden = true; }, 2400);
  }

  /* ---------------------------- theme ---------------------------- */
  function updateThemeLabel() {
    themeToggle.textContent = state.theme === 'dark' ? t('themeToLight') : t('themeToDark');
  }

  function setTheme(t) {
    state.theme = t;
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem('velvet-theme', t); } catch (e) { /* ignore */ }
    updateThemeLabel();
    themeToggle.setAttribute('aria-pressed', t === 'dark' ? 'false' : 'true');
  }

  /* ---------------------------- tabs ---------------------------- */
  function showTab(t) {
    state.tab = t;
    for (var i = 0; i < TABS.length; i++) {
      var tab = TABS[i];
      var active = tab.id === t;
      tab.panel.hidden = !active;
      tab.btn.classList.toggle('is-active', active);
      tab.btn.setAttribute('aria-selected', String(active));
      tab.btn.tabIndex = active ? 0 : -1;
    }
  }

  /* ---------------------------- image source ---------------------------- */
  function drawSource(ctx, w, h) {
    if (!state.image.source) return;
    ctx.drawImage(state.image.source, 0, 0, w, h);
  }

  function naturalOf(ref) {
    return { w: ref.naturalWidth || ref.width || 0, h: ref.naturalHeight || ref.height || 0 };
  }

  /* ---------------------------- pixel analysis ---------------------------- */
  function minCh(data, o) {
    var m = data[o];
    if (data[o + 1] < m) m = data[o + 1];
    if (data[o + 2] < m) m = data[o + 2];
    return m;
  }

  function floodFillBackground(data, w, h) {
    var mask = new Uint8Array(w * h);
    var stack = new Uint32Array(w * h);
    var sp = 0;
    function isBg(o) { return data[o] >= 235 && data[o + 1] >= 235 && data[o + 2] >= 235; }
    function push(n) {
      if (mask[n]) return;
      if (!isBg(n * 4)) return;
      mask[n] = 1;
      stack[sp++] = n;
    }
    push(0); push(w - 1); push((h - 1) * w); push(h * w - 1);
    while (sp > 0) {
      var idx = stack[--sp];
      var x = idx % w;
      var y = (idx / w) | 0;
      if (x > 0) push(idx - 1);
      if (x < w - 1) push(idx + 1);
      if (y > 0) push(idx - w);
      if (y < h - 1) push(idx + w);
    }
    return mask;
  }

  function analyze(ref) {
    var dims = naturalOf(ref);
    var originalW = dims.w;
    var originalH = dims.h;
    if (!originalW || !originalH) return;

    var scale = Math.min(1, ANALYSIS_CAP / Math.max(originalW, originalH));
    var aw = Math.max(1, Math.round(originalW * scale));
    var ah = Math.max(1, Math.round(originalH * scale));

    var canvas = document.createElement('canvas');
    canvas.width = aw;
    canvas.height = ah;
    var ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(ref, 0, 0, aw, ah);
    var imageData = ctx.getImageData(0, 0, aw, ah);
    var data = imageData.data;
    var W = aw, H = ah;

    // corner reference color (avg of 4 corners)
    var corners = [0, W - 1, (H - 1) * W, H * W - 1];
    var refR = 0, refG = 0, refB = 0;
    for (var ci = 0; ci < 4; ci++) {
      var co = corners[ci] * 4;
      refR += data[co]; refG += data[co + 1]; refB += data[co + 2];
    }
    refR = refR / 4; refG = refG / 4; refB = refB / 4;

    // background region (flood fill from corners)
    var mask = floodFillBackground(data, W, H);

    // classify background purity
    var pure = 0, off = 0, non = 0, total = 0;
    for (var i = 0; i < W * H; i++) {
      if (!mask[i]) continue;
      total++;
      var m = minCh(data, i * 4);
      if (m === 255) pure++;
      else if (m >= 245) off++;
      else non++;
    }
    var purePct = total ? (pure / total) * 100 : 0;

    // transparency detection (alpha < 255)
    var transparent = 0;
    for (var ti = 0; ti < W * H; ti++) {
      if (data[ti * 4 + 3] < 255) transparent++;
    }
    var transparentPct = transparent / (W * H) * 100;

    // perimeter band purity (outer 3%)
    var px = Math.max(1, Math.round(W * 0.03));
    var py = Math.max(1, Math.round(H * 0.03));
    var pPure = 0, pTotal = 0, pTransparent = 0;
    for (var yy = 0; yy < H; yy++) {
      for (var xx = 0; xx < W; xx++) {
        if (xx < px || xx >= W - px || yy < py || yy >= H - py) {
          pTotal++;
          var po = (yy * W + xx) * 4;
          if (minCh(data, po) === 255) pPure++;
          if (data[po + 3] < 255) pTransparent++;
        }
      }
    }
    var perimeterPct = pTotal ? (pPure / pTotal) * 100 : 0;

    // tight product bounding box (deviates from background reference > 12 / channel)
    var minX = W, minY = H, maxX = -1, maxY = -1, prodCount = 0;
    for (var y2 = 0; y2 < H; y2++) {
      var rowBase = y2 * W;
      for (var x2 = 0; x2 < W; x2++) {
        var o = (rowBase + x2) * 4;
        if (Math.abs(data[o] - refR) > 12 || Math.abs(data[o + 1] - refG) > 12 || Math.abs(data[o + 2] - refB) > 12) {
          prodCount++;
          if (x2 < minX) minX = x2;
          if (x2 > maxX) maxX = x2;
          if (y2 < minY) minY = y2;
          if (y2 > maxY) maxY = y2;
        }
      }
    }

    var bbox = null;
    var fillPct = 0;
    var fillArea = 0;
    if (prodCount > 0 && maxX >= minX && maxY >= minY) {
      var bw = (maxX - minX + 1) / scale;
      var bh = (maxY - minY + 1) / scale;
      fillPct = Math.max(bw / originalW, bh / originalH) * 100;
      fillArea = (bw * bh) / (originalW * originalH) * 100;
      bbox = { minX: minX, minY: minY, maxX: maxX, maxY: maxY };
    }

    var longestSide = Math.max(originalW, originalH);
    var ar = originalW / originalH;

    var verdictPure = purePct >= 98.5 ? 'pass' : (purePct >= 92 ? 'warn' : 'fail');
    var verdictFill = fillPct >= 85 ? 'pass' : (fillPct >= 80 ? 'warn' : 'fail');
    var verdictZoom = longestSide >= 1600 ? 'pass' : (longestSide >= 1000 ? 'warn' : 'fail');
    var verdictAR = (ar > 5 || ar < 0.2) ? 'warn' : 'pass';
    var verdictSize = (state.image.sizeBytes && state.image.sizeBytes > 10 * 1024 * 1024) ? 'fail' : 'pass';
    var verdictAlpha = transparent > 0 ? 'fail' : 'pass';

    var overall = 'pass';
    if (verdictPure === 'fail' || verdictFill === 'fail' || verdictZoom === 'fail' || verdictAlpha === 'fail') overall = 'fail';
    else if (verdictPure === 'warn' || verdictFill === 'warn' || verdictZoom === 'warn') overall = 'warn';

    state.image.report = {
      naturalWidth: originalW,
      naturalHeight: originalH,
      analysisW: aw,
      analysisH: ah,
      scale: scale,
      pureWhite: { pct: purePct, pure: pure, off: off, non: non, total: total, verdict: verdictPure },
      perimeter: { pct: perimeterPct, verdict: perimeterPct >= 98.5 ? 'pass' : (perimeterPct >= 92 ? 'warn' : 'fail') },
      transparent: { has: transparent > 0, count: transparent, pct: transparentPct, perimeterCount: pTransparent, perimeterHas: pTransparent > 0, verdict: verdictAlpha },
      fill: { pct: fillPct, area: fillArea, verdict: verdictFill },
      zoom: { longestSide: longestSide, verdict: verdictZoom },
      aspectRatio: { value: ar.toFixed(3), verdict: verdictAR },
      fileSize: { bytes: state.image.sizeBytes, label: formatBytes(state.image.sizeBytes), verdict: verdictSize },
      format: formatLabel(state.image.format),
      aiSynthetic: aiSynthetic.checked,
      overall: overall
    };

    state.image.naturalWidth = originalW;
    state.image.naturalHeight = originalH;
    state.image.baseCanvas = canvas;
    state.image.analysisData = data;
    state.image.mask = mask;
    state.image.aw = aw;
    state.image.ah = ah;
    state.image.bbox = bbox;
    state.image.snapCanvas = null;
    state.image.heatOverlay = null;
    state.image.autofitCanvas = null;
    state.image.autofitMeta = null;
    autoFitResult.hidden = true;

    buildThumbnail(ref);
    renderMetrics();
    state.displayMode = 'original';
    renderCanvas();
  }

  function formatLabel(mime) {
    if (!mime) return t('formatCanvas');
    if (mime === 'image/jpeg') return t('formatJpeg');
    if (mime === 'image/png') return t('formatPng');
    if (mime === 'image/webp') return t('formatWebp');
    if (mime === 'image/gif') return t('formatGif');
    return mime;
  }

  function formatBytes(bytes) {
    if (bytes === null || bytes === undefined) return '—';
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
  }

  /* ---------------------------- demo builders ---------------------------- */
  function buildFailingDemo() {
    var c = document.createElement('canvas');
    c.width = 800; c.height = 800;
    var x = c.getContext('2d');
    x.fillStyle = '#F2F2F2';
    x.fillRect(0, 0, 800, 800);
    var pw = 480, ph = 480;
    var px0 = (800 - pw) / 2, py0 = (800 - ph) / 2;
    x.fillStyle = '#ECECEC';
    roundRect(x, px0 + 14, py0 + 16, pw, ph, 24); x.fill();
    x.fillStyle = '#1B2128';
    roundRect(x, px0, py0, pw, ph, 24); x.fill();
    x.fillStyle = '#D95B7A';
    roundRect(x, px0 + 60, py0 + 200, pw - 120, 40, 10); x.fill();
    x.fillStyle = '#3A444F';
    roundRect(x, px0 + 60, py0 + 260, pw - 120, 14, 7); x.fill();
    return c;
  }

  function buildCompliantDemo() {
    var c = document.createElement('canvas');
    c.width = 2000; c.height = 2000;
    var x = c.getContext('2d');
    x.fillStyle = '#FFFFFF';
    x.fillRect(0, 0, 2000, 2000);
    var pw = Math.round(2000 * 0.89);
    var ph = pw;
    var px0 = (2000 - pw) / 2, py0 = (2000 - ph) / 2;
    x.fillStyle = '#20262E';
    roundRect(x, px0, py0, pw, ph, 40); x.fill();
    x.fillStyle = '#D95B7A';
    roundRect(x, px0 + 180, py0 + 820, pw - 360, 90, 20); x.fill();
    x.fillStyle = '#46525F';
    roundRect(x, px0 + 180, py0 + 950, pw - 360, 30, 8); x.fill();
    return c;
  }

  function loadDemo(compliant) {
    hideError();
    var canvas = compliant ? buildCompliantDemo() : buildFailingDemo();
    setLoadedSource(canvas, {
      format: null,
      sizeBytes: null,
      sourceLabel: compliant ? 'Procedural compliant demo (2000×2000)' : 'Procedural failing demo (800×800)'
    });
  }

  /* ---------------------------- load source ---------------------------- */
  function setLoadedSource(ref, meta) {
    state.image.source = ref;
    state.image.loaded = true;
    state.image.format = meta.format || null;
    state.image.sizeBytes = meta.sizeBytes || null;
    state.image.sourceLabel = meta.sourceLabel || 'image';
    state.image.snapCanvas = null;
    state.image.heatOverlay = null;
    state.image.autofitCanvas = null;
    state.image.autofitMeta = null;
    autoFitResult.hidden = true;
    canvasEmpty.hidden = true;
    snapResult.hidden = true;
    analyze(ref);
  }

  function loadFile(file) {
    if (!file) return;
    var okTypes = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
    if (okTypes.indexOf(file.type) === -1) {
      showError(t('errorUnsupportedType', { type: file.type || 'unknown' }));
      return;
    }
    hideError();
    var url = URL.createObjectURL(file);
    var img = new Image();
    img.onload = function () {
      URL.revokeObjectURL(url);
      setLoadedSource(img, { format: file.type, sizeBytes: file.size, sourceLabel: file.name || 'uploaded image' });
    };
    img.onerror = function () {
      URL.revokeObjectURL(url);
      showError(t('errorDecode'));
    };
    img.src = url;
  }

  function showError(msg) {
    fileError.textContent = msg;
    fileError.hidden = false;
  }
  function hideError() {
    fileError.hidden = true;
  }

  /* ---------------------------- thumbnail ---------------------------- */
  function buildThumbnail(ref) {
    var size = 200;
    var t = document.createElement('canvas');
    t.width = size; t.height = size;
    var tx = t.getContext('2d');
    tx.fillStyle = '#FFFFFF';
    tx.fillRect(0, 0, size, size);
    var d = naturalOf(ref);
    var s = Math.min(size / d.w, size / d.h);
    var dw = d.w * s, dh = d.h * s;
    tx.drawImage(ref, (size - dw) / 2, (size - dh) / 2, dw, dh);
    state.image.thumbnail = t.toDataURL('image/png');
    previewImg.src = state.image.thumbnail;
  }

  /* ---------------------------- render canvas + overlays ---------------------------- */
  function buildHeatOverlay() {
    var aw = state.image.aw, ah = state.image.ah;
    var ov = document.createElement('canvas');
    ov.width = aw; ov.height = ah;
    var octx = ov.getContext('2d');
    var id = octx.createImageData(aw, ah);
    var d = id.data;
    var src = state.image.analysisData;
    var mask = state.image.mask;
    var totalBg = state.image.report ? state.image.report.pureWhite.total : 0;
    var px = Math.max(1, Math.round(aw * 0.03));
    var py = Math.max(1, Math.round(ah * 0.03));
    for (var i = 0; i < aw * ah; i++) {
      var o = i * 4;
      if (totalBg === 0) {
        var x = i % aw, y = (i / aw) | 0;
        if (x < px || x >= aw - px || y < py || y >= ah - py) {
          d[o] = 200; d[o + 1] = 40; d[o + 2] = 62; d[o + 3] = 168;
        }
      } else if (mask && mask[i] && minCh(src, o) < 255) {
        d[o] = 200; d[o + 1] = 40; d[o + 2] = 62; d[o + 3] = 168;
      }
    }
    octx.putImageData(id, 0, 0);
    return ov;
  }

  function drawGuide(ctx, aw, ah) {
    var b = state.image.bbox;
    var fill = b ? state.image.report.fill.pct : 0;
    var color = fill >= 85 ? '#22C55E' : '#EF4444';
    if (b) {
      ctx.strokeStyle = color;
      ctx.lineWidth = Math.max(2, aw / 300);
      ctx.strokeRect(b.minX, b.minY, b.maxX - b.minX + 1, b.maxY - b.minY + 1);
    }
    var ix = aw * (1 - 0.85) / 2;
    var iy = ah * (1 - 0.85) / 2;
    ctx.strokeStyle = '#EE7E99';
    ctx.lineWidth = 1.5;
    ctx.setLineDash([8, 6]);
    ctx.strokeRect(ix, iy, aw - 2 * ix, ah - 2 * iy);
    ctx.setLineDash([]);
  }

  function renderCanvas() {
    var aw = state.image.aw, ah = state.image.ah;
    if (!state.image.loaded || !aw) {
      displayCanvas.width = 1200;
      displayCanvas.height = 1200;
      return;
    }
    displayCanvas.width = aw;
    displayCanvas.height = ah;
    var ctx = displayCanvas.getContext('2d');
    ctx.clearRect(0, 0, aw, ah);
    if (state.displayMode === 'snap' && state.image.snapCanvas) {
      ctx.drawImage(state.image.snapCanvas, 0, 0, aw, ah);
      return;
    }
    if (state.displayMode === 'autofit' && state.image.autofitCanvas) {
      ctx.drawImage(state.image.autofitCanvas, 0, 0, aw, ah);
      return;
    }
    if (state.image.baseCanvas) ctx.drawImage(state.image.baseCanvas, 0, 0);
    if (state.overlays.heat) {
      if (!state.image.heatOverlay) state.image.heatOverlay = buildHeatOverlay();
      ctx.drawImage(state.image.heatOverlay, 0, 0);
    }
    if (state.overlays.guide) drawGuide(ctx, aw, ah);
  }

  /* ---------------------------- metrics ---------------------------- */
  function colorFor(v) {
    return v === 'pass' ? 'var(--pass)' : (v === 'warn' ? 'var(--warn)' : 'var(--fail)');
  }

  function metricCard(name, pillEl, value, detail, pct, color) {
    var c = el('div', 'metric');
    var top = el('div', 'metric-top');
    top.appendChild(el('span', 'metric-name', name));
    top.appendChild(pillEl);
    c.appendChild(top);
    var bar = el('div', 'metric-bar');
    var fill = el('div', 'metric-bar-fill');
    fill.style.width = Math.max(0, Math.min(100, pct)) + '%';
    fill.style.background = color;
    bar.appendChild(fill);
    c.appendChild(bar);
    c.appendChild(el('div', 'metric-value', value));
    c.appendChild(el('div', 'metric-detail', detail));
    return c;
  }

  function renderMetrics() {
    metrics.replaceChildren();
    var failBar = document.getElementById('failHelpBar');
    var r = state.image.report;
    if (!r) {
      if (failBar) failBar.hidden = true;
      metrics.appendChild(el('div', 'lint-empty', t('metricEmpty')));
      return;
    }
    var hasFail = (r.pureWhite && r.pureWhite.verdict === 'fail') ||
      (r.fill && r.fill.verdict === 'fail') ||
      (r.zoom && r.zoom.verdict === 'fail') ||
      (r.transparent && r.transparent.has);
    if (failBar) failBar.hidden = !hasFail;
    var pureDetail;
    if (r.transparent && r.transparent.has) pureDetail = t('pureWhiteTransparentDetail');
    else if (r.pureWhite.total > 0) pureDetail = t('pureWhiteDetail', { pct: r.pureWhite.pct.toFixed(1), n: (r.pureWhite.off + r.pureWhite.non).toLocaleString(), total: r.pureWhite.total.toLocaleString() });
    else pureDetail = t('pureWhiteDarkDetail', { pct: r.perimeter.pct.toFixed(1) });

    metrics.appendChild(metricCard(
      t('metricPureWhite'),
      el('span', 'pill ' + r.pureWhite.verdict, verdictLabel(r.pureWhite.verdict)),
      t('pureWhiteValue', { pct: r.pureWhite.pct.toFixed(2) }),
      pureDetail,
      r.pureWhite.pct,
      colorFor(r.pureWhite.verdict)
    ));
    metrics.appendChild(metricCard(
      t('metricFill'),
      el('span', 'pill ' + r.fill.verdict, verdictLabel(r.fill.verdict)),
      t('fillValue', { pct: r.fill.pct.toFixed(1) }),
      t('fillDetail', { area: r.fill.area.toFixed(1) }),
      r.fill.pct,
      colorFor(r.fill.verdict)
    ));
    var zoomValueKey = r.zoom.verdict === 'fail' ? 'zoomValueFail' : (r.zoom.verdict === 'warn' ? 'zoomValueWarn' : 'zoomValuePass');
    metrics.appendChild(metricCard(
      t('metricZoom'),
      el('span', 'pill ' + r.zoom.verdict, verdictLabel(r.zoom.verdict)),
      r.naturalWidth + ' × ' + r.naturalHeight + ' px',
      t(zoomValueKey, { n: r.zoom.longestSide }),
      Math.min(100, (r.zoom.longestSide / 1600) * 100),
      colorFor(r.zoom.verdict)
    ));
    // Transparency / Alpha card (v1.2)
    metrics.appendChild(metricCard(
      t('metricAlpha'),
      el('span', 'pill ' + r.transparent.verdict, verdictLabel(r.transparent.verdict)),
      r.transparent.has ? t('alphaValueTransparent', { pct: r.transparent.pct.toFixed(1) }) : t('alphaValueSolid'),
      r.transparent.has ? t('alphaDetailFail') : t('alphaDetailPass'),
      r.transparent.has ? 100 : 0,
      colorFor(r.transparent.verdict)
    ));
    var fmtVerdict = r.fileSize.verdict === 'fail' ? 'fail' : (r.aspectRatio.verdict === 'warn' ? 'warn' : 'pass');
    metrics.appendChild(metricCard(
      t('metricFormat'),
      el('span', 'pill ' + fmtVerdict, verdictLabel(fmtVerdict)),
      r.format,
      t(r.aspectRatio.verdict === 'warn' ? 'formatDetailAspectExtreme' : 'formatDetailAspect', { ar: r.aspectRatio.value, size: r.fileSize.label }),
      100,
      'var(--text-muted)'
    ));
  }

  /* ---------------------------- pure-white snap ---------------------------- */
  function snapFloodFill(d, w, h, th) {
    var mask = new Uint8Array(w * h);
    var stack = new Uint32Array(w * h);
    var sp = 0;
    function ok(o) { return d[o] >= th && d[o + 1] >= th && d[o + 2] >= th; }
    function push(n) {
      if (mask[n] || !ok(n * 4)) return;
      mask[n] = 1;
      stack[sp++] = n;
    }
    push(0); push(w - 1); push((h - 1) * w); push(h * w - 1);
    while (sp > 0) {
      var idx = stack[--sp];
      var x = idx % w;
      var y = (idx / w) | 0;
      if (x > 0) push(idx - 1);
      if (x < w - 1) push(idx + 1);
      if (y > 0) push(idx - w);
      if (y < h - 1) push(idx + w);
    }
    for (var i = 0; i < w * h; i++) {
      if (mask[i]) { var o = i * 4; d[o] = 255; d[o + 1] = 255; d[o + 2] = 255; }
    }
  }

  function pureWhitePctOfCanvas(canvas) {
    var w = canvas.width, h = canvas.height;
    var ctx = canvas.getContext('2d', { willReadFrequently: true });
    var d = ctx.getImageData(0, 0, w, h).data;
    var mask = floodFillBackground(d, w, h);
    var pure = 0, total = 0;
    for (var i = 0; i < w * h; i++) {
      if (!mask[i]) continue;
      total++;
      if (minCh(d, i * 4) === 255) pure++;
    }
    return total ? (pure / total) * 100 : 0;
  }

  function previewSnap() {
    if (!state.image.loaded) { toast(t('toastImageFirst')); return; }
    var threshold = parseInt(snapTolerance.value, 10) || 235;
    var scale = Math.min(1, SNAP_CAP / Math.max(state.image.naturalWidth, state.image.naturalHeight));
    var w = Math.max(1, Math.round(state.image.naturalWidth * scale));
    var h = Math.max(1, Math.round(state.image.naturalHeight * scale));
    var c = document.createElement('canvas');
    c.width = w; c.height = h;
    var x = c.getContext('2d', { willReadFrequently: true });
    x.fillStyle = '#FFFFFF';
    x.fillRect(0, 0, w, h);
    drawSource(x, w, h);
    var id = x.getImageData(0, 0, w, h);
    snapFloodFill(id.data, w, h, threshold);
    x.putImageData(id, 0, 0);
    state.image.snapCanvas = c;
    state.displayMode = 'snap';
    renderCanvas();
    var before = state.image.report ? state.image.report.pureWhite.pct : 0;
    var after = pureWhitePctOfCanvas(c);
    snapResult.textContent = t('snapBeforeAfter', { before: before.toFixed(1), after: after.toFixed(1) });
    snapResult.hidden = false;
    toast(t('toastSnapApplied', { n: threshold }));
  }

  function snapDownloadFile() {
    if (!state.image.loaded) { toast(t('toastImageFirst')); return; }
    if (!state.image.snapCanvas) previewSnap();
    if (!state.image.snapCanvas) return;
    var fmt = snapFormat.value;
    var ext = fmt === 'image/jpeg' ? 'jpg' : (fmt === 'image/png' ? 'png' : 'webp');
    var quality = fmt === 'image/png' ? undefined : 0.95;
    state.image.snapCanvas.toBlob(function (blob) {
      if (!blob) { toast(t('toastExportFailed')); return; }
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = 'fixed-background.' + ext;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 1200);
      toast(t('toastDownloaded', { file: 'fixed-background.' + ext }));
    }, fmt, quality);
  }

  function updateSnapLabel() {
    var fmt = snapFormat.value;
    var key = fmt === 'image/jpeg' ? 'snapDownloadJpeg' : (fmt === 'image/png' ? 'snapDownloadPng' : 'snapDownloadWebp');
    snapDownload.textContent = t(key);
  }

  /* ---------------------------- Auto-Fit 85% -> 2000x2000 (v1.2) ---------------------------- */
  function autoFit85() {
    if (!state.image.loaded) { toast(t('toastImageFirst')); return null; }
    var src = state.image.source;
    var d = naturalOf(src);
    var ow = d.w, oh = d.h;
    if (!ow || !oh) return null;

    var scale = Math.min(1, SNAP_CAP / Math.max(ow, oh));
    var aw = Math.max(1, Math.round(ow * scale));
    var ah = Math.max(1, Math.round(oh * scale));

    var c = document.createElement('canvas');
    c.width = aw; c.height = ah;
    var x = c.getContext('2d', { willReadFrequently: true });
    x.drawImage(src, 0, 0, aw, ah);
    var id = x.getImageData(0, 0, aw, ah);
    var data = id.data;

    // background reference: average of 4 corners
    var corners = [0, aw - 1, (ah - 1) * aw, ah * aw - 1];
    var rR = 0, rG = 0, rB = 0;
    for (var ci = 0; ci < 4; ci++) {
      var co = corners[ci] * 4;
      rR += data[co]; rG += data[co + 1]; rB += data[co + 2];
    }
    rR /= 4; rG /= 4; rB /= 4;

    function isBg(o) {
      if (data[o + 3] < 250) return true; // transparent
      return Math.abs(data[o] - rR) <= AUTOFIT_BG_THRESHOLD &&
             Math.abs(data[o + 1] - rG) <= AUTOFIT_BG_THRESHOLD &&
             Math.abs(data[o + 2] - rB) <= AUTOFIT_BG_THRESHOLD;
    }

    var minX = aw, minY = ah, maxX = -1, maxY = -1, prod = 0;
    for (var y = 0; y < ah; y++) {
      for (var x2 = 0; x2 < aw; x2++) {
        var o = (y * aw + x2) * 4;
        if (!isBg(o)) {
          prod++;
          if (x2 < minX) minX = x2;
          if (x2 > maxX) maxX = x2;
          if (y < minY) minY = y;
          if (y > maxY) maxY = y;
        }
      }
    }
    if (prod === 0) { toast(t('toastImageFirst')); return null; }

    var bw = maxX - minX + 1;
    var bh = maxY - minY + 1;

    // cleaned bbox canvas: object pixels kept, background -> opaque #FFFFFF
    var clean = document.createElement('canvas');
    clean.width = bw; clean.height = bh;
    var cx = clean.getContext('2d');
    var cid = cx.createImageData(bw, bh);
    var cd = cid.data;
    for (var yy = 0; yy < bh; yy++) {
      for (var xx = 0; xx < bw; xx++) {
        var so = ((minY + yy) * aw + (minX + xx)) * 4;
        var to = (yy * bw + xx) * 4;
        if (isBg(so)) {
          cd[to] = 255; cd[to + 1] = 255; cd[to + 2] = 255; cd[to + 3] = 255;
        } else {
          cd[to] = data[so]; cd[to + 1] = data[so + 1]; cd[to + 2] = data[so + 2]; cd[to + 3] = 255;
        }
      }
    }
    cx.putImageData(cid, 0, 0);

    var longest = Math.max(bw, bh);
    var fitScale = (AUTOFIT_TARGET * AUTOFIT_FILL) / longest;
    var drawW = Math.max(1, Math.round(bw * fitScale));
    var drawH = Math.max(1, Math.round(bh * fitScale));

    var out = document.createElement('canvas');
    out.width = AUTOFIT_TARGET; out.height = AUTOFIT_TARGET;
    var octx = out.getContext('2d');
    octx.fillStyle = '#FFFFFF';
    octx.fillRect(0, 0, AUTOFIT_TARGET, AUTOFIT_TARGET);
    octx.imageSmoothingEnabled = true;
    octx.imageSmoothingQuality = 'high';
    var dx = Math.round((AUTOFIT_TARGET - drawW) / 2);
    var dy = Math.round((AUTOFIT_TARGET - drawH) / 2);
    octx.drawImage(clean, dx, dy, drawW, drawH);

    state.image.autofitCanvas = out;
    state.image.autofitMeta = {
      before: state.image.report ? state.image.report.fill.pct : 0,
      after: 87,
      w0: ow, h0: oh
    };
    state.displayMode = 'autofit';
    renderCanvas();
    renderAutoFitResult();
    return out;
  }

  function renderAutoFitResult() {
    var m = state.image.autofitMeta;
    if (!m) { autoFitResult.hidden = true; return; }
    autoFitResult.hidden = false;
    autoFitResult.replaceChildren();
    autoFitResult.appendChild(el('div', 'af-head', t('autoFitResultHead')));
    function afRow(text, cls) {
      var r = el('div', 'af-row');
      r.appendChild(el('span', cls ? 'af-val ' + cls : 'af-val', text));
      return r;
    }
    autoFitResult.appendChild(afRow(t('autoFitFillLine', { before: m.before.toFixed(1), after: m.after.toFixed(1) }), 'acc'));
    autoFitResult.appendChild(afRow(t('autoFitSizeLine', { w0: m.w0, h0: m.h0 }), ''));
    autoFitResult.appendChild(afRow(t('autoFitZoomLine', { v: verdictLabel('pass') }), 'ok'));
    autoFitResult.appendChild(afRow(t('autoFitPureLine'), 'ok'));
  }

  function autoFitDownloadFile() {
    if (!state.image.autofitCanvas) return;
    var fmt = autoFitFormat.value;
    var ext = fmt === 'image/jpeg' ? 'jpg' : (fmt === 'image/png' ? 'png' : 'webp');
    var quality = fmt === 'image/png' ? undefined : 0.95;
    var base = String(state.image.sourceLabel || 'image').replace(/\.[^.]+$/, '') || 'image';
    base = base.replace(/[\\/:*?"<>|]/g, '_');
    var filename = base + '-amazon-2000px-87pct.' + ext;
    state.image.autofitCanvas.toBlob(function (blob) {
      if (!blob) { toast(t('toastExportFailed')); return; }
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 1200);
      toast(t('toastDownloaded', { file: filename }));
    }, fmt, quality);
  }

  /* ---------------------------- title linter ---------------------------- */
  function runLinter(title, highlights) {
    var issues = [];
    function add(level, code, msg) { issues.push({ level: level, code: code, msg: msg }); }

    if (title.length > 75) add('fail', 'limit-75', t('lintLimit75'));
    if (highlights.length > 125) add('fail', 'limit-125', t('lintLimit125'));

    var lower = title.toLowerCase();
    var words = lower.match(/[\p{L}\p{N}]+/gu) || [];
    var rawWords = title.match(/[\p{L}\p{N}]+/gu) || [];
    var stop = STOPWORDS[activeLang] || STOPWORDS.en;

    var freq = {};
    for (var i = 0; i < words.length; i++) {
      var w = words[i];
      if (stop.has(w)) continue;
      freq[w] = (freq[w] || 0) + 1;
    }
    var reps = Object.keys(freq).filter(function (w) { return freq[w] > 2; }).sort(function (a, b) { return freq[b] - freq[a]; });
    for (var ri = 0; ri < reps.length; ri++) {
      add('warn', 'repeat', t('lintRepeat', { word: reps[ri], n: freq[reps[ri]] }));
    }

    var badChars = [];
    for (var ci = 0; ci < PROHIBITED_CHARS.length; ci++) {
      var ch = PROHIBITED_CHARS[ci];
      if (title.indexOf(ch) !== -1 || highlights.indexOf(ch) !== -1) badChars.push(ch);
    }
    if (badChars.length) add('warn', 'special', t('lintSpecial', { chars: badChars.join(' ') }));

    var promoRules = PROMO_RULES.concat(EU_PROMO[activeLang] || []);
    for (var pi = 0; pi < promoRules.length; pi++) {
      if (promoRules[pi].re.test(title)) add('warn', 'promo', t('lintPromo', { phrase: promoRules[pi].label }));
    }
    if (title.indexOf('#1') !== -1) add('warn', 'promo', t('lintHash1'));
    if (/\b100\s*%(?!\w)/i.test(title)) add('warn', 'promo', t('lint100'));

    if (EMOJI_RE.test(title) || EMOJI_RE.test(highlights)) add('warn', 'emoji', t('lintEmoji'));

    if (title !== title.trim()) add('warn', 'trim', t('lintTrim'));
    if (/\s{2,}/.test(title)) add('warn', 'spaces', t('lintDoubleSpace'));

    var caps = [];
    for (var cw = 0; cw < rawWords.length; cw++) {
      var rw = rawWords[cw];
      if (rw.length >= 4 && rw === rw.toUpperCase() && /\p{Lu}/u.test(rw) && !ACRONYMS.has(rw.toLowerCase())) caps.push(rw);
    }
    if (caps.length) {
      var uniq = [];
      for (var u = 0; u < caps.length; u++) if (uniq.indexOf(caps[u]) === -1) uniq.push(caps[u]);
      add('warn', 'caps', t('lintCaps', { words: uniq.join(', ') }));
    }

    var combined = title + ' ' + highlights;
    for (var q = 0; q < RESTRICTED_RULES.length; q++) {
      if (RESTRICTED_RULES[q].re.test(combined)) add('warn', 'restricted', t('lintRestricted', { phrase: RESTRICTED_RULES[q].label }));
    }

    return issues;
  }

  function smartSplit(title, highlights) {
    if (title.length <= 75) return { title: title, highlights: highlights, changed: false };
    var base = (highlights || '').trim();
    var baseLen = base.length;
    var budget = 125 - baseLen - (baseLen > 0 ? 1 : 0);
    var best = -1;
    for (var i = 75; i >= 1; i--) {
      if (DELIMS.has(title[i])) {
        if (title.slice(i + 1).trim().length <= budget) { best = i; break; }
      }
    }
    if (best === -1) {
      for (var j = 75; j >= 1; j--) { if (DELIMS.has(title[j])) { best = j; break; } }
    }
    if (best <= 0) best = 74;
    var newTitle = title.slice(0, best).trim();
    var overflow = title.slice(best + 1).trim();
    var newHighlights = (base ? base + ' ' : '') + overflow;
    return { title: newTitle, highlights: newHighlights, changed: true, exceeds: newHighlights.length > 125 };
  }

  /* ---------------------------- title UI ---------------------------- */
  function setCounter(counterEl, fillEl, len, max, okThreshold) {
    counterEl.textContent = String(len);
    var pct = Math.min(100, (len / max) * 100);
    fillEl.style.width = pct + '%';
    counterEl.classList.remove('ok', 'warn', 'fail');
    if (len <= okThreshold) {
      counterEl.classList.add('ok');
      fillEl.style.background = 'var(--pass)';
    } else if (len <= max) {
      counterEl.classList.add('warn');
      fillEl.style.background = 'var(--warn)';
    } else {
      counterEl.classList.add('fail');
      fillEl.style.background = 'var(--fail)';
    }
  }

  function renderLinter() {
    linter.replaceChildren();
    var issues = state.title.issues;
    if (!issues.length) {
      linter.appendChild(el('div', 'lint-empty', t('linterEmpty')));
      return;
    }
    for (var i = 0; i < issues.length; i++) {
      var it = issues[i];
      var row = el('div', 'lint-item');
      var lvl = it.level === 'fail' ? 'fail' : (it.level === 'warn' ? 'warn' : 'pass');
      row.appendChild(el('span', 'pill ' + lvl, verdictLabel(lvl)));
      row.appendChild(el('span', 'lint-msg', it.msg));
      linter.appendChild(row);
    }
  }

  function updatePreview() {
    previewTitle.textContent = state.title.title || t('previewTitleDefault');
    previewHighlights.textContent = state.title.highlights || t('previewHighlightsDefault');
  }

  function updateTitle() {
    state.title.title = titleInput.value;
    state.title.highlights = highlightsInput.value;
    state.title.issues = runLinter(state.title.title, state.title.highlights);
    setCounter(titleCount, titleProgress, state.title.title.length, 75, 65);
    setCounter(highlightsCount, highlightsProgress, state.title.highlights.length, 125, 125);
    renderLinter();
    updatePreview();
  }

  /* ---------------------------- Batch Image Audit (v1.2) ---------------------------- */
  function analyzeBatchRef(ref) {
    var dims = naturalOf(ref);
    var ow = dims.w, oh = dims.h;
    if (!ow || !oh) return null;
    var scale = Math.min(1, ANALYSIS_CAP / Math.max(ow, oh));
    var aw = Math.max(1, Math.round(ow * scale));
    var ah = Math.max(1, Math.round(oh * scale));
    var c = document.createElement('canvas');
    c.width = aw; c.height = ah;
    var x = c.getContext('2d', { willReadFrequently: true });
    x.drawImage(ref, 0, 0, aw, ah);
    var id = x.getImageData(0, 0, aw, ah);
    var data = id.data;

    var corners = [0, aw - 1, (ah - 1) * aw, ah * aw - 1];
    var rR = 0, rG = 0, rB = 0;
    for (var ci = 0; ci < 4; ci++) { var co = corners[ci] * 4; rR += data[co]; rG += data[co + 1]; rB += data[co + 2]; }
    rR /= 4; rG /= 4; rB /= 4;

    var mask = floodFillBackground(data, aw, ah);
    var pure = 0, total = 0;
    for (var i = 0; i < aw * ah; i++) { if (mask[i]) { total++; if (minCh(data, i * 4) === 255) pure++; } }
    var purePct = total ? (pure / total) * 100 : 0;

    var transparent = 0;
    for (var ti = 0; ti < aw * ah; ti++) if (data[ti * 4 + 3] < 255) transparent++;
    var hasTransparency = transparent > 0;

    var minX = aw, minY = ah, maxX = -1, maxY = -1, prod = 0;
    for (var y2 = 0; y2 < ah; y2++) {
      for (var x2 = 0; x2 < aw; x2++) {
        var o = (y2 * aw + x2) * 4;
        if (Math.abs(data[o] - rR) > 12 || Math.abs(data[o + 1] - rG) > 12 || Math.abs(data[o + 2] - rB) > 12) {
          prod++;
          if (x2 < minX) minX = x2;
          if (x2 > maxX) maxX = x2;
          if (y2 < minY) minY = y2;
          if (y2 > maxY) maxY = y2;
        }
      }
    }
    var fillPct = 0;
    if (prod > 0 && maxX >= minX && maxY >= minY) {
      var bw = (maxX - minX + 1) / scale;
      var bh = (maxY - minY + 1) / scale;
      fillPct = Math.max(bw / ow, bh / oh) * 100;
    }

    var longest = Math.max(ow, oh);
    var zoomV = longest >= 1600 ? 'pass' : (longest >= 1000 ? 'warn' : 'fail');
    var pureV = purePct >= 98.5 ? 'pass' : (purePct >= 92 ? 'warn' : 'fail');
    var fillV = fillPct >= 85 ? 'pass' : (fillPct >= 80 ? 'warn' : 'fail');
    var alphaV = hasTransparency ? 'fail' : 'pass';
    var verdict = (pureV === 'fail' || fillV === 'fail' || zoomV === 'fail' || alphaV === 'fail') ? 'fail'
      : ((pureV === 'warn' || fillV === 'warn' || zoomV === 'warn') ? 'warn' : 'pass');

    return {
      naturalWidth: ow, naturalHeight: oh,
      pureWhite: { pct: purePct, verdict: pureV },
      fill: { pct: fillPct, verdict: fillV },
      zoom: { longestSide: longest, verdict: zoomV },
      alpha: { has: hasTransparency },
      verdict: verdict
    };
  }

  function processBatchFile(file) {
    return new Promise(function (resolve) {
      var okTypes = ['image/jpeg', 'image/png', 'image/webp'];
      if (okTypes.indexOf(file.type) === -1) { resolve({ filename: file.name, error: 'unsupported' }); return; }
      if (file.size > BATCH_MAX_BYTES) { resolve({ filename: file.name, error: 'tooBig' }); return; }
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () {
        URL.revokeObjectURL(url);
        var r = analyzeBatchRef(img);
        r.filename = file.name;
        resolve(r);
      };
      img.onerror = function () {
        URL.revokeObjectURL(url);
        resolve({ filename: file.name, error: 'decode' });
      };
      img.src = url;
    });
  }

  async function runBatch() {
    var files = batchState.files;
    if (!files.length) { toast(t('batchNoFiles')); return; }
    batchState.results = [];
    batchState.running = true;
    batchRunBtn.disabled = true;
    batchProgressWrap.hidden = false;
    batchSummary.hidden = true;
    batchCsvBtn.hidden = true;
    batchError.hidden = true;
    batchTableBody.replaceChildren();
    for (var i = 0; i < files.length; i++) {
      batchProgressText.textContent = t('batchProgress', { done: i + 1, total: files.length });
      batchProgressFill.style.width = (((i + 1) / files.length) * 100) + '%';
      var r = await processBatchFile(files[i]);
      batchState.results.push(r);
      renderBatchRow(r);
      await new Promise(function (res) { setTimeout(res, 0); });
    }
    batchState.running = false;
    batchRunBtn.disabled = false;
    batchProgressWrap.hidden = true;
    renderBatchSummary();
    batchCsvBtn.hidden = false;
  }

  function renderBatchRow(r) {
    var tr = el('tr');
    tr.appendChild(el('td', 'fname', r.filename || '—'));
    tr.appendChild(el('td', 'num', r.error ? '—' : (r.naturalWidth + '×' + r.naturalHeight)));

    var zoomTd = el('td', 'num');
    if (r.error) zoomTd.textContent = '—';
    else { zoomTd.textContent = r.zoom.longestSide + 'px'; zoomTd.classList.add('v-' + r.zoom.verdict); }
    tr.appendChild(zoomTd);

    tr.appendChild(el('td', 'num', r.error ? '—' : (r.pureWhite.pct.toFixed(1) + '%')));
    tr.appendChild(el('td', 'num', r.error ? '—' : (r.fill.pct.toFixed(1) + '%')));
    tr.appendChild(el('td', 'num', r.error ? '—' : (r.alpha.has ? t('batchAlphaYes') : t('batchAlphaNo'))));
    tr.appendChild(el('td', 'v-' + (r.error ? 'fail' : r.verdict), r.error ? verdictLabel('fail') : verdictLabel(r.verdict)));
    batchTableBody.appendChild(tr);
  }

  function renderBatchSummary() {
    var r = batchState.results;
    var total = r.length;
    var pass = r.filter(function (x) { return !x.error && x.verdict === 'pass'; }).length;
    var warn = r.filter(function (x) { return !x.error && x.verdict === 'warn'; }).length;
    var fail = r.filter(function (x) { return x.error || x.verdict === 'fail'; }).length;
    batchSummary.replaceChildren();
    batchSummary.appendChild(el('span', '', t('batchSummaryLine', { total: total, pass: pass, warn: warn, fail: fail })));
    batchSummary.hidden = false;
  }

  function clearBatch() {
    batchState.files = [];
    batchState.results = [];
    batchState.running = false;
    batchRunBtn.disabled = false;
    batchProgressWrap.hidden = true;
    batchSummary.hidden = true;
    batchCsvBtn.hidden = true;
    batchError.hidden = true;
    batchTableBody.replaceChildren();
    batchTableBody.appendChild(batchEmptyRow);
    toast(t('batchClearDone'));
  }

  function addBatchFiles(fileList) {
    var arr = Array.prototype.slice.call(fileList || []);
    var added = 0;
    var tooMany = false;
    for (var i = 0; i < arr.length; i++) {
      var f = arr[i];
      if (batchState.files.length >= BATCH_MAX_FILES) { tooMany = true; break; }
      if (f.size > BATCH_MAX_BYTES) { toast(t('batchErrTooBig', { file: f.name })); continue; }
      var okTypes = ['image/jpeg', 'image/png', 'image/webp'];
      if (okTypes.indexOf(f.type) === -1) { toast(t('batchErrUnsupported')); continue; }
      batchState.files.push(f);
      added++;
    }
    if (tooMany) {
      batchError.textContent = t('batchErrTooMany');
      batchError.hidden = false;
    }
    if (added > 0) toast(t('batchAdded', { n: added }));
  }

  function csvCell(v) {
    var s = String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function exportBatchCsv() {
    if (!batchState.results.length) { toast(t('batchNoFiles')); return; }
    var header = [t('batchThFilename'), t('batchThDimensions'), t('batchThZoom'), t('batchThPureWhite'), t('batchThFill'), t('batchThAlpha'), t('batchThVerdict')];
    var lines = [header.map(csvCell).join(',')];
    for (var i = 0; i < batchState.results.length; i++) {
      var r = batchState.results[i];
      var row = [
        r.filename || '—',
        r.error ? '—' : (r.naturalWidth + '×' + r.naturalHeight),
        r.error ? '—' : (r.zoom.longestSide + 'px'),
        r.error ? '—' : (r.pureWhite.pct.toFixed(1) + '%'),
        r.error ? '—' : (r.fill.pct.toFixed(1) + '%'),
        r.error ? '—' : (r.alpha.has ? t('batchAlphaYes') : t('batchAlphaNo')),
        r.error ? verdictLabel('fail') : verdictLabel(r.verdict)
      ];
      lines.push(row.map(csvCell).join(','));
    }
    var csv = '﻿' + lines.join('\r\n');
    downloadBlob('batch-image-audit.csv', csv, 'text/csv;charset=utf-8');
    toast(t('toastDownloaded', { file: 'batch-image-audit.csv' }));
  }

  /* ---------------------------- Backend terms & bullets (v1.2) ---------------------------- */
  function backendByteCount(s) {
    return new TextEncoder().encode(s).length;
  }

  function runBackendLinter() {
    var issues = [];
    var s = backendTerms.value;
    if (/,/.test(s)) issues.push({ level: 'warn', code: 'comma', msg: t('backendLintComma') });
    var asin = s.match(ASIN_RE);
    if (asin) issues.push({ level: 'warn', code: 'asin', msg: t('backendLintAsin', { asin: asin[0] }) });
    var promo = BACKEND_PROMO[activeLang] || BACKEND_PROMO.en;
    for (var i = 0; i < promo.length; i++) {
      if (promo[i].re.test(s)) issues.push({ level: 'warn', code: 'promo', msg: t('backendLintPromo', { word: promo[i].w }) });
    }
    if (s.indexOf('#1') !== -1) issues.push({ level: 'warn', code: 'promo', msg: t('backendLintPromo', { word: '#1' }) });
    state.backend.issues = issues;
    renderBackend();
  }

  function renderBackend() {
    var s = backendTerms.value;
    var bytes = backendByteCount(s);
    var chars = s.length;
    backendBytesNum.textContent = String(bytes);
    backendCharsNum.textContent = String(chars);
    backendBytes.classList.toggle('fail', bytes > 249);
    backendBytes.classList.toggle('ok', bytes <= 249);
    backendStatus.textContent = bytes > 249 ? t('backendStatusFail') : t('backendStatusOk');
    backendStatus.className = 'pill ' + (bytes > 249 ? 'fail' : 'neutral');

    backendLinter.replaceChildren();
    var issues = state.backend.issues;
    if (!issues.length) {
      backendLinter.appendChild(el('div', 'lint-empty', t('linterEmpty')));
      return;
    }
    for (var i = 0; i < issues.length; i++) {
      var it = issues[i];
      var row = el('div', 'lint-item');
      var lvl = it.level === 'fail' ? 'fail' : 'warn';
      row.appendChild(el('span', 'pill ' + lvl, verdictLabel(lvl)));
      row.appendChild(el('span', 'lint-msg', it.msg));
      backendLinter.appendChild(row);
    }
  }

  function cleanBackendTerms(raw) {
    var titleWords = new Set();
    var tw = (titleInput.value || '').toLowerCase().match(/[\p{L}\p{N}]+/gu) || [];
    for (var i = 0; i < tw.length; i++) titleWords.add(tw[i]);
    var stop = STOPWORDS[activeLang] || STOPWORDS.en;
    var promo = BACKEND_PROMO[activeLang] || BACKEND_PROMO.en;
    var s = raw.replace(/,/g, ' ').replace(/[!$?_{}^¬¦~#<>|*;]/g, ' ');
    var words = s.match(/[\p{L}\p{N}]+/gu) || [];
    var seen = new Set();
    var out = [];
    for (var j = 0; j < words.length; j++) {
      var w = words[j];
      var lw = w.toLowerCase();
      if (stop.has(lw)) continue;
      if (titleWords.has(lw)) continue;
      if (seen.has(lw)) continue;
      if (ASIN_RE.test(w)) continue;
      if (/^[0-9]+$/.test(w)) continue;
      var isPromo = false;
      for (var k = 0; k < promo.length; k++) if (promo[k].re.test(w)) { isPromo = true; break; }
      if (isPromo) continue;
      seen.add(lw);
      out.push(w);
    }
    var joined = out.join(' ');
    while (out.length && backendByteCount(joined) > 249) {
      out.pop();
      joined = out.join(' ');
    }
    return joined;
  }

  function applyBackendClean() {
    var before = backendByteCount(backendTerms.value);
    var cleaned = cleanBackendTerms(backendTerms.value);
    backendTerms.value = cleaned;
    runBackendLinter();
    var after = backendByteCount(cleaned);
    if (cleaned === backendTerms.value && before <= 249 && after === before) {
      toast(t('backendCleanNoChange'));
    } else {
      toast(t('backendCleanDone', { bytes: after }));
    }
  }

  function runBulletLinter() {
    var issues = [];
    var bullets = [];
    for (var n = 1; n <= 5; n++) bullets.push({ n: n, text: $('bullet' + n).value });
    var promoRules = PROMO_RULES.concat(EU_PROMO[activeLang] || []);
    var medical = BULLET_MEDICAL[activeLang] || BULLET_MEDICAL.en;
    bullets.forEach(function (b) {
      var txt = b.text;
      var len = txt.length;
      if (len > 500) issues.push({ level: 'fail', code: 'len', msg: t('bulletTooLongFail', { n: b.n, len: len }) });
      else if (len > 250) issues.push({ level: 'warn', code: 'len', msg: t('bulletTooLong', { n: b.n, len: len }) });

      var rawWords = txt.match(/[\p{L}\p{N}]+/gu) || [];
      var caps = [];
      for (var i = 0; i < rawWords.length; i++) {
        var rw = rawWords[i];
        if (rw.length >= 4 && rw === rw.toUpperCase() && /\p{Lu}/u.test(rw) && !ACRONYMS.has(rw.toLowerCase())) caps.push(rw);
      }
      if (caps.length) {
        var uniq = [];
        for (var u = 0; u < caps.length; u++) if (uniq.indexOf(caps[u]) === -1) uniq.push(caps[u]);
        issues.push({ level: 'warn', code: 'caps', msg: t('bulletAllCaps', { n: b.n, words: uniq.join(', ') }) });
      }
      if (/[<>]/.test(txt) || /&[a-z]+;/i.test(txt)) issues.push({ level: 'warn', code: 'html', msg: t('bulletHtml', { n: b.n }) });
      if (EMOJI_RE.test(txt)) issues.push({ level: 'warn', code: 'emoji', msg: t('bulletEmoji', { n: b.n }) });
      for (var p = 0; p < promoRules.length; p++) if (promoRules[p].re.test(txt)) issues.push({ level: 'warn', code: 'promo', msg: t('bulletPromo', { n: b.n, phrase: promoRules[p].label }) });
      if (txt.indexOf('#1') !== -1) issues.push({ level: 'warn', code: 'promo', msg: t('bulletPromo', { n: b.n, phrase: '"#1"' }) });
      if (/\b100\s*%(?!\w)/i.test(txt)) issues.push({ level: 'warn', code: 'promo', msg: t('bulletPromo', { n: b.n, phrase: '"100%"' }) });
      for (var m2 = 0; m2 < medical.length; m2++) if (medical[m2].re.test(txt)) issues.push({ level: 'warn', code: 'medical', msg: t('bulletMedical', { n: b.n, phrase: medical[m2].w }) });
    });
    state.backend.bulletIssues = issues;
    renderBullets();
  }

  function renderBullets() {
    for (var n = 1; n <= 5; n++) $('bullet' + n + 'Count').textContent = String($('bullet' + n).value.length);
    bulletsLinter.replaceChildren();
    var issues = state.backend.bulletIssues;
    if (!issues.length) {
      bulletsLinter.appendChild(el('div', 'lint-empty', t('bulletOk')));
      return;
    }
    for (var i = 0; i < issues.length; i++) {
      var it = issues[i];
      var row = el('div', 'lint-item');
      var lvl = it.level === 'fail' ? 'fail' : 'warn';
      row.appendChild(el('span', 'pill ' + lvl, verdictLabel(lvl)));
      row.appendChild(el('span', 'lint-msg', it.msg));
      bulletsLinter.appendChild(row);
    }
  }

  /* ---------------------------- report export ---------------------------- */
  function buildReport() {
    var im = state.image;
    var tt = state.title;
    var now = new Date().toISOString();
    var md = [];
    md.push('# Amazon Listing Suppression Guard — Audit Report');
    md.push('');
    md.push('_Generated ' + now + ' · Velvet Studio · 100% browser-local_');
    md.push('');
    md.push('## Main Image');
    if (im.loaded && im.report) {
      var r = im.report;
      md.push('- Source: ' + im.sourceLabel);
      md.push('- Dimensions: ' + r.naturalWidth + ' × ' + r.naturalHeight + ' px');
      md.push('- Pure-white background: **' + r.pureWhite.pct.toFixed(2) + '%** — ' + VERDICT_EN[r.pureWhite.verdict]);
      if (r.transparent && r.transparent.has) md.push('- Transparency: ⚠ ' + r.transparent.pct.toFixed(1) + '% transparent pixels (Amazon requires solid #FFFFFF)');
      md.push('- 85% frame fill (longest dim): **' + r.fill.pct.toFixed(1) + '%** — ' + VERDICT_EN[r.fill.verdict]);
      md.push('- Zoom / resolution (longest side): **' + r.zoom.longestSide + ' px** — ' + VERDICT_EN[r.zoom.verdict]);
      md.push('- Format: ' + r.format + (r.fileSize.bytes ? ' · ' + r.fileSize.label : ''));
      md.push('- Aspect ratio: ' + r.aspectRatio.value + (r.aspectRatio.verdict === 'warn' ? ' (extreme)' : ''));
      md.push('- AI synthetic performer disclosure: ' + (r.aiSynthetic ? 'YES — flag required' : 'No'));
    } else {
      md.push('- _No image analyzed._');
    }
    md.push('');
    md.push('## Title & Highlights');
    md.push('- Title length: **' + tt.title.length + ' / 75**' + (tt.title.length > 75 ? ' — FAIL' : ''));
    md.push('- Item Highlights length: **' + tt.highlights.length + ' / 125**' + (tt.highlights.length > 125 ? ' — FAIL' : ''));
    if (tt.issues.length) {
      md.push('- Linter issues:');
      for (var i = 0; i < tt.issues.length; i++) md.push('  - [' + tt.issues[i].level.toUpperCase() + '] ' + tt.issues[i].msg);
    } else {
      md.push('- Linter issues: none');
    }
    md.push('');
    md.push('---');
    md.push('Need compliant main images or A+ packs in 48h? https://destinations.velvetjourneys.online/work-with-me/');

    var json = {
      generatedAt: now,
      tool: 'Amazon Listing Suppression Guard',
      edition: '2026',
      image: (im.loaded && im.report) ? {
        source: im.sourceLabel,
        naturalWidth: im.report.naturalWidth,
        naturalHeight: im.report.naturalHeight,
        pureWhite: { pct: +im.report.pureWhite.pct.toFixed(2), verdict: im.report.pureWhite.verdict },
        transparent: { has: im.report.transparent.has, pct: +im.report.transparent.pct.toFixed(2) },
        fill: { pctLongestDim: +im.report.fill.pct.toFixed(1), pctArea: +im.report.fill.area.toFixed(1), verdict: im.report.fill.verdict },
        zoom: { longestSide: im.report.zoom.longestSide, verdict: im.report.zoom.verdict },
        format: im.report.format,
        fileSizeBytes: im.report.fileSize.bytes,
        aspectRatio: im.report.aspectRatio.value,
        aiSynthetic: im.report.aiSynthetic,
        overall: im.report.overall
      } : null,
      title: {
        title: tt.title,
        highlights: tt.highlights,
        titleLength: tt.title.length,
        highlightsLength: tt.highlights.length,
        issues: tt.issues
      }
    };

    return { markdown: md.join('\n'), json: JSON.stringify(json, null, 2) };
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; }).catch(function () { return fallbackCopy(text); });
    }
    return Promise.resolve(fallbackCopy(text));
  }
  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  function downloadBlob(filename, text, mime) {
    var blob = new Blob([text], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1200);
  }

  /* ---------------------------- i18n ---------------------------- */
  function applyLang() {
    document.documentElement.lang = activeLang;
    document.title = t('title');

    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) {
      var key = nodes[i].getAttribute('data-i18n');
      var p = nodes[i].getAttribute('data-i18n-param');
      nodes[i].textContent = p !== null ? t(key, { n: p }) : t(key);
    }
    var ph = document.querySelectorAll('[data-i18n-placeholder]');
    for (var i2 = 0; i2 < ph.length; i2++) {
      ph[i2].setAttribute('placeholder', t(ph[i2].getAttribute('data-i18n-placeholder')));
    }
    var al = document.querySelectorAll('[data-i18n-aria-label]');
    for (var i3 = 0; i3 < al.length; i3++) {
      al[i3].setAttribute('aria-label', t(al[i3].getAttribute('data-i18n-aria-label')));
    }

    langSelect.value = activeLang;
    updateThemeLabel();
    updateSnapLabel();
    updateTitle();
    renderMetrics();
    aiDisclosureNote.hidden = !aiSynthetic.checked;
    renderBackend();
    renderBullets();
    if (batchState.results.length) renderBatchSummary();
    if (state.image.autofitMeta) renderAutoFitResult();
  }

  function setLang(lang) {
    if (LANG_KEYS.indexOf(lang) === -1) lang = 'en';
    activeLang = lang;
    try { localStorage.setItem('velvet-lang', lang); } catch (e) { /* ignore */ }
    applyLang();
  }

  /* ---------------------------- events ---------------------------- */
  function wireEvents() {
    langSelect.addEventListener('change', function () { setLang(langSelect.value); });

    themeToggle.addEventListener('click', function () {
      setTheme(state.theme === 'dark' ? 'light' : 'dark');
    });

    tabBtnImage.addEventListener('click', function () { showTab('image'); });
    tabBtnTitle.addEventListener('click', function () { showTab('title'); });
    tabBtnBatch.addEventListener('click', function () { showTab('batch'); });
    tabBtnBackend.addEventListener('click', function () { showTab('backend'); });

    tabList.addEventListener('keydown', function (e) {
      var key = e.key;
      if (key !== 'ArrowRight' && key !== 'ArrowLeft' && key !== 'Home' && key !== 'End') return;
      var idx = -1;
      for (var i = 0; i < TABS.length; i++) if (TABS[i].id === state.tab) { idx = i; break; }
      var target = null;
      if (key === 'Home') target = TABS[0];
      else if (key === 'End') target = TABS[TABS.length - 1];
      else if (key === 'ArrowRight') target = TABS[(idx + 1) % TABS.length];
      else target = TABS[(idx - 1 + TABS.length) % TABS.length];
      if (target) {
        e.preventDefault();
        showTab(target.id);
        target.btn.focus();
      }
    });

    document.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      if (!exportMenu.hidden) exportMenu.hidden = true;
      if (!toastEl.hidden) { toastEl.hidden = true; clearTimeout(toastTimer); }
    });

    exportBtn.addEventListener('click', function (e) {
      e.stopPropagation();
      exportMenu.hidden = !exportMenu.hidden;
    });
    document.addEventListener('click', function (e) {
      if (!e.target.closest('.export-wrap')) exportMenu.hidden = true;
    });

    copyMd.addEventListener('click', function () {
      exportMenu.hidden = true;
      var rep = buildReport();
      copyText(rep.markdown).then(function (ok) {
        toast(ok ? t('toastMarkdownCopied') : t('toastCopyFailed'));
      });
    });
    downloadJson.addEventListener('click', function () {
      exportMenu.hidden = true;
      var rep = buildReport();
      downloadBlob('listing-suppression-guard-report.json', rep.json, 'application/json');
      toast(t('toastJsonDownloaded'));
    });

    dropzone.addEventListener('click', function () { fileInput.click(); });
    dropzone.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); }
    });
    fileInput.addEventListener('change', function () { loadFile(fileInput.files[0]); fileInput.value = ''; });

    ['dragenter', 'dragover'].forEach(function (ev) {
      dropzone.addEventListener(ev, function (e) { e.preventDefault(); dropzone.classList.add('dragover'); });
    });
    ['dragleave', 'drop'].forEach(function (ev) {
      dropzone.addEventListener(ev, function (e) { e.preventDefault(); dropzone.classList.remove('dragover'); });
    });
    dropzone.addEventListener('drop', function (e) {
      var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) loadFile(f);
    });

    demoFail.addEventListener('click', function () { loadDemo(false); });
    demoPass.addEventListener('click', function () { loadDemo(true); });

    aiSynthetic.addEventListener('change', function () {
      aiDisclosureNote.hidden = !aiSynthetic.checked;
      if (state.image.report) { state.image.report.aiSynthetic = aiSynthetic.checked; }
    });

    toggleHeat.addEventListener('click', function () {
      state.overlays.heat = !state.overlays.heat;
      state.displayMode = 'original';
      toggleHeat.setAttribute('aria-pressed', String(state.overlays.heat));
      renderCanvas();
    });
    toggleGuide.addEventListener('click', function () {
      state.overlays.guide = !state.overlays.guide;
      state.displayMode = 'original';
      toggleGuide.setAttribute('aria-pressed', String(state.overlays.guide));
      renderCanvas();
    });

    snapTolerance.addEventListener('input', function () {
      snapToleranceVal.textContent = snapTolerance.value;
    });
    snapPreview.addEventListener('click', previewSnap);
    snapFormat.addEventListener('change', updateSnapLabel);
    snapDownload.addEventListener('click', snapDownloadFile);

    autoFitRun.addEventListener('click', function () {
      if (autoFit85()) autoFitDownloadFile();
    });

    titleInput.addEventListener('input', updateTitle);
    highlightsInput.addEventListener('input', updateTitle);

    demoOverlimit.addEventListener('click', function () {
      titleInput.value = DEMO_TITLE;
      highlightsInput.value = '';
      updateTitle();
      toast(t('toastOverlimitLoaded'));
    });
    smartSplitBtn.addEventListener('click', function () {
      var res = smartSplit(titleInput.value, highlightsInput.value);
      titleInput.value = res.title;
      highlightsInput.value = res.highlights;
      updateTitle();
      if (!res.changed) toast(t('toastSplitAlready'));
      else if (res.exceeds) toast(t('toastSplitOverflow'));
      else toast(t('toastSplitApplied'));
    });

    // batch
    batchDropzone.addEventListener('click', function () { batchFileInput.click(); });
    batchDropzone.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); batchFileInput.click(); }
    });
    batchFileInput.addEventListener('change', function () { addBatchFiles(batchFileInput.files); batchFileInput.value = ''; });
    ['dragenter', 'dragover'].forEach(function (ev) {
      batchDropzone.addEventListener(ev, function (e) { e.preventDefault(); batchDropzone.classList.add('dragover'); });
    });
    ['dragleave', 'drop'].forEach(function (ev) {
      batchDropzone.addEventListener(ev, function (e) { e.preventDefault(); batchDropzone.classList.remove('dragover'); });
    });
    batchDropzone.addEventListener('drop', function (e) {
      var files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length) addBatchFiles(files);
    });
    batchRunBtn.addEventListener('click', function () { runBatch(); });
    batchClearBtn.addEventListener('click', clearBatch);
    batchCsvBtn.addEventListener('click', exportBatchCsv);

    // backend
    backendTerms.addEventListener('input', runBackendLinter);
    backendClean.addEventListener('click', applyBackendClean);
    backendDemoFail.addEventListener('click', function () {
      var demo = BACKEND_DEMO[activeLang] || BACKEND_DEMO.en;
      backendTerms.value = demo.fail;
      runBackendLinter();
    });
    backendDemoClean.addEventListener('click', function () {
      var demo = BACKEND_DEMO[activeLang] || BACKEND_DEMO.en;
      backendTerms.value = demo.clean;
      runBackendLinter();
    });
    for (var bn = 1; bn <= 5; bn++) {
      $('bullet' + bn).addEventListener('input', runBulletLinter);
    }
  }

  /* ---------------------------- init ---------------------------- */
  function init() {
    var savedTheme = 'dark';
    try { savedTheme = localStorage.getItem('velvet-theme') || 'dark'; } catch (e) { savedTheme = 'dark'; }
    setTheme(savedTheme === 'light' ? 'light' : 'dark');

    var params = new URLSearchParams(location.search);
    var ql = params.get('lang');
    var savedLang = 'en';
    try { savedLang = localStorage.getItem('velvet-lang') || 'en'; } catch (e) { savedLang = 'en'; }
    if (ql !== null) {
      activeLang = LANG_KEYS.indexOf(ql) !== -1 ? ql : 'en';
    } else {
      activeLang = LANG_KEYS.indexOf(savedLang) !== -1 ? savedLang : 'en';
    }
    try { localStorage.setItem('velvet-lang', activeLang); } catch (e) { /* ignore */ }

    previewImg.src = TRANSPARENT_PIXEL;
    wireEvents();
    applyLang();

    if (params.get('demo') === 'fail') loadDemo(false);
    else if (params.get('demo') === 'pass') loadDemo(true);

    window.__GUARD__ = {
      state: state,
      buildReport: buildReport,
      runLinter: runLinter,
      smartSplit: smartSplit,
      loadDemo: loadDemo,
      analyze: analyze,
      previewSnap: previewSnap,
      buildFailingDemo: buildFailingDemo,
      buildCompliantDemo: buildCompliantDemo,
      DEMO_TITLE: DEMO_TITLE,
      setLang: setLang,
      getLang: function () { return activeLang; },
      autoFit85: autoFit85,
      analyzeBatchRef: analyzeBatchRef,
      cleanBackendTerms: cleanBackendTerms,
      runBackendLinter: runBackendLinter,
      runBulletLinter: runBulletLinter,
      backendByteCount: backendByteCount,
      batchState: batchState,
      LOCALES: LOCALES,
      LANG_KEYS: LANG_KEYS
    };
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
