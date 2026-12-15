/* =========================================================================
   Amazon Listing Suppression Guard — 2026 Edition
   100% client-side, zero-backend, zero-upload, offline-capable.

   Security invariants (audited):
   - No innerHTML anywhere. All DOM text uses textContent / createElement.
   - No inline scripts or inline style attributes (strict CSP compatible).
   - All regexes are linear-time (no nested quantifiers -> no ReDoS).
   - objectURLs are revoked after image load; canvas buffers are replaced,
     never accumulated, across repeated uploads.

   i18n (audited): 6 locales (en/de/fr/es/it/pl), ?lang= whitelist, localStorage
   persistence, documentElement.lang + <title> sync, locale-aware stopwords and
   EU promo triggers.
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
  var TRANSPARENT_PIXEL = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==';
  var VERDICT_EN = { pass: 'PASS', warn: 'WARN', fail: 'FAIL' };
  var EMOJI_RE = /\p{Extended_Pictographic}/u;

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
      brandSub: 'Main image pixel audit · 75-char title & highlights splitter · Velvet Studio',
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
      panel1Head: 'Main Image Compliance Scanner',
      panel1Sub: 'HTML5 canvas pixel audit of the Amazon 2026 main image policy — pure-white background, 85% frame fill, zoom resolution.',
      panel2Head: '2026 Title (≤75 Chars) & Item Highlights (≤125 Chars) Splitter',
      panel2Sub: 'Compliance linter, overflow smart-split, and a live 375px Amazon mobile search preview.',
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
      metricEmpty: 'Load an image to see compliance metrics.',
      metricPureWhite: 'Pure-White Background',
      metricFill: '85% Frame Fill',
      metricZoom: 'Zoom / Resolution',
      metricFormat: 'Format · Aspect · Weight',
      pureWhiteValue: '{pct}% pure #FFFFFF',
      pureWhiteDetail: '{pct}% pure · {n} off/non-white of {total} background px',
      pureWhiteDarkDetail: 'Non-white perimeter ({pct}% pure #FFFFFF) · dark/colored background detected',
      pureWhiteTransparentDetail: 'Transparent background detected — Amazon requires solid #FFFFFF.',
      fillValue: '{pct}% longest dim',
      fillDetail: 'Area coverage {area}% · Amazon 85% longest-dimension rule',
      zoomDetail: 'Longest side {n} px · optimal ≥1600',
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
      snapBeforeAfter: 'Before: {before}% → After Snap: {after}% #FFFFFF'
    },
    de: {
      title: 'Amazon Listing Suppression Guard — Ausgabe 2026',
      badgeEdition: 'Richtlinien-Ausgabe 2026',
      brandSub: 'Pixel-Audit des Hauptbildes · Titel- & Highlights-Splitter (75 Zeichen) · Velvet Studio',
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
      panel1Head: 'Compliance-Scanner für Hauptbilder',
      panel1Sub: 'HTML5-Canvas-Pixel-Audit der Amazon-2026-Hauptbildrichtlinie — reinweißer Hintergrund, 85 % Rahmenfüllung, Zoom-Auflösung.',
      panel2Head: '2026 Splitter für Titel (≤75 Z.) & Item-Highlights (≤125 Z.)',
      panel2Sub: 'Compliance-Linter, intelligente Overflow-Aufteilung und eine Live-Vorschau der mobilen Amazon-Suche (375 px).',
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
      metricEmpty: 'Bild laden, um Compliance-Metriken zu sehen.',
      metricPureWhite: 'Reinweißer Hintergrund',
      metricFill: '85 % Rahmenfüllung',
      metricZoom: 'Zoom / Auflösung',
      metricFormat: 'Format · Seitenverhältnis · Gewicht',
      pureWhiteValue: '{pct} % reines #FFFFFF',
      pureWhiteDetail: '{pct} % rein · {n} nicht-reine von {total} Hintergrundpixeln',
      pureWhiteDarkDetail: 'Nicht-weißer Rand ({pct} % reines #FFFFFF) · dunkler/farbiger Hintergrund erkannt',
      pureWhiteTransparentDetail: 'Transparenter Hintergrund erkannt — Amazon verlangt vollflächig #FFFFFF.',
      fillValue: '{pct} % längste Seite',
      fillDetail: 'Flächenabdeckung {area} % · Amazon-Regel: 85 % der längsten Seite',
      zoomDetail: 'Längste Seite {n} px · optimal ≥1600',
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
      snapBeforeAfter: 'Vorher: {before} % → Nach Snap: {after} % #FFFFFF'
    },
    fr: {
      title: 'Amazon Listing Suppression Guard — Édition 2026',
      badgeEdition: 'Édition règles 2026',
      brandSub: 'Audit pixel de l’image principale · Séparateur titre 75 car. & points forts · Velvet Studio',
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
      panel1Head: 'Scanner de conformité de l’image principale',
      panel1Sub: 'Audit pixel HTML5 canvas de la règle image principale Amazon 2026 — fond blanc pur, remplissage 85 %, résolution zoom.',
      panel2Head: 'Séparateur 2026 Titre (≤75 car.) & points forts (≤125 car.)',
      panel2Sub: 'Linter de conformité, découpage intelligent du surplus et aperçu mobile Amazon 375 px en direct.',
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
      metricEmpty: 'Chargez une image pour voir les métriques de conformité.',
      metricPureWhite: 'Fond blanc pur',
      metricFill: 'Remplissage 85 %',
      metricZoom: 'Zoom / résolution',
      metricFormat: 'Format · Ratio · Poids',
      pureWhiteValue: '{pct} % de #FFFFFF pur',
      pureWhiteDetail: '{pct} % pur · {n} pixels non purs sur {total} px de fond',
      pureWhiteDarkDetail: 'Périmètre non blanc ({pct} % de #FFFFFF pur) · fond sombre/coloré détecté',
      pureWhiteTransparentDetail: 'Fond transparent détecté — Amazon exige un #FFFFFF opaque.',
      fillValue: '{pct} % côté le plus long',
      fillDetail: 'Couverture de surface {area} % · règle Amazon : 85 % du côté le plus long',
      zoomDetail: 'Côté le plus long {n} px · optimal ≥1600',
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
      snapBeforeAfter: 'Avant : {before} % → Après snap : {after} % #FFFFFF'
    },
    es: {
      title: 'Amazon Listing Suppression Guard — Edición 2026',
      badgeEdition: 'Edición normativa 2026',
      brandSub: 'Auditoría de píxeles de la imagen principal · Divisor de título (75 car.) y viñetas · Velvet Studio',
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
      panel1Head: 'Escáner de conformidad de imagen principal',
      panel1Sub: 'Auditoría de píxeles HTML5 canvas de la política de imagen principal de Amazon 2026 — fondo blanco puro, relleno 85 %, resolución de zoom.',
      panel2Head: 'Divisor 2026 de título (≤75 car.) y viñetas (≤125 car.)',
      panel2Sub: 'Linter de conformidad, división inteligente del excedente y vista previa móvil de Amazon de 375 px en vivo.',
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
      metricEmpty: 'Carga una imagen para ver las métricas de conformidad.',
      metricPureWhite: 'Fondo blanco puro',
      metricFill: 'Relleno del 85 %',
      metricZoom: 'Zoom / resolución',
      metricFormat: 'Formato · Proporción · Peso',
      pureWhiteValue: '{pct} % de #FFFFFF puro',
      pureWhiteDetail: '{pct} % puro · {n} píxeles no puros de {total} px de fondo',
      pureWhiteDarkDetail: 'Perímetro no blanco ({pct} % de #FFFFFF puro) · fondo oscuro/de color detectado',
      pureWhiteTransparentDetail: 'Fondo transparente detectado — Amazon exige un #FFFFFF sólido.',
      fillValue: '{pct} % lado más largo',
      fillDetail: 'Cobertura de área {area} % · regla Amazon: 85 % del lado más largo',
      zoomDetail: 'Lado más largo {n} px · óptimo ≥1600',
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
      snapBeforeAfter: 'Antes: {before} % → Después del ajuste: {after} % #FFFFFF'
    },
    it: {
      title: 'Amazon Listing Suppression Guard — Edizione 2026',
      badgeEdition: 'Edizione normativa 2026',
      brandSub: 'Audit pixel dell’immagine principale · Divisore titolo 75 car. e punti salienti · Velvet Studio',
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
      panel1Head: 'Scanner di conformità immagine principale',
      panel1Sub: 'Audit pixel HTML5 canvas della policy immagine principale Amazon 2026 — sfondo bianco puro, riempimento 85 %, risoluzione zoom.',
      panel2Head: 'Divisore 2026 titolo (≤75 car.) e punti salienti (≤125 car.)',
      panel2Sub: 'Linter di conformità, divisione intelligente dell’eccedenza e anteprima mobile Amazon 375 px in tempo reale.',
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
      metricEmpty: 'Carica un’immagine per vedere le metriche di conformità.',
      metricPureWhite: 'Sfondo bianco puro',
      metricFill: 'Riempimento 85 %',
      metricZoom: 'Zoom / risoluzione',
      metricFormat: 'Formato · Proporzioni · Peso',
      pureWhiteValue: '{pct} % di #FFFFFF puro',
      pureWhiteDetail: '{pct} % puro · {n} pixel non puri su {total} px di sfondo',
      pureWhiteDarkDetail: 'Perimetro non bianco ({pct} % di #FFFFFF puro) · sfondo scuro/colorato rilevato',
      pureWhiteTransparentDetail: 'Sfondo trasparente rilevato — Amazon richiede un #FFFFFF pieno.',
      fillValue: '{pct} % lato più lungo',
      fillDetail: 'Copertura area {area} % · regola Amazon: 85 % del lato più lungo',
      zoomDetail: 'Lato più lungo {n} px · ottimale ≥1600',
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
      lintCaps: 'Parola(e) in MAIUSCOLO: {words} — evita un titolo gridato.',
      lintRestricted: 'Affermazione medica/ristretta non verificata {phrase} — richiede fondamento.',
      lintEmoji: 'Emoji/pittogramma(i) rilevato(i) — non ammessi nei titoli Amazon.',
      lintTrim: 'Spazi iniziali/finali rilevati — elimina gli spazi dal titolo.',
      lintDoubleSpace: 'Più spazi consecutivi rilevati.',
      snapBeforeAfter: 'Prima: {before} % → Dopo snap: {after} % #FFFFFF'
    },
    pl: {
      title: 'Amazon Listing Suppression Guard — Edycja 2026',
      badgeEdition: 'Edycja zasad 2026',
      brandSub: 'Audyt pikseli zdjęcia głównego · Dzielnik tytułu (75 zn.) i wyróżnień · Velvet Studio',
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
      panel1Head: 'Skaner zgodności zdjęcia głównego',
      panel1Sub: 'Audyt pikseli HTML5 canvas polityki zdjęcia głównego Amazon 2026 — czysto białe tło, wypełnienie 85 %, rozdzielczość zoomu.',
      panel2Head: 'Dzielnik 2026 tytułu (≤75 zn.) i wyróżnień (≤125 zn.)',
      panel2Sub: 'Linter zgodności, inteligentny podział nadmiaru i podgląd wyszukiwania mobilnego Amazon 375 px na żywo.',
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
      metricEmpty: 'Wczytaj obraz, aby zobaczyć metryki zgodności.',
      metricPureWhite: 'Czysto białe tło',
      metricFill: 'Wypełnienie 85 %',
      metricZoom: 'Zoom / rozdzielczość',
      metricFormat: 'Format · Proporcje · Waga',
      pureWhiteValue: '{pct} % czystego #FFFFFF',
      pureWhiteDetail: '{pct} % czystego · {n} pikseli nieczystych z {total} px tła',
      pureWhiteDarkDetail: 'Niebiały obwód ({pct} % czystego #FFFFFF) · wykryto ciemne/kolorowe tło',
      pureWhiteTransparentDetail: 'Wykryto przezroczyste tło — Amazon wymaga jednolitego #FFFFFF.',
      fillValue: '{pct} % najdłuższy bok',
      fillDetail: 'Pokrycie obszaru {area} % · reguła Amazon: 85 % najdłuższego boku',
      zoomDetail: 'Najdłuższy bok {n} px · optymalnie ≥1600',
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
      snapBeforeAfter: 'Przed: {before} % → Po wyrównaniu: {after} % #FFFFFF'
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
  var panelImage = $('panel-image');
  var panelTitle = $('panel-title');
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
      thumbnail: ''
    },
    title: { title: '', highlights: '', issues: [] },
    overlays: { heat: false, guide: false },
    displayMode: 'original'
  };

  var DEMO_TITLE = 'Premium Stainless Steel Insulated Water Bottle 32oz Sports Flask 100% Leakproof BPA Free Best Seller for Gym Hiking Travel Office Yoga Camping Water Bottle Stainless Steel Water Bottle Gift';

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
    panelImage.hidden = t !== 'image';
    panelTitle.hidden = t !== 'title';
    tabBtnImage.classList.toggle('is-active', t === 'image');
    tabBtnTitle.classList.toggle('is-active', t === 'title');
    tabBtnImage.setAttribute('aria-selected', String(t === 'image'));
    tabBtnTitle.setAttribute('aria-selected', String(t === 'title'));
    tabBtnImage.tabIndex = t === 'image' ? 0 : -1;
    tabBtnTitle.tabIndex = t === 'title' ? 0 : -1;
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

    var overall = 'pass';
    if (verdictPure === 'fail' || verdictFill === 'fail' || verdictZoom === 'fail') overall = 'fail';
    else if (verdictPure === 'warn' || verdictFill === 'warn' || verdictZoom === 'warn') overall = 'warn';

    state.image.report = {
      naturalWidth: originalW,
      naturalHeight: originalH,
      analysisW: aw,
      analysisH: ah,
      scale: scale,
      pureWhite: { pct: purePct, pure: pure, off: off, non: non, total: total, verdict: verdictPure },
      perimeter: { pct: perimeterPct, verdict: perimeterPct >= 98.5 ? 'pass' : (perimeterPct >= 92 ? 'warn' : 'fail') },
      transparent: { has: transparent > 0, count: transparent, pct: transparentPct, perimeterCount: pTransparent, perimeterHas: pTransparent > 0 },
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
    x.fillStyle = '#E6BE73';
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
    x.fillStyle = '#E6BE73';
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
        // dark/colored background: highlight the non-white perimeter band meaningfully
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
    ctx.strokeStyle = '#E6BE73';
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
    if (state.image.baseCanvas) ctx.drawImage(state.image.baseCanvas, 0, 0);
    if (state.overlays.heat) {
      if (!state.image.heatOverlay) state.image.heatOverlay = buildHeatOverlay();
      ctx.drawImage(state.image.heatOverlay, 0, 0);
    }
    if (state.overlays.guide) drawGuide(ctx, aw, ah);
  }

  /* ---------------------------- metrics ---------------------------- */
  function colorFor(v) {
    return v === 'pass' ? 'var(--pass-soft)' : (v === 'warn' ? 'var(--warn-soft)' : 'var(--fail-soft)');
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
    var r = state.image.report;
    if (!r) {
      metrics.appendChild(el('div', 'lint-empty', t('metricEmpty')));
      return;
    }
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
    metrics.appendChild(metricCard(
      t('metricZoom'),
      el('span', 'pill ' + r.zoom.verdict, verdictLabel(r.zoom.verdict)),
      r.naturalWidth + ' × ' + r.naturalHeight + ' px',
      t('zoomDetail', { n: r.zoom.longestSide }),
      Math.min(100, (r.zoom.longestSide / 1600) * 100),
      colorFor(r.zoom.verdict)
    ));
    var fmtVerdict = r.fileSize.verdict === 'fail' ? 'fail' : (r.aspectRatio.verdict === 'warn' ? 'warn' : 'pass');
    metrics.appendChild(metricCard(
      t('metricFormat'),
      el('span', 'pill ' + fmtVerdict, verdictLabel(fmtVerdict)),
      r.format,
      t(r.aspectRatio.verdict === 'warn' ? 'formatDetailAspectExtreme' : 'formatDetailAspect', { ar: r.aspectRatio.value, size: r.fileSize.label }),
      100,
      'var(--muted-2)'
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
    // Composite transparency onto solid #FFFFFF before snapping (PNG/WEBP export).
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
      fillEl.style.background = 'var(--pass-soft)';
    } else if (len <= max) {
      counterEl.classList.add('warn');
      fillEl.style.background = 'var(--warn-soft)';
    } else {
      counterEl.classList.add('fail');
      fillEl.style.background = 'var(--fail-soft)';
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
      nodes[i].textContent = t(nodes[i].getAttribute('data-i18n'));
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

    // keyboard a11y: roving tabs (ArrowLeft/Right, Home, End)
    tabList.addEventListener('keydown', function (e) {
      var key = e.key;
      if (key !== 'ArrowRight' && key !== 'ArrowLeft' && key !== 'Home' && key !== 'End') return;
      var target = null;
      if (key === 'Home') target = tabBtnImage;
      else if (key === 'End') target = tabBtnTitle;
      else target = (state.tab === 'image') ? tabBtnTitle : tabBtnImage;
      if (target) {
        e.preventDefault();
        showTab(target === tabBtnImage ? 'image' : 'title');
        target.focus();
      }
    });

    // Escape closes export menu / toast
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

    // dropzone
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
  }

  /* ---------------------------- init ---------------------------- */
  function init() {
    // theme
    var savedTheme = 'dark';
    try { savedTheme = localStorage.getItem('velvet-theme') || 'dark'; } catch (e) { savedTheme = 'dark'; }
    setTheme(savedTheme === 'light' ? 'light' : 'dark');

    // language: ?lang whitelist > localStorage > en (invalid/injected values fall back)
    var params = new URLSearchParams(location.search);
    var ql = params.get('lang');
    var savedLang = 'en';
    try { savedLang = localStorage.getItem('velvet-lang') || 'en'; } catch (e) { savedLang = 'en'; }
    if (ql !== null) {
      // ?lang present: strictly whitelist — reject/fallback to 'en' on invalid/injected value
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
      getLang: function () { return activeLang; }
    };
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
