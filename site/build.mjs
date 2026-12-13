#!/usr/bin/env node
/**
 * OpenCode Meta-Harness — Zero-Dependency Static Website Compiler & Verifier (Node >= 22.18 / 24+)
 *
 * Usage:
 *   node site/build.mjs          # Build all 8 static HTML pages + search-index.json
 *   node site/build.mjs --check  # Build + verify zero broken links, SVG a11y, self-hosted fonts, zero trackers, zero PII
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getPagesPart1 } from "./src/pages-part1.mjs";
import { getPagesPart2 } from "./src/pages-part2.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = __dirname;
const REPO = "https://github.com/HimanshuPathak2725/opencode-meta-harness";
const SITE_URL = "https://meta.latentbuild.me";

// Non-circular Split-Seam Architectural Mark (inherits live theme CSS variables)
const NAV_MARK_SVG = `<svg viewBox="0 0 32 32" fill="none" aria-hidden="true">
  <path d="M15.5 4.5 H6.2 L3.5 7.2 V24.8 L6.2 27.5 H15.5" stroke="var(--text-primary)" stroke-width="2.5" stroke-linecap="butt" stroke-linejoin="miter"/>
  <path d="M8.4 10.2 H15 V21.8 H8.4 Z M10.5 12.6 V19.4 H12.9 V12.6 Z" fill="var(--m2-stroke)" fill-rule="evenodd"/>
  <rect x="18.2" y="2.5" width="2.3" height="27" fill="var(--m1-stroke)"/>
  <g fill="var(--m3-stroke)">
    <rect x="23.1" y="4.5" width="5.6" height="6" rx="0.5"/>
    <rect x="23.1" y="13" width="5.6" height="6" rx="0.5"/>
    <rect x="23.1" y="21.5" width="5.6" height="6" rx="0.5"/>
  </g>
</svg>`;

const THEME_BOOT_SCRIPT = `<script>(function(){try{var s=localStorage.getItem("omh-theme");var t=s||(window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");document.documentElement.dataset.theme=t;}catch(_){document.documentElement.dataset.theme="light";}})();</script>`;

function loadInlineSvgs() {
  const diagDir = path.join(SITE_DIR, "assets", "diagrams");
  const out = {};
  for (const name of ["01-meta-harness-architecture.svg", "04-m2-knowledge-lifecycle.svg"]) {
    out[name] = fs.readFileSync(path.join(diagDir, name), "utf8").trim();
  }
  return out;
}

function escapeAttr(s) {
  return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function renderPage(page, allPages) {
  const navItems = allPages
    .map((p) => {
      const cur = p.file === page.file ? ' aria-current="page"' : "";
      return `<li><a href="./${p.file}"${cur}>${p.navLabel}</a></li>`;
    })
    .join("");

  const canonicalPath = page.file === "index.html" ? "" : page.file;
  const ogUrl = `${SITE_URL}/${canonicalPath}`;
  const ogImg = `${SITE_URL}/assets/brand/social-preview.png`;

  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeAttr(page.title)}</title>
  <meta name="description" content="${escapeAttr(page.description)}">
  <link rel="canonical" href="${escapeAttr(ogUrl)}">
  <meta property="og:type" content="website">
  <meta property="og:title" content="${escapeAttr(page.title)}">
  <meta property="og:description" content="${escapeAttr(page.description)}">
  <meta property="og:url" content="${escapeAttr(ogUrl)}">
  <meta property="og:image" content="${escapeAttr(ogImg)}">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="${escapeAttr(page.title)}">
  <meta name="twitter:description" content="${escapeAttr(page.description)}">
  <meta name="twitter:image" content="${escapeAttr(ogImg)}">
  <link rel="icon" type="image/svg+xml" href="./favicon.svg">
  <link rel="preload" href="./assets/fonts/newsreader-latin-400.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="preload" href="./assets/fonts/newsreader-latin-400-italic.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="preload" href="./assets/fonts/ibm-plex-sans-latin-400.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="preload" href="./assets/fonts/jetbrains-mono-latin-400.woff2" as="font" type="font/woff2" crossorigin>
  ${THEME_BOOT_SCRIPT}
  <link rel="stylesheet" href="./assets/css/tokens.css">
  <link rel="stylesheet" href="./assets/css/style.css">
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <header class="site-header">
    <div class="container">
      <nav class="nav-bar" aria-label="Primary navigation">
        <a class="brand-link" href="./index.html">
          ${NAV_MARK_SVG}
          <span class="brand-wordmark">OpenCode <em>Meta-Harness</em></span>
          <span class="version-folio">v0.8.3</span>
        </a>
        <ul class="nav-links">${navItems}</ul>
        <div class="nav-actions">
          <button type="button" class="icon-btn" id="search-open" aria-label="Search documentation">
            <span>Search</span><kbd class="hide-mobile">/</kbd>
          </button>
          <button type="button" class="icon-btn" id="theme-toggle" aria-label="Switch to dark carbon proof-sheet theme">Dark</button>
          <a class="icon-btn hide-mobile" href="${REPO}" rel="noopener">GitHub</a>
          <button type="button" class="icon-btn mobile-menu-btn" id="mobile-menu-btn" aria-expanded="false" aria-controls="mobile-drawer">Menu</button>
        </div>
      </nav>
      <nav class="mobile-drawer" id="mobile-drawer" aria-label="Mobile navigation">
        <ul>${navItems}<li><a href="${REPO}" rel="noopener">GitHub Repo</a></li></ul>
      </nav>
    </div>
    <div class="scroll-progress" id="scroll-progress" aria-hidden="true"></div>
  </header>

  <main id="main-content">
    ${page.body.trim()}
  </main>

  <footer class="site-footer">
    <div class="container">
      <div class="footer-grid">
        <div>
          <a class="brand-link" href="./index.html" style="margin-bottom:12px;">
            ${NAV_MARK_SVG}
            <span class="brand-wordmark">OpenCode <em>Meta-Harness</em></span>
          </a>
          <p style="font-size:0.86rem;max-width:44ch;">
            Three-Membrane Linux-isolated autonomous engineering harness and extensible cross-session learning
            research platform for OpenCode V2. Static-first, self-hosted fonts, zero tracking, Apache-2.0.
          </p>
        </div>
        <div>
          <h4>System</h4>
          <ul>
            <li><a href="./architecture.html">Architecture</a></li>
            <li><a href="./how-it-works.html">How It Works &amp; Demos</a></li>
            <li><a href="./get-started.html">Get Started</a></li>
            <li><a href="./security.html">Security &amp; Threat Model</a></li>
          </ul>
        </div>
        <div>
          <h4>Research &amp; Community</h4>
          <ul>
            <li><a href="./research.html">Research &amp; Evidence</a></li>
            <li><a href="./roadmap.html">Roadmap</a></li>
            <li><a href="./contributing.html">Contributing (Fork-First)</a></li>
            <li><a href="${REPO}/blob/main/CITATION.cff" rel="noopener">Cite (CITATION.cff)</a></li>
          </ul>
        </div>
        <div>
          <h4>GitHub Native</h4>
          <ul>
            <li><a href="${REPO}" rel="noopener">Repository</a></li>
            <li><a href="${REPO}/releases" rel="noopener">Releases &amp; SHA256SUMS</a></li>
            <li><a href="${REPO}/security/advisories/new" rel="noopener">Private Security Report</a></li>
            <li><a href="${REPO}/blob/main/LICENSE" rel="noopener">Apache License 2.0</a></li>
          </ul>
        </div>
      </div>
      <div class="footer-bottom">
        <span>HARNESS_v0.8.3 · Apache License 2.0 · Self-hosted OFL fonts · Zero cookies · Zero analytics</span>
        <span>Milestones 1 &amp; 2 shipped · Milestone 3+ live learning = open research</span>
      </div>
    </div>
  </footer>

  <dialog class="search-dialog" id="search-dialog" aria-labelledby="search-dialog-label">
    <div class="search-head">
      <label id="search-dialog-label" for="search-input" class="mono" style="font-size:0.74rem;color:var(--text-muted);">SEARCH</label>
      <input id="search-input" type="search" placeholder="Filter pages, primitives, scripts, flags (e.g. bwrap, --m2-safe, replaceAll, fork)..." autocomplete="off">
      <button type="button" class="icon-btn" id="search-close">Esc</button>
    </div>
    <div class="search-status" id="search-status" aria-live="polite"></div>
    <ul class="search-results" id="search-results" aria-label="Search results"></ul>
  </dialog>

  <script src="./assets/js/site.js" defer></script>
</body>
</html>
`;
}

function build() {
  const inlineSvgs = loadInlineSvgs();
  const pages = [...getPagesPart1(inlineSvgs), ...getPagesPart2()];
  const searchIndex = [];

  for (const page of pages) {
    const html = renderPage(page, pages);
    fs.writeFileSync(path.join(SITE_DIR, page.file), html, "utf8");
    for (const entry of page.searchEntries || []) {
      searchIndex.push({
        page: page.navLabel,
        title: entry.title,
        snippet: entry.snippet,
        url: `./${page.file}${entry.anchor || ""}`,
        keywords: entry.keywords || "",
      });
    }
  }

  fs.writeFileSync(
    path.join(SITE_DIR, "search-index.json"),
    JSON.stringify(searchIndex, null, 2) + "\n",
    "utf8"
  );
  console.log(`OK: built ${pages.length} static HTML pages + search-index.json (${searchIndex.length} entries)`);
  return pages;
}

function verify(pages) {
  const errors = [];
  // Strictly generic privacy/tracker hygiene patterns (zero personal literals committed to repo)
  const forbiddenRe = /\/home\/[a-z0-9._-]+\/|@gmail\.com|googletagmanager|google-analytics|plausible\.io|fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net/i;
  const externalScriptRe = /<script[^>]+src=["']https?:\/\//i;

  for (const page of pages) {
    const htmlPath = path.join(SITE_DIR, page.file);
    const html = fs.readFileSync(htmlPath, "utf8");
    if (forbiddenRe.test(html)) {
      errors.push(`${page.file}: matched forbidden tracker/CDN/home-path/personal-email pattern`);
    }
    if (externalScriptRe.test(html)) {
      errors.push(`${page.file}: external third-party script tag forbidden`);
    }
    const attrRe = /\b(?:href|src|srcset|data-gif|data-poster)="(\.\/[^"#?]+)(?:#([^"]*))?"/g;
    let m;
    while ((m = attrRe.exec(html)) !== null) {
      const relTarget = m[1].slice(2);
      const anchor = m[2];
      const absTarget = path.join(SITE_DIR, relTarget);
      if (!fs.existsSync(absTarget)) {
        errors.push(`${page.file}: broken relative link/asset ./${relTarget}`);
        continue;
      }
      if (anchor && relTarget.endsWith(".html")) {
        const targetHtml = fs.readFileSync(absTarget, "utf8");
        if (!targetHtml.includes(`id="${anchor}"`)) {
          errors.push(`${page.file}: missing target anchor #${anchor} in ${relTarget}`);
        }
      }
    }
  }

  function walkSvgs(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) walkSvgs(p);
      else if (ent.name.endsWith(".svg")) {
        const txt = fs.readFileSync(p, "utf8");
        if (!txt.includes("<title") || !txt.includes('role="img"')) {
          errors.push(`${path.relative(SITE_DIR, p)}: missing <title> or role="img"`);
        }
        if (forbiddenRe.test(txt)) {
          errors.push(`${path.relative(SITE_DIR, p)}: matched forbidden pattern`);
        }
      }
    }
  }
  walkSvgs(path.join(SITE_DIR, "assets"));

  for (const req of [
    "favicon.svg",
    "search-index.json",
    "assets/brand/social-preview.png",
    "assets/brand/social-preview.svg",
    "assets/brand/monograph-plate.webp",
    "assets/brand/monograph-plate-dark.webp",
    "assets/brand/monograph-plate.jpg",
    "assets/brand/plate-workshop-light.webp",
    "assets/brand/plate-workshop-dark.webp",
    "assets/brand/plate-brick-light.webp",
    "assets/brand/plate-brick-dark.webp",
    "assets/brand/plate-blueprint-light.webp",
    "assets/brand/plate-blueprint-dark.webp",
    "assets/fonts/newsreader-latin-400.woff2",
    "assets/fonts/newsreader-latin-400-italic.woff2",
    "assets/fonts/ibm-plex-sans-latin-400.woff2",
    "assets/fonts/jetbrains-mono-latin-400.woff2",
    "assets/demos/demo-01-capture.gif",
    "assets/demos/demo-01-capture-poster.png",
    "assets/demos/demo-02-diagnosis.gif",
    "assets/demos/demo-02-diagnosis-poster.png",
    "assets/demos/demo-03-retrieval.gif",
    "assets/demos/demo-03-retrieval-poster.png",
  ]) {
    if (!fs.existsSync(path.join(SITE_DIR, req))) {
      errors.push(`missing required site asset: ${req}`);
    }
  }

  if (errors.length) {
    for (const e of errors) console.error("ERROR:", e);
    process.exit(1);
  }
  console.log("OK: site verification passed (0 broken links/anchors, all SVGs accessible, all self-hosted fonts & dual-theme plates present, 0 trackers/CDNs, 0 PII)");
}

const pages = build();
if (process.argv.includes("--check")) {
  verify(pages);
}
