# OpenCode Meta-Harness — Brand & Visual Identity Monograph (`HARNESS_v0.8.3`)

> **Design Position:** OpenCode Meta-Harness is a serious Linux-isolated
> autonomous engineering harness and reproducible cross-session learning
> research platform. Its visual identity must communicate **epistemic rigor,
> conservation of control, and verifiable permanence** — never generic AI
> dark-navy/cyan hype, never concentric-circle clichés, and never card-heavy
> SaaS templates.

---

## 1. Critical Self-Evaluation of Earlier Draft Direction

Before finalizing this identity, we critically audited our first-pass launch
prototype against award-winning developer-tool websites, research monographs,
and interactive technical essays (Stripe Press, Distill.pub, Oxide Computer,
Bartosz Ciechanowski, Typst, Swiss exhibition catalogs):

| Weakness in Initial Draft | Root Cause | Structural Remedy Adopted Here |
|---|---|---|
| Blue (`#255D94`) + Teal (`#0E7575`) on Navy (`#0B0F14`) | Drifted too close to generic developer-SaaS / AI-startup navy-cyan palettes. | Replaced completely with **Warm Archival Vellum (`#F5F2EA`)** + **Carbon Ink (`#141311`)** + **Signal Vermilion (`#B33014`)** + **Oxidized Verdigris (`#185643`)** + **Archival Ochre (`#7D4712`)**; dark mode uses warm **Carbon Proof Sheet (`#12110F`)**, zero navy. |
| Concentric-circle core in `logo-mark.svg` | Overused tech-emblem trope that failed to depict the actual Host Wall air-gap. | Replaced with the **Split-Seam Architectural Mark** — zero circles: a stepped Membrane 1 enclosure framing a rectilinear Membrane 2 workshop, bisected by a Signal Vermilion vertical Host Wall from three stacked Archival Ochre strata blocks. |
| Predictable AI hero stack (pills -> H1 -> buttons -> yellow alert -> 4 KPI cards) | Looked interchangeable with template landing pages; wasted the first viewport. | Replaced with an **asymmetric 12-column editorial monograph spread**: optical-serif `Newsreader` masthead + hairline horizontal **Ledger Strip** on the left, paired with **Plate 00** (our bespoke architectural lithograph with an interactive Live Host-Wall Cross-Section toggle) on the right. |
| Repetitive `.card` grid boxes everywhere | Wrapped distinct technical relationships inside identical rounded rectangles. | Replaced card grids with **Swiss hairline ledgers**, numbered editorial index rows (`01 / 02 / 03`), split spreads, marginalia callouts, and genuinely explorable architectural instruments. |
| Shallow diagram filtering | Opacity-only toggling did not let readers trace real system invariants. | Built an interactive **Three-Membrane Packet Tracer** (4 real scenarios), a **Verbatim Demo 3 Retrieval Sandbox**, and a **Reversible `ctx_lens` Token-Bar Scrubber**. |

---

## 2. Three Genuinely Different Creative Directions Studied

### Direction A — **Archival Scientific Monograph & Architectural Plate** *(SELECTED)*
- **Visual Thesis:** Present the project as a **published systems-engineering monograph and architectural cutaway specimen** — tactile rag paper, precision hairline grids, optical-size serif display headings, and a single razor-sharp vermilion Host Wall seam separating live execution from sealed cryptographic strata.
- **Moodboard & Craft Inspiration:** Stripe Press monograph covers; Josef Müller-Brockmann Swiss exhibition catalogs; *Distill.pub* interactive research essays; Dieter Rams technical manuals; Oxide Computer RFD prose.
- **Typography (Self-Hosted SIL OFL WOFF2 — zero external CDN requests):**
  - Display & editorial thesis: **Newsreader** (`400`, `400 italic`, `500`) — literary scientific authority with italic conceptual counterpoint.
  - Technical body: **IBM Plex Sans** (`400`, `500`, `600`).
  - CLI flags, paths, hashes, tabular metrics: **JetBrains Mono** (`400`, `600`, `tabular-nums`).
- **Color System:**
  - *Light ("Archival Vellum"):* Canvas `#F5F2EA`, Plate `#FBF9F4`, Hairline `#D6CFC0`, Carbon Ink `#141311`, Secondary `#3F3C36`, Muted `#5E594F`.
  - *Semantic Strata:* **Signal Vermilion `#B33014`** (Membrane 1 / Host Wall / Deny), **Oxidized Verdigris `#185643`** (Membrane 2 / Workshop / Verified), **Archival Ochre `#7D4712`** (Membrane 3 / Trusted Learning Store), **Drafting Slate `#4B525A`** (Future Milestone 3+, exclusively dashed).
  - *Dark ("Carbon Proof Sheet"):* Canvas `#12110F`, Plate `#191815`, Warm Chalk `#EFECE4`, `#F07354`, `#5EC9A3`, `#E6A563`, `#9EA5AE`.
- **Hero Composition:** Asymmetric 12-column editorial spread. Left 7 cols: monograph folio metadata, oversized `Newsreader` headline with italic counterpoint, crisp thesis, primary actions, hairline horizontal evidence ledger strip (zero boxed KPI cards). Right 5 cols: **Plate 00** featuring the bespoke architectural cutaway lithograph (`monograph-plate.webp`) with a live toggle to inspect the **Interactive Host-Wall Cross-Section**.
- **Interaction Concepts:** Three-Membrane Packet Tracer (4 real traces), Verbatim Demo 3 `mh_retrieve --m2-safe` sandbox, `ctx_lens` token-bar scrubber, `KnowledgeUnit` state inspector, instant `<dialog>` search (`/` or `⌘K`).
- **Why It Best Represents This Project:** Our core philosophy is *epistemic honesty, conservation of control, and verifiable permanence* — distilling noisy agent sessions into trustworthy, cryptographically verified knowledge. A living monograph + architectural cutaway communicates systems depth and scientific permanence in a single glance.

### Direction B — **Brutalist Kernel Schematic & Signal Oscilloscope** *(Considered)*
- **Visual Thesis:** Pure Swiss-industrial diagnostic instrumentation modeled on hardware logic analyzers, rack telemetry, and Linux kernel manpages — turning the landing page into a live policy/namespace bench.
- **Moodboard & Craft Inspiration:** Oxide Computer telemetry consoles; Teenage Engineering monochrome field manuals; Sun Microsystems architectural handbooks.
- **Typography:** Single-family mechanical discipline (`IBM Plex Mono` / `JetBrains Mono`) with oversized uppercase tabular numerals and strict 8px rules.
- **Color System:** Industrial Bone `#F3F3F0` + Pitch Ink `#0E0E0E` + single Phosphor Amber `#C86A00` / Signal Crimson `#C1121F`; matte Graphite `#0D0D0D` dark mode (zero navy/cyan).
- **Hero Composition:** Full-bleed split policy-debugger bench where the entire first viewport evaluates shell commands against Membrane 1's `894` rules alongside a stark oversized monospace header.
- **Interaction Concepts:** Interactive shell-rule checker, raw JSONL Merkle-chain hex stepper, Vim-style keyboard navigation (`j`/`k`/`g`).
- **Assessment:** Compelling for kernel security auditors, and we adopted its tabular rigor and live packet tracing — but pure monospace minimalism under-serves ML researchers and cross-disciplinary readers looking for clear architectural narrative.

### Direction C — **Botanical Mineral Field Atlas & Margin-Note Essay** *(Considered)*
- **Visual Thesis:** Inspired by 19th-century geological stratigraphy plates and Edward Tufte's *Envisioning Information* — depicting cross-session learning as slow sedimentary stratification (raw experience -> filtered diagnosis -> crystallized knowledge -> deterministic tools) with continuous right-hand sidenotes.
- **Moodboard & Craft Inspiration:** Edward Tufte monographs; *Distill.pub* marginalia; *Gwern.net* deep hypertext essays; mineral pigment plates.
- **Typography:** High-contrast transitional serif (`Source Serif 4`) + humanist sans (`Public Sans`) sidenotes + small-caps marginalia.
- **Color System:** Limestone `#F7F5EF`, Basalt `#1B1A18`, Terracotta `#A63D2F`, Malachite `#1E604B`, Raw Umber `#6E4B27`, Slate Shale `#555C63`.
- **Hero Composition:** Full-bleed narrative essay with illuminated monograph drop-cap, continuous right-margin provenance notes, and a horizontal stratigraphic cross-section across the viewport base.
- **Interaction Concepts:** Inline expandable Tufte sidenotes on every technical claim, scroll-linked stratigraphic sedimentation diagram, hover citation cards for all 21 papers.
- **Assessment:** Superb for long-form scholarship (and we integrated its warm mineral palette, provenance marginalia, and stratigraphic metaphor for Membrane 3) — yet alone it hides the immediate practical Linux CLI engineering workflow.

---

## 3. Selected Identity Specification (Direction A)

### 3.1 The Split-Seam Architectural Mark (Zero Circles)
- **Left (`#141311` / `#EFECE4`):** Heavy stepped architectural C-frame (**Membrane 1** — Linux `bwrap:strict` + OpenCode V2 hard policies).
- **Interior (`#185643` / `#5EC9A3`):** Precision rectilinear chamber (**Membrane 2** — cognitive workshop: `lab_exec`, `ctx_lens`, Runtime B3 firewall).
- **Center Seam (`#B33014` / `#F07354`):** Full-height razor-sharp **Signal Vermilion** vertical rule (**The Host Wall** air-gap separating workspace from host `~/.local/state/`).
- **Right (`#7D4712` / `#E6A563`):** Three stacked horizontal strata monoliths (**Membrane 3** — Experience Capture -> Validated Knowledge -> Ed25519 Checkpoint).

**Asset Inventory:**
- `site/favicon.svg` — 32×32 archival vellum tile favicon
- `site/assets/brand/logo-mark.svg` — full-color Split-Seam mark
- `site/assets/brand/logo-mark-mono.svg` — `currentColor` monochrome mark
- `site/assets/brand/logo-lockup-light.svg` — GitHub light+dark-safe archival masthead
- `site/assets/brand/logo-lockup-dark.svg` — Carbon Proof Sheet masthead
- `site/assets/brand/plate-{workshop,brick,blueprint}-{light,dark}.webp` — perspective-locked full-cube dual-theme architectural lithographs powering both the interactive Plate 00 Host-Wall middle-bar reveal slider and the 4-beat sticky scroll choreography (`Workshop → Brick Archive → Milestone 3+ Wireframe Blueprint`)
- `site/assets/brand/social-preview.svg` & `.png` — 1280×640 OpenGraph / GitHub social preview

### 3.2 WCAG 2.1 AA/AAA Contrast Matrix (Mathematically Verified)

| Pair | Light ("Archival Vellum") | Ratio | Dark ("Carbon Proof Sheet") | Ratio |
|---|---|---:|---|---:|
| Primary Ink / Canvas | `#141311` / `#F5F2EA` | **16.60:1 (AAA)** | `#EFECE4` / `#12110F` | **15.99:1 (AAA)** |
| Secondary / Canvas | `#3F3C36` / `#F5F2EA` | **9.82:1 (AAA)** | `#BDB7AA` / `#12110F` | **9.45:1 (AAA)** |
| Muted / Canvas | `#5E594F` / `#F5F2EA` | **6.22:1 (AA)** | `#918B7E` / `#12110F` | **5.57:1 (AA)** |
| Signal Vermilion / Plate | `#B33014` / `#FBF9F4` | **5.96:1 (AA)** | `#F07354` / `#191815` | **6.16:1 (AA)** |
| Oxidized Verdigris / Plate | `#185643` / `#FBF9F4` | **8.14:1 (AAA)** | `#5EC9A3` / `#191815` | **8.76:1 (AAA)** |
| Archival Ochre / Plate | `#7D4712` / `#FBF9F4` | **7.17:1 (AAA)** | `#E6A563` / `#191815` | **8.39:1 (AAA)** |
| Drafting Slate / Plate | `#4B525A` / `#FBF9F4` | **7.52:1 (AAA)** | `#9EA5AE` / `#191815` | **7.14:1 (AAA)** |

### 3.3 Diagram Grammar & Anti-`M3`-Collision Terminology
- **Solid border:** Implemented and verified in `HARNESS_v0.8.3` (`360` tests in `v0.8.3` / `357` in PR #2 / `353` at `v0.8.2` tag; author-run adversarial review rounds).
- **Dashed Drafting Slate (`#4B525A`) border:** Reserved **exclusively** for unimplemented **Milestone 3+ (Future Research)**.
- **Strict naming separation:** Never use bare `M3`. Write **Membrane 3** / **Trusted Learning Store** (`~/.local/state/meta-harness/`) for the implemented storage architecture, and **Milestone 3+ (Future Research)** for unproven live self-improvement. Preserve code-frozen identifiers (`m3-witness.pub`, `meta-harness/m3-state/v1`, `two_membrane_v1`) with an explicit bridge note.

### 3.4 Calibrated Motion & Reduced-Motion Guarantee
- Instrument easing `cubic-bezier(0.2, 0, 0, 1)` (`140ms–260ms`) for hairline rule reveals, packet-tracer step indicators, and specimen panel transitions.
- Zero decorative looping animations, zero scroll-jacking, zero blurred neon glows.
- `@media (prefers-reduced-motion: reduce)` immediately collapses transitions to `0.001ms` and switches all CLI demo GIFs to static PNG posters by default.
