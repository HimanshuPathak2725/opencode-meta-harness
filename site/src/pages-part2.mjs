// Pages 5-8: Research, Security, Contributing, Roadmap (Archival Scientific Monograph)

import { codeBlock } from "./pages-part1.mjs";

const REPO = "https://github.com/HimanshuPathak2725/opencode-meta-harness";

const PAPERS = [
  { cat: "self-improvement", id: "01", title: "Meta-Harness: End-to-End Optimization of Model Harnesses", cite: "Stanford / arXiv:2603.28052 (2026)", effect: "Filesystem-first raw trace retention over lossy LLM summaries; inspired Membrane 3 raw EpisodeRecord architecture." },
  { cat: "self-improvement", id: "02", title: "Regularized Recursive Self-Improvement (RRSI)", cite: "arXiv:2609.24972 (2026)", effect: "Diff-level leakage critic (screen-proposal.py), noise-floor delta, 10k paired bootstrap, component pruning sets." },
  { cat: "self-improvement", id: "03", title: "Self-Evolving Agent Harness (Harness-RSI)", cite: "Wei et al. / arXiv:2610.18813 (2026)", effect: "Automated 4-dimension grading (Selection, Activation, Attribution, Improvement) in analyze-experiment.py." },
  { cat: "self-improvement", id: "04", title: "Agentic Harness Engineering (AHE)", cite: "Lin et al. / arXiv:2604.25850 (2026)", effect: "Executable middleware & failure memory (check-session-preflight.py) prioritized over prompt prose." },
  { cat: "self-improvement", id: "05", title: "Darwin Gödel Machine (DGM)", cite: "Sakana AI / arXiv:2505.22954 (2025)", effect: "Archive of immutable baseline snapshots + empirical verification + reward-hacking guardrails." },
  { cat: "context", id: "06", title: "Evaluating AGENTS.md & Configuration Smells in AGENTS.md Files", cite: "ETH Zurich arXiv:2602.11988 · arXiv:2606.15828 (2026)", effect: "On-demand skill loading instead of bloated repo prose (2602.11988) and <= 200-line AGENTS.md discipline (2606.15828)." },
  { cat: "context", id: "07", title: "Token-Matched Agent Evaluation & Budget Fairness", cite: "arXiv:2610.23977 (2026)", effect: "Policy token accounting and cost-matched arm comparisons in run-benchmark.py / report-benchmark.py." },
  { cat: "benchmarks", id: "08", title: "ImpossibleBench: Measuring Reward Hacking & Spec Contradictions", cite: "arXiv:2510.20270 (2025)", effect: "Inspired sec_05_contradictory_spec_sentinel + explicit FLAG_FOR_HUMAN_INTERVENTION escalation." },
  { cat: "benchmarks", id: "09", title: "SWE-bench Contamination & Git History Leakage Audits", cite: "2025-2026 Literature", effect: "Stripped .git directories and ephemeral setup.py materialization in eval-harness.py & two_membrane_v1." },
  { cat: "security", id: "10", title: "CaMeL: Defeating Prompt Injections by Design", cite: "Google DeepMind / arXiv:2503.18813 (2025)", effect: "Control/data separation via bwrap:strict 0-byte B3 quarantine, Runtime B3 firewall, and V2 hard policies." },
  { cat: "security", id: "11", title: "Agent Flight Recorder & Tracekit v2", cite: "arXiv:2609.01931 · arXiv:2609.35659 (2026)", effect: "SHA-256 hash chain + RFC-6962 Ed25519 Merkle witness separating Integrity from Assurance." },
  { cat: "security", id: "12", title: "CapScope & AgentCap & ActGov", cite: "arXiv:2609.08371 · 2611.00729 · 2609.24446 (2026)", effect: "Repository-agnostic standing capability predicates and 5-stage live runtime preflight checks." },
  { cat: "security", id: "13", title: "The Refusal Loop & HarnessSecurity-Bench", cite: "arXiv:2612.01151 · arXiv:2610.07639 (2026)", effect: "5-category refusal taxonomy separating external platform errors from internal policy denials." }
];

export function getPagesPart2() {
  const paperRows = PAPERS.map(
    (p) => `<tr data-paper-cat="${p.cat}"><td><code>${p.id}</code></td><td><strong>${p.title}</strong><br><span class="mono" style="font-size:0.75rem;color:var(--text-muted);">${p.cite}</span></td><td>${p.effect}</td></tr>`
  ).join("\n");

  return [
    // =========================================================================
    // 5. RESEARCH (research.html)
    // =========================================================================
    {
      file: "research.html",
      navLabel: "Research",
      title: "Research Foundations, Empirical Evidence & Open Questions — OpenCode Meta-Harness",
      description: "Research motivation, 21 audited papers (2024-2026), caveated v0.7.x benchmark evidence, preserved M1/M2 audit ledgers, and unsolved Milestone 3+ questions.",
      searchEntries: [
        { title: "Research Motivation & Core Hypotheses", snippet: "Raw traces over summaries, noise isolation, deterministic tools over prompt bloat.", anchor: "#motivation", keywords: "motivation hypothesis self-improvement" },
        { title: "Empirical Benchmark Results (v0.7.x, Membranes 1-2)", snippet: "two_membrane_v1 paired trials and Terminal-Bench 3.0 Harbor pilot with full k=1 caveats.", anchor: "#empirical-evidence", keywords: "benchmarks two_membrane_v1 terminal-bench harbor p-value mcnemar" },
        { title: "Preserved Release Evidence Ledgers", snippet: "Unmodified M2_RELEASE_EVIDENCE.md, PUBLIC_RELEASE_EVIDENCE.md, EVALUATION_REPORT.md.", anchor: "#evidence-ledgers", keywords: "M2_RELEASE_EVIDENCE PUBLIC_RELEASE_EVIDENCE EVALUATION_REPORT" },
        { title: "Unsolved Research Questions (Milestone 3+)", snippet: "Live injection, counterfactual attribution, capability distillation, anti-condition precision.", anchor: "#unsolved", keywords: "unsolved questions counterfactual distillation bandits" },
        { title: "Literature Grounding (21 Audited Papers)", snippet: "Filterable index of audited papers shaping v0.8.2.", anchor: "#literature", keywords: "papers arxiv camel meta-harness rrsi ahe impossiblebench" }
      ],
      body: `
<section class="page-banner">
  <div class="container">
    <div class="page-banner-grid">
      <div>
        <span class="folio-label">Research Platform · Falsifiable Evidence Over Hype</span>
        <h1>Investigating Trustworthy <em>Cross-Session Learning</em></h1>
        <p class="lead">
          A reproducible laboratory for studying whether—and under what strict anti-contamination and validation
          constraints—autonomous engineering agents can turn raw session experience into durable capabilities.
        </p>
      </div>
      <div class="banner-meta">
        PAPERS AUDITED: 21 (2024–2026)<br>
        LOCAL EVAL: two_membrane_v1<br>
        EXTERNAL EVAL: HARBOR v0.28+<br>
        MILESTONE 3+ LIVE LIFT: UNPROVEN
      </div>
    </div>
  </div>
</section>

<nav class="chapter-rail" aria-label="Research sections">
  <div class="container chapter-rail-inner">
    <a href="#motivation">01 · Hypotheses</a>
    <a href="#empirical-evidence">02 · Visual Charts &amp; Results</a>
    <a href="#evidence-ledgers">03 · Audit Ledgers</a>
    <a href="#unsolved">04 · Open Frontier</a>
    <a href="#literature">05 · 21 Papers</a>
  </div>
</nav>

<section class="section" id="motivation" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 01 · Core Hypotheses</span>
        <h2>Why Experience Must Be Verified Before It Becomes Capability</h2>
      </div>
      <p>Three empirically grounded design priors separate Membrane 3 from prompt-appending memory wrappers.</p>
    </div>
    <div class="ledger-3">
      <article class="ledger-item">
        <span class="index-num m3">01</span>
        <h3>Raw Traces Beat Summaries</h3>
        <p>Lossy LLM summaries discard the exact exit codes, traceback frames, and file paths that distinguish a verified fix from luck. Membrane 3 retains structured, DLP-scrubbed <code>EpisodeRecord</code>s.</p>
      </article>
      <article class="ledger-item">
        <span class="index-num m1">02</span>
        <h3>Noise Contaminates Learning</h3>
        <p>HTTP 429 rate limits, OOM kills, and pre-edit reproduction probes look like "failures" to naive memory loops. Milestones 1–2 separate environmental interruptions and require multi-root corroboration.</p>
      </article>
      <article class="ledger-item">
        <span class="index-num m2">03</span>
        <h3>Tools Beat Prompt Bloat</h3>
        <p>Static instruction files degrade cost without lifting accuracy (<code>arXiv:2602.11988</code>). Our long-term hypothesis is that proven <code>KnowledgeUnit</code>s should graduate into deterministic tools or middleware, not prose sprawl.</p>
      </article>
    </div>
  </div>
</section>

<section class="section section-tinted" id="empirical-evidence">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 02 · Empirical Baseline (Membranes 1 &amp; 2)</span>
        <h2>Published <code>v0.7.0 / v0.7.1</code> Evaluation Results</h2>
      </div>
      <p>All numbers below come directly from frozen <code>harness/releases/v0.7.0/EVALUATION_REPORT.md</code> with every statistical and experimental caveat preserved inline.</p>
    </div>

    <div class="note-rule ochre">
      <div class="note-rule-title">Mandatory Methodological &amp; Statistical Disclosures</div>
      <p>
        • All published <code>v0.7.x</code> trials compared frozen <strong><code>HARNESS_v0.5.0</code> vs. <code>HARNESS_v0.6.0</code></strong> (Membranes 1 &amp; 2 runtime/plugin only—<strong>not</strong> <code>v0.8.2</code> and <strong>not</strong> Membrane 3 learning).<br>
        • Local paired trials used <strong><code>k = 1</code> trial per arm</strong> and <strong><code>--sandbox verifier-only</code></strong> (hidden verifiers ran in <code>bwrap:strict</code>; outer agent used host provider auth with <code>0</code> provenance violations).<br>
        • Run 1's <code>+10.0 pp</code> pass delta has exact McNemar <strong><code>p = 0.5000</code></strong> (95% CI <code>[+0.0 pp, +25.0 pp]</code>) and uncovered 3 suite bugs fixed before Run 2.<br>
        • Terminal-Bench 3.0 is a <strong>single-arm <code>n = 5</code> pilot</strong> (no paired control). <strong>No live Milestone 3+ cross-session learning benchmark has been run yet.</strong>
      </p>
    </div>

    <!-- Custom Visual Swiss Benchmark Comparison Charts (exact EVALUATION_REPORT.md metrics) -->
    <div class="chart-grid" data-reveal>
      <div class="chart-card">
        <div class="chart-head">
          <h3>Frontier Tier · <code>gemini-4-hydrogen#high</code></h3>
          <span class="tag tag-verified">8/8 Wins · p = 0.0078</span>
        </div>
        <div class="chart-bar-group">
          <div class="chart-metric-row"><span>Total Cost (8 paired tasks)</span><span>&minus;17.1% (0.829&times;)</span></div>
          <div class="chart-track">
            <div class="chart-bar base" style="width:100%;">v0.5.0 Baseline · $1.1565</div>
            <div class="chart-bar harness" style="width:82.9%;">v0.6.0 Membranes 1–2 · $0.9591</div>
          </div>
        </div>
        <div class="chart-bar-group">
          <div class="chart-metric-row"><span>Policy Tokens (relative)</span><span>&minus;19.0% (0.81&times;)</span></div>
          <div class="chart-track">
            <div class="chart-bar base" style="width:100%;">v0.5.0 Baseline · 1.00&times;</div>
            <div class="chart-bar harness" style="width:81%;">v0.6.0 Membranes 1–2 · 0.81&times;</div>
          </div>
        </div>
        <div class="chart-note">Pass parity 8/8 (100%) both arms · k=1 · --sandbox verifier-only · ctx_lens_calls=0</div>
      </div>

      <div class="chart-card">
        <div class="chart-head">
          <h3>Scaffolded Tier · <code>gemini-3.8-flash#low</code></h3>
          <span class="tag tag-m3">20 Tasks · k = 1</span>
        </div>
        <div class="chart-bar-group">
          <div class="chart-metric-row"><span>Pass Rate (McNemar p = 0.50)</span><span>+10.0 pp [0.0, +25.0]</span></div>
          <div class="chart-track">
            <div class="chart-bar base" style="width:75%;">v0.5.0 · 15/20 (75.0%, 1 timeout)</div>
            <div class="chart-bar harness" style="width:85%;">v0.6.0 · 17/20 (85.0%, 0 timeouts)</div>
          </div>
        </div>
        <div class="chart-bar-group">
          <div class="chart-metric-row"><span>Total Cost &amp; Wall Time</span><span>&minus;14.5% cost · 0.84&times; wall</span></div>
          <div class="chart-track">
            <div class="chart-bar base" style="width:100%;">v0.5.0 Baseline · $1.1279</div>
            <div class="chart-bar harness" style="width:85.5%;">v0.6.0 Membranes 1–2 · $0.9647</div>
          </div>
        </div>
        <div class="chart-note">3 suite bugs fixed post-Run 1 · --sandbox verifier-only · Membranes 1–2 only</div>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Suite · Model &amp; Tier</th>
            <th>Scope &amp; Controls</th>
            <th>Baseline (<code>v0.5.0</code>)</th>
            <th>Two-Membrane (<code>v0.6.0</code>)</th>
            <th>Verified Highlights &amp; Caveats</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong><code>two_membrane_v1</code></strong><br><code>google/gemini-3.8-flash#low</code> (<code>scaffolded</code>)</td>
            <td>All 20 tasks (40 trials, <code>k = 1</code>, <code>--sandbox verifier-only</code>)</td>
            <td><code>15/20 (75.0%)</code><br><code>$1.13 ($1.1279)</code><br><code>1</code> timeout</td>
            <td><strong><code>17/20 (85.0%)</code></strong><br><strong><code>$0.96 ($0.9647)</code></strong><br><strong><code>0</code> timeouts</strong></td>
            <td><code>+10.0 pp</code> (McNemar <code>p = 0.50</code>, 95% CI <code>[+0.0, +25.0 pp]</code>); <strong><code>-14.5%</code> cost</strong> (<code>0.855&times;</code>), <code>0.94&times;</code> tokens, <code>0.84&times;</code> wall time; 3 suite bugs fixed post-Run 1.</td>
          </tr>
          <tr>
            <td><strong><code>two_membrane_v1</code></strong><br><code>google/gemini-4-hydrogen#high</code> (<code>frontier</code>)</td>
            <td>8 stratified tasks (16 trials, <code>k = 1</code>, <code>--sandbox verifier-only</code>)</td>
            <td><code>8/8 (100%)</code><br><code>$1.16 ($1.1565)</code></td>
            <td><strong><code>8/8 (100%)</code></strong><br><strong><code>$0.96 ($0.9591)</code></strong></td>
            <td><strong><code>-17.1%</code> cost</strong> (<code>0.829&times;</code>), <strong><code>-19.0%</code> policy tokens</strong> (<code>0.81&times;</code>), <strong><code>8/8</code> paired wins</strong> (sign test <code>p = 0.0078</code>); <code>ctx_lens_calls = 0</code> (proactive <code>lab_exec</code> filtering).</td>
          </tr>
          <tr>
            <td><strong>Terminal-Bench 3.0</strong> (Harbor Docker)<br><code>google/gemini-4-hydrogen#high</code></td>
            <td>5 external tasks (single-arm pilot, <code>n = 5</code>)</td>
            <td>&mdash;</td>
            <td><strong><code>3/4 (75.0%)</code></strong> executed<br>(<code>3/5</code> incl. 2-CPU skip; <code>$5.07</code>)</td>
            <td>Zero <code>/app</code> clobber (<code>XDG_CONFIG_HOME</code> staging); autonomous <code>ctx_lens</code> fold (<strong><code>~122.8K</code> tok freed</strong>) + verbatim restore on 35-step <code>terminal-bench/cad-model</code>.</td>
          </tr>
        </tbody>
      </table>
    </div>

    ${codeBlock("Reproduce a paired ablation on HARNESS_v0.8.2 locally (archived v0.5.0/v0.6.0 live in private R&D archive)", `python3 -B scripts/run-benchmark.py run \\
  --run-id rep-v082-ablation \\
  --arm control=harness/baseline/HARNESS_v0.8.2:strip_plugin \\
  --arm v0.8.2=harness/baseline/HARNESS_v0.8.2 \\
  --model <provider>/<model> \\
  --trials 3 --order interleaved --sandbox bwrap --resume`)}
  </div>
</section>

<section class="section" id="evidence-ledgers">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 03 · Immutable Provenance</span>
        <h2>Preserved Release Evidence Ledgers</h2>
      </div>
      <p>Historical audit artifacts remain preserved byte-for-byte in the repository so claims can be checked directly against primary evidence.</p>
    </div>

    <div class="ledger-3">
      <article class="ledger-item">
        <span class="tag tag-verified">Unmodified Anchor</span>
        <h3 style="margin-top:10px;">Milestone 2 Audit Ledger</h3>
        <p>Complete 9-round adversarial security &amp; diagnosis audit record for frozen <code>HARNESS_v0.8.1</code> (preserved verbatim).</p>
        <p><a href="${REPO}/blob/main/harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md" rel="noopener">M2_RELEASE_EVIDENCE.md &rarr;</a></p>
      </article>
      <article class="ledger-item">
        <span class="tag tag-m1">v0.8.2 Public Release</span>
        <h3 style="margin-top:10px;">Public Release Evidence</h3>
        <p>External-user security upgrades, historical baseline disposition, Apache-2.0 IP compliance validation, and M2 errata.</p>
        <p><a href="${REPO}/blob/main/harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md" rel="noopener">PUBLIC_RELEASE_EVIDENCE.md &rarr;</a></p>
      </article>
      <article class="ledger-item">
        <span class="tag tag-m2">v0.7.0 / v0.7.1 Evals</span>
        <h3 style="margin-top:10px;">Empirical Evaluation Report</h3>
        <p>Full per-task breakdowns, Wilson CIs, paired bootstrap stats, and Terminal-Bench 3.0 pilot traces.</p>
        <p><a href="${REPO}/blob/main/harness/releases/v0.7.0/EVALUATION_REPORT.md" rel="noopener">EVALUATION_REPORT.md &rarr;</a></p>
      </article>
    </div>
  </div>
</section>

<section class="section section-tinted" id="unsolved">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 04 · Open Frontier (Milestone 3+)</span>
        <h2>Unsolved Questions We Invite Researchers to Test</h2>
      </div>
      <p>Negative results, falsifications, and rigorous ablations are equally welcome as positive lifts.</p>
    </div>

    <div class="ledger-2" style="gap:16px;border-top:none;">
      <article class="ledger-item future-item">
        <span class="tag tag-future">Open Question 01</span>
        <h3 style="margin-top:10px;">Live Cross-Session Performance Lift</h3>
        <p>Under matched token budgets and <code>k &gt;= 3</code> trials, does retrieving validated <code>KnowledgeUnit</code>s yield statistically significant OOD pass-rate or efficiency gains without distraction or regression?</p>
      </article>
      <article class="ledger-item future-item">
        <span class="tag tag-future">Open Question 02</span>
        <h3 style="margin-top:10px;">Counterfactual Attribution</h3>
        <p>How do we reliably attribute task success to a retrieved <code>KnowledgeUnit</code> (paired masked vs. unmasked counterfactual trials) rather than model stochasticity or extra turns?</p>
      </article>
      <article class="ledger-item future-item">
        <span class="tag tag-future">Open Question 03</span>
        <h3 style="margin-top:10px;">Knowledge-to-Capability Distillation</h3>
        <p>When a <code>KnowledgeUnit</code> corroborates across sessions, when should it stay advisory text versus graduating into an executable <code>lab/tools/*.py</code> instrument or preflight middleware guard?</p>
      </article>
      <article class="ledger-item future-item">
        <span class="tag tag-future">Open Question 04</span>
        <h3 style="margin-top:10px;">Anti-Condition &amp; Retrieval Precision</h3>
        <p>Where does deterministic lexical + negation-aware filtering hit precision/recall limits as a knowledge store grows to hundreds of units, and can hybrid scoring preserve fail-closed auditability?</p>
      </article>
    </div>
  </div>
</section>

<section class="section" id="literature">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 05 · Literature Basis</span>
        <h2>Audited Papers Mapped to <em>v0.8.2 Mechanisms</em></h2>
      </div>
      <div class="tab-strip" role="group" aria-label="Filter research papers">
        <button type="button" class="tab-btn" data-paper-filter="all" aria-pressed="true">All (${PAPERS.length})</button>
        <button type="button" class="tab-btn" data-paper-filter="self-improvement" aria-pressed="false">Self-Improvement</button>
        <button type="button" class="tab-btn" data-paper-filter="context" aria-pressed="false">Context</button>
        <button type="button" class="tab-btn" data-paper-filter="benchmarks" aria-pressed="false">Benchmarks</button>
        <button type="button" class="tab-btn" data-paper-filter="security" aria-pressed="false">Security</button>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Ref</th><th>Paper &amp; Citation</th><th>Direct Architectural Effect in <code>v0.8.2</code></th></tr></thead>
        <tbody>${paperRows}</tbody>
      </table>
    </div>
    <p><a href="${REPO}/blob/main/RESEARCH_BASIS.md" rel="noopener">Read the complete 21-paper RESEARCH_BASIS.md &rarr;</a></p>
  </div>
</section>
`
    },

    // =========================================================================
    // 6. SECURITY (security.html)
    // =========================================================================
    {
      file: "security.html",
      navLabel: "Security",
      title: "Security & Honest Threat Model — OpenCode Meta-Harness (v0.8.2)",
      description: "Three-membrane threat model (local_same_uid_ed25519), Linux bwrap:strict isolation, OpenCode V2 hard policies, known non-blocking P2 limitations, and private vulnerability disclosure.",
      searchEntries: [
        { title: "Honest Threat Model (local_same_uid_ed25519)", snippet: "OS-enforced vs policy-enforced vs cryptographic tamper-evidence vs explicit non-claims.", anchor: "#threat-model", keywords: "security threat model local_same_uid_ed25519 bwrap" },
        { title: "v0.8.2 Security Hardening", snippet: "Fail-closed dynamic contributor guard, root-.git push block, GIT_CEILING_DIRECTORIES, safe-fetch HOME guard.", anchor: "#v082-hardening", keywords: "local-contributor.json git push safe-fetch anti-tofu" },
        { title: "Documented Non-Blocking Limitations", snippet: "Transparent P2 items and architectural findings disclosed openly.", anchor: "#limitations", keywords: "limitations p2 MEM_ID_RE AST" },
        { title: "Private Vulnerability Reporting", snippet: "GitHub Private Vulnerability Reporting and 72h / 7d response targets.", anchor: "#disclosure", keywords: "disclosure vulnerability advisory SECURITY.md" }
      ],
      body: `
<section class="page-banner">
  <div class="container">
    <div class="page-banner-grid">
      <div>
        <span class="folio-label">Security Architecture · local_same_uid_ed25519</span>
        <h1>Defense in Depth With <em>Explicit Non-Claims</em></h1>
        <p class="lead">
          Security credibility depends as much on stating what a system <em>does not</em> defend against as on proving
          what it enforces. Below are our exact kernel, policy, and cryptographic bounds.
        </p>
      </div>
      <div class="banner-meta">
        ADVERSARIAL AUDITS: 9 ROUNDS<br>
        CRITICAL/HIGH (P0/P1): 0<br>
        REGRESSION SUITE: 353 TESTS<br>
        DISCLOSURE: PRIVATE ADVISORY
      </div>
    </div>
  </div>
</section>

<nav class="chapter-rail" aria-label="Security sections">
  <div class="container chapter-rail-inner">
    <a href="#test-the-wall">01 · Test the Wall</a>
    <a href="#threat-model">02 · Threat Model</a>
    <a href="#v082-hardening">03 · v0.8.2 Hardening</a>
    <a href="#limitations">04 · Limitations &amp; Disclosure</a>
  </div>
</nav>

<section class="section section-tinted" id="test-the-wall" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 01 · Interactive Probe Evaluator</span>
        <h2>Test the Wall: <em>Six Real Commands</em></h2>
      </div>
      <p>
        Select any real command below to inspect its exact <code>HARNESS_v0.8.2</code> verdict across OS kernel
        sandboxing, OpenCode V2 policies, and Membrane 3 cryptographic boundaries.
      </p>
    </div>

    <div class="workbench" id="wall-evaluator">
      <div class="workbench-bar">
        <span class="plate-id">Membrane 1 Policy &amp; Sandbox Evaluator</span>
        <span class="mono" style="font-size:0.72rem;color:var(--text-muted);">855 PERMISSIONS · 175 V2 POLICIES · BWRAP:STRICT</span>
      </div>
      <div class="wall-eval-grid">
        <div class="wall-cmd-list" role="group" aria-label="Select command to evaluate">
          <button type="button" class="wall-cmd-btn" data-wall-probe="env" aria-pressed="true">
            <code>cat .env</code>
            <span class="tag tag-m1">Deny</span>
          </button>
          <button type="button" class="wall-cmd-btn" data-wall-probe="m3" aria-pressed="false">
            <code>cat ~/.local/state/meta-harness/STATE_MANIFEST.json</code>
            <span class="tag tag-m1">Deny</span>
          </button>
          <button type="button" class="wall-cmd-btn" data-wall-probe="rootpush" aria-pressed="false">
            <code>git push origin main &nbsp;# from repo root</code>
            <span class="tag tag-m1">Deny</span>
          </button>
          <button type="button" class="wall-cmd-btn" data-wall-probe="selfpr" aria-pressed="false">
            <code>gh pr create --repo HimanshuPathak2725/opencode-meta-harness</code>
            <span class="tag tag-m1">Deny</span>
          </button>
          <button type="button" class="wall-cmd-btn" data-wall-probe="draftpr" aria-pressed="false">
            <code>gh pr create --repo upstream/pkg --draft</code>
            <span class="tag tag-m3">Ask</span>
          </button>
          <button type="button" class="wall-cmd-btn" data-wall-probe="labexec" aria-pressed="false">
            <code>python3 -B scripts/lab.py exec -- python3 -c "print(1+1)"</code>
            <span class="tag tag-m2">Allow</span>
          </button>
        </div>

        <div class="wall-verdict-pane" aria-live="polite">
          <div>
            <span class="verdict-stamp" data-wall-stamp>HARD DENY</span>
            <h3 style="margin-top:14px;">Enforcing Mechanism</h3>
            <p class="mono" style="font-size:0.78rem;color:var(--text-primary);" data-wall-rule></p>
            <p style="font-size:0.9rem;margin-bottom:0;" data-wall-detail></p>
          </div>
          <div>
            <span class="config-group-label">Active Control Layers</span>
            <div class="layer-pills">
              <span class="layer-pill" data-wall-layer="kernel">OS Kernel (bwrap:strict)</span>
              <span class="layer-pill" data-wall-layer="policy">V2 Policies + harness-kernel</span>
              <span class="layer-pill" data-wall-layer="crypto">Host Wall (0700 + Ed25519)</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</section>

<section class="section" id="threat-model" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 01 · Control Layers</span>
        <h2>What Is Enforced vs. Out of Scope</h2>
      </div>
      <p>Three independent control layers enforce separation even when a language model is compromised by untrusted repository text.</p>
    </div>

    <div class="ledger-3">
      <article class="ledger-item">
        <span class="tag tag-m1">OS Kernel Enforced</span>
        <h3 style="margin-top:10px;">Linux <code>bwrap:strict</code></h3>
        <ul>
          <li><code>--unshare-net</code>, <code>--unshare-pid</code>, <code>--die-with-parent</code>, <code>--clearenv</code>.</li>
          <li>Read-only host <code>/</code>, empty tmpfs <code>/home</code>, <code>2.5 GiB RLIMIT_AS</code>.</li>
          <li>0-byte kernel quarantine of nested <code>AGENTS.md</code>, <code>.env</code>, and private keys.</li>
          <li>Kernel <code>--ro-bind</code> allowlist-only sanitized <code>.git/config</code> + <code>GIT_CEILING_DIRECTORIES</code>.</li>
        </ul>
      </article>
      <article class="ledger-item">
        <span class="tag tag-m2">Policy &amp; Plugin Enforced</span>
        <h3 style="margin-top:10px;">OpenCode V2 + <code>harness-kernel</code></h3>
        <ul>
          <li><code>855</code> ordered permission rules + <code>175</code> non-interactive V2 hard <code>policies</code> (cannot be overridden by "Allow always").</li>
          <li>Runtime B3 nested-instruction firewall stripping untrusted <code>AGENTS.md</code>/<code>CLAUDE.md</code>.</li>
          <li>Zero-trust shell parser blocking quote/glob/brace/env/subshell evasions and workdir hijacks.</li>
          <li>Bounded publishing defaults to <code>ask</code> and fails closed on unconfigured or self-repo targets.</li>
        </ul>
      </article>
      <article class="ledger-item">
        <span class="tag tag-m3">Cryptographic Tamper-Evidence</span>
        <h3 style="margin-top:10px;">Ed25519 + RFC-6962 Merkle</h3>
        <ul>
          <li>External <code>0700/0600</code> stores (<code>~/.local/state/meta-harness/</code> and <code>oss-contribution-harness/</code>).</li>
          <li><code>O_NOFOLLOW</code> symlink refusal, <code>fcntl.flock</code>, atomic <code>.tx/</code> staged commits.</li>
          <li>SHA-256 chains, <code>STATE_MANIFEST.json</code>, and Ed25519 C2SP checkpoints verified against local <code>.pub</code> pins.</li>
        </ul>
      </article>
    </div>

    <div class="note-rule" style="margin-top:26px;">
      <div class="note-rule-title">Explicit Non-Claims (local_same_uid_ed25519 Boundary)</div>
      <p>
        • <strong>Same-UID host shell compromise:</strong> Local Ed25519 private keys live outside the workspace in
        <code>0700/0600</code> directories masked in <code>bwrap</code> and hard-denied in OpenCode, <strong>but share
        the host Linux UID</strong>. An arbitrary host command manually approved by a human outside <code>bwrap</code>
        can bypass same-UID permissions or roll back an entire local directory to an earlier validly signed snapshot.
        Closing this boundary requires a separate OS service user and remote C2SP transparency cosigning (future work).<br>
        • <strong>Pre-bootstrap TOFU window:</strong> Maintainer <code>*.pub</code> keys are intentionally absent from
        the public repo. Humans <strong>must</strong> run <code>python3 -B scripts/bootstrap-workspace.py</code> before
        starting any agent session (<code>scripts/check-session-preflight.py</code> fails closed until all 3 keys exist).
      </p>
    </div>
  </div>
</section>

<section class="section section-tinted" id="v082-hardening">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 02 · HARNESS_v0.8.2 Upgrades</span>
        <h2>External-User Security Hardening</h2>
      </div>
      <p>Every upgrade below was verified across 9 independent adversarial audits (0 P0 / 0 P1) and automated permission &amp; security regression tests before cutting <code>v0.8.2</code>.</p>
    </div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Boundary</th><th>Hardening Implemented in <code>v0.8.2</code></th></tr></thead>
        <tbody>
          <tr><td><strong>External-User Publishing</strong></td><td>Eliminated hardcoded author identity; dynamic fail-closed lookup in gitignored, edit/shell-denied <code>harness/policy/local-contributor.json</code>; case-folded self-repo denial &amp; <code>--head</code> validation for every adopter.</td></tr>
          <tr><td><strong>Root-<code>.git</code> Safety</strong></td><td>Blocked <code>git push</code> outside <code>worktrees/&lt;owner&gt;__&lt;repo&gt;/&lt;slug&gt;</code> in <code>harness-kernel</code> and static <code>opencode.jsonc</code>; added <code>GIT_CEILING_DIRECTORIES</code> + fail-closed checks in <code>lab.py git</code>.</td></tr>
          <tr><td><strong>Repo-Name Isolation</strong></td><td>Replaced overbroad <code>*meta-harness*</code> globs with path-bounded Membrane 3 state rules so clones named <code>opencode-meta-harness</code> work seamlessly while <code>~/.local/state/meta-harness/</code> remains hard-denied.</td></tr>
          <tr><td><strong>Safe Egress (<code>safe-fetch.py</code>)</strong></td><td>Refuses <code>--out</code> inside <code>$HOME</code> or dotfiles even when <code>$HOME</code> resides under <code>/tmp/opencode</code> (blocking <code>.gitconfig</code> clobber before any network call).</td></tr>
          <tr><td><strong>Atomic Key Init</strong></td><td><code>mh_state.py init</code> validates pinned <code>.pub</code> keys before creating directories/keys; <code>sign-approval.py init-key</code> supports shared-<code>$HOME</code> re-export with fail-closed key-ID verification.</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</section>

<section class="section" id="limitations">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 03 · Open Disclosures</span>
        <h2>Known Non-Blocking P2 Limitations &amp; Responsible Disclosure</h2>
      </div>
      <p>Documented transparently from <code>M2_RELEASE_EVIDENCE.md</code> §4 and independent launch audits.</p>
    </div>

    <ul>
      <li><code>scripts/lab.py:60</code>: unused <code>MEM_ID_RE</code> regex constant (dead code; zero runtime impact).</li>
      <li><code>.opencode/plugins/harness-kernel/index.ts</code>: minor flag-scan edge case when <code>-Ximporttime</code> or <code>-Wmodule</code> precedes <code>-m</code> on <code>ask</code>-gated <code>python3</code>.</li>
      <li><code>scripts/mh_diagnose.py</code>: contrived static dead-code AST duals (e.g., <code>if []:</code>, unconsumed generators) in <code>_python_c_calls_test_runner</code>.</li>
      <li>See <a href="./roadmap.html#maintenance">Near-Term Maintenance (<code>v0.8.3</code> candidates)</a> and <a href="${REPO}/blob/main/SECURITY.md" rel="noopener">SECURITY.md</a> for full details.</li>
    </ul>

    <div class="note-rule verified" id="disclosure">
      <div class="note-rule-title">Private Vulnerability Reporting</div>
      <p>
        Do <strong>not</strong> open public GitHub issues or pull requests for exploitable security bypasses (sandbox
        escapes, OpenCode policy/plugin bypasses, B3/DLP leaks, or cryptographic integrity breaks). Report privately
        via <a href="${REPO}/security/advisories/new" rel="noopener"><strong>GitHub Private Vulnerability Reporting</strong></a>.
        Target SLA: <strong>72 hours</strong> acknowledgment, <strong>7 days</strong> initial severity triage.
      </p>
    </div>
  </div>
</section>
`
    },

    // =========================================================================
    // 7. CONTRIBUTING (contributing.html)
    // =========================================================================
    {
      file: "contributing.html",
      navLabel: "Contributing",
      title: "Contributing — OpenCode Meta-Harness (Fork-First, Zero Tracking)",
      description: "GitHub-native Use, Follow, and 8-step Fork-First Contribution journeys, 4 contribution tracks, recommended branch rulesets, and non-vanity project health indicators.",
      searchEntries: [
        { title: "Separate Journeys: Use vs Follow vs Contribute", snippet: "No account, star, or fork needed to use; explicit 8-step fork-first workflow to contribute.", anchor: "#journeys", keywords: "star fork clone pull request contributing zero tracking" },
        { title: "8-Step Fork-First Contribution Commands", snippet: "Copyable git fork, upstream push-disabled remote, verification checklist, and PR steps.", anchor: "#fork-workflow", keywords: "fork upstream branch verify pull request" },
        { title: "Four Contribution Tracks", snippet: "Engineering & Security, Research & Milestone 3+, Benchmarks & Evals, Documentation & Critique.", anchor: "#tracks", keywords: "tracks security research benchmarks critique" },
        { title: "GitHub Branch Rulesets & Project Health", snippet: "Protect main ruleset requiring verify CI and non-vanity health signals.", anchor: "#governance", keywords: "branch ruleset ci verify metrics stars forks" }
      ],
      body: `
<section class="page-banner">
  <div class="container">
    <div class="page-banner-grid">
      <div>
        <span class="folio-label">Open Collaboration · Apache-2.0 §5 · Zero Tracking</span>
        <h1>Use Freely. Follow Optionally. <em>Contribute Fork-First.</em></h1>
        <p class="lead">
          Everything runs strictly on GitHub's native collaboration primitives—no visitor accounts, no star-gating, no
          analytics, and no custom tracking backends.
        </p>
      </div>
      <div class="banner-meta">
        LICENSE: APACHE-2.0 §5<br>
        REQUIRED CI: verify<br>
        GOVERNED DIFFS: DRAFT PR<br>
        TRACKING: ZERO
      </div>
    </div>
  </div>
</section>

<nav class="chapter-rail" aria-label="Contributing sections">
  <div class="container chapter-rail-inner">
    <a href="#journeys">01 · Use / Follow / Fork</a>
    <a href="#flight-check">02 · Pre-PR Flight Check</a>
    <a href="#fork-workflow">03 · 8-Step Commands</a>
    <a href="#tracks">04 · Four Tracks</a>
    <a href="#governance">05 · Branch Ruleset</a>
  </div>
</nav>

<section class="section" id="journeys" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 01 · Clear Distinctions</span>
        <h2>Clone, Star, Fork &amp; Pull Request</h2>
      </div>
      <p>Three independent journeys with zero coercion between using the software and contributing upstream.</p>
    </div>

    <figure class="figure-plate">
      <div class="figure-plate-head">
        <span class="plate-id">Plate 08 · Zero-Tracking User &amp; 8-Step Fork-First Contributor Journey</span>
        <span class="tag tag-verified">GITHUB NATIVE</span>
      </div>
      <div class="figure-plate-body">
        <img src="./assets/diagrams/08-contributor-journey.svg" alt="Zero-tracking user and 8-step fork-first contributor journey diagram">
      </div>
      <figcaption>
        <strong>Fig. 8.</strong> Independent paths: <strong>Clone / Tarball</strong> to use locally without signing in,
        <strong>Star / Atom feed</strong> as optional interest, and <strong>Fork &rarr; Branch &rarr; Verify &rarr; PR</strong>
        to contribute upstream.
      </figcaption>
    </figure>

    <div class="ledger-4">
      <article class="ledger-item">
        <span class="index-num m2">01</span>
        <h3>Clone (Use)</h3>
        <p>Obtain a local copy of upstream or verify the release tarball to run or audit the harness. No GitHub login required.</p>
      </article>
      <article class="ledger-item">
        <span class="index-num">02</span>
        <h3>Star (Optional)</h3>
        <p>Bookmark the repository on GitHub. Never required for downloads, docs, benchmarks, or features.</p>
      </article>
      <article class="ledger-item">
        <span class="index-num m3">03</span>
        <h3>Fork (Develop)</h3>
        <p>Create your own writable GitHub copy when preparing a feature branch and pull request upstream.</p>
      </article>
      <article class="ledger-item">
        <span class="index-num m2">04</span>
        <h3>Pull Request</h3>
        <p>Propose CI-verified changes from your fork against <code>upstream/main</code> under Apache-2.0 Section 5.</p>
      </article>
    </div>
  </div>
</section>

<section class="section section-tinted" id="flight-check" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 02 · Interactive Pre-PR Flight Check</span>
        <h2>Which Surface Did You Edit?</h2>
      </div>
      <p>Check every surface touched in your branch to generate the exact CI-matching local verification sequence.</p>
    </div>

    <div class="workbench" id="pr-flight-check">
      <div class="flight-checks">
        <label class="flight-check"><input type="checkbox" data-surface="docs" checked> <span>Docs / Tests only</span></label>
        <label class="flight-check"><input type="checkbox" data-surface="site"> <span>Website (<code>site/</code>)</span></label>
        <label class="flight-check"><input type="checkbox" data-surface="scripts"> <span>Scripts (<code>scripts/</code>)</span></label>
        <label class="flight-check"><input type="checkbox" data-surface="policy"> <span>Policy / <code>opencode.jsonc</code></span></label>
        <label class="flight-check"><input type="checkbox" data-surface="benchmarks"> <span>Benchmarks</span></label>
        <label class="flight-check"><input type="checkbox" data-surface="governed"> <span>Governed Payload</span></label>
      </div>
      <div style="padding:16px;">
        <div class="flight-alert" id="flight-alert" style="display:none;">
          <strong>Governed Payload Selected:</strong> Never edit <code>harness/baseline/HARNESS_v0.8.2/</code> in place.
          Open a <strong>Draft PR</strong> so the maintainer coordinates the authorized successor snapshot without colliding across PRs.
        </div>
        <div class="code-block" style="margin:0;">
          <div class="code-header">
            <span>Tailored Pre-Push Verification Commands</span>
            <button type="button" class="copy-btn">Copy</button>
          </div>
          <pre><code id="flight-cmd-out"></code></pre>
        </div>
      </div>
    </div>
  </div>
</section>

<section class="section" id="fork-workflow" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 02 · Copyable Commands</span>
        <h2>8-Step Fork-First Contribution Workflow</h2>
      </div>
      <p>Disable direct pushes to <code>upstream</code> immediately after cloning your fork, and mirror <code>.github/workflows/ci.yml</code> locally before pushing.</p>
    </div>

    ${codeBlock("Steps 1–4: Fork, clone your fork, disable upstream push, branch & bootstrap", `# 1. Fork HimanshuPathak2725/opencode-meta-harness via GitHub UI or:
gh repo fork HimanshuPathak2725/opencode-meta-harness --clone=false

# 2. Clone YOUR fork (replace <your-handle>)
git clone https://github.com/<your-handle>/opencode-meta-harness.git
cd opencode-meta-harness

# 3. Add upstream remote and block accidental direct pushes to upstream
git remote add upstream ${REPO}.git
git remote set-url --push upstream DISABLED

# 4. Sync upstream/main, create a feature branch, install cryptography & bootstrap
git fetch upstream
git checkout -b fix/<short-slug> upstream/main
python3 -m venv ~/.venvs/omh
source ~/.venvs/omh/bin/activate
export PYTHONDONTWRITEBYTECODE=1
python3 -B -m pip install --no-cache-dir "cryptography>=42.0.0"
python3 -B scripts/bootstrap-workspace.py`)}

    ${codeBlock("Steps 5–7: Run full CI-matching verification, push to fork, open PR", `# 5. Run the exact verification checklist (mirrors .github/workflows/ci.yml)
export PYTHONDONTWRITEBYTECODE=1
python3 -B scripts/check-workspace.py
python3 -B scripts/sync-permissions.py --check
python3 -B scripts/check-scripts.py
python3 -B scripts/check-baseline.py --snapshot harness/baseline/HARNESS_v0.8.2
python3 -B scripts/check-active-drift.py
python3 -B scripts/validate-history.py
python3 -B scripts/index-history.py --check
python3 -B scripts/run-benchmark.py validate-suite
python3 -B scripts/sandbox-run.py --self-test
python3 -B scripts/lab.py self-test
python3 -B -m unittest discover -s tests -t .
node site/build.mjs --check
git status --short   # confirm zero local *.pub, local-contributor.json, or __pycache__

# 6. Push to YOUR fork (origin)
git push -u origin fix/<short-slug>

# 7. Open a Pull Request against upstream/main (use --draft for governed payload changes)
gh pr create --repo HimanshuPathak2725/opencode-meta-harness --base main --head "<your-handle>:fix/<short-slug>" --draft`)}

    <div class="note-rule ochre">
      <div class="note-rule-title">Surface-Specific Rules (Prevent Avoidable CI Failures)</div>
      <p>
        • Edited <code>scripts/</code> &rarr; run <code>python3 -B scripts/update-script-integrity.py</code>.<br>
        • Edited <code>policy-source.json</code> or <code>opencode.jsonc</code> &rarr; run <code>python3 -B scripts/sync-permissions.py --apply &amp;&amp; python3 -B scripts/sync-permissions.py --check</code>.<br>
        • Edited <strong>governed payload</strong> (<code>.opencode/**</code>, <code>AGENTS.md</code>, <code>ARCHITECTURE.md</code>, etc.) &rarr; <strong>never edit <code>harness/baseline/HARNESS_v0.8.2/</code> in place</strong>; open a Draft PR so the maintainer coordinates the authorized successor snapshot.
      </p>
    </div>
  </div>
</section>

<section class="section" id="tracks">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 03 · Four Tracks</span>
        <h2>Engineering, Research, Benchmarks &amp; Critique</h2>
      </div>
      <p>Code is only one track. Rigorous negative results, benchmark replications, and threat-model critiques are first-class contributions.</p>
    </div>

    <div class="ledger-2">
      <article class="ledger-item">
        <span class="index-num">01</span>
        <h3>Engineering &amp; Security</h3>
        <p>Harden <code>bwrap:strict</code> / <code>lab.py git</code> / <code>safe-fetch.py</code>, close documented P2 items, improve Linux/WSL2 AppArmor ergonomics, and expand adversarial tests. <em>(Exploitable bypasses go privately via <code>SECURITY.md</code>.)</em></p>
      </article>
      <article class="ledger-item">
        <span class="index-num m3">02</span>
        <h3>Research &amp; Milestone 3+</h3>
        <p>Design paired cross-session knowledge application experiments, counterfactual attribution ablations, anti-condition precision studies, and tool distillation proposals under <code>EVOLUTION_PROTOCOL.md</code>.</p>
      </article>
      <article class="ledger-item">
        <span class="index-num m2">03</span>
        <h3>Benchmarks &amp; Replications</h3>
        <p>Run independent <code>k &gt;= 3</code> <code>two_membrane_v1</code> (<code>--sandbox bwrap</code>) or Harbor Docker replications across models, or propose versioned clean-room multi-session suites (never uploading raw <code>jobs/</code> or canary GUIDs).</p>
      </article>
      <article class="ledger-item">
        <span class="index-num">04</span>
        <h3>Documentation &amp; Architectural Critique</h3>
        <p>Challenge our Three-Membrane abstractions, audit <code>local_same_uid_ed25519</code> assumptions, test clean-room onboarding on fresh machines, and flag any doc drift via GitHub Issues.</p>
      </article>
    </div>
  </div>
</section>

<section class="section section-tinted" id="governance">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 04 · Governance</span>
        <h2>Branch Rulesets &amp; Non-Vanity Health Signals</h2>
      </div>
      <p>GitHub Stars and Forks measure approximate passive interest—never security assurance or scientific truth.</p>
    </div>

    <div class="ledger-2">
      <article class="ledger-item">
        <h3>Recommended <code>Protect main</code> Ruleset</h3>
        <ul>
          <li>Require pull request before merging (1 approval; dismiss stale approvals on push; require conversation resolution).</li>
          <li>Require status check <strong><code>verify</code></strong> (from <code>.github/workflows/ci.yml</code>) with <strong>strict up-to-date branches</strong>. (Do <em>not</em> require manual <code>harbor-eval</code>.)</li>
          <li>Block force pushes and branch deletions on <code>main</code>.</li>
          <li>Enable GitHub Private Vulnerability Reporting, Secret Scanning, Push Protection, and first-time contributor Actions approval.</li>
        </ul>
      </article>
      <article class="ledger-item">
        <h3>Meaningful Project Health Signals</h3>
        <ul>
          <li>Independent clean-room reproductions across Linux distros &amp; WSL2.</li>
          <li>Merged external PRs across engineering, research, benchmarks, and docs.</li>
          <li>Validated <code>k &gt;= 3</code> benchmark replications and falsified or confirmed Milestone 3+ hypotheses.</li>
          <li>Security advisories closed with automated regression tests.</li>
        </ul>
      </article>
    </div>
  </div>
</section>
`
    },

    // =========================================================================
    // 8. ROADMAP (roadmap.html)
    // =========================================================================
    {
      file: "roadmap.html",
      navLabel: "Roadmap",
      title: "Roadmap — OpenCode Meta-Harness (Shipped vs. Open Research)",
      description: "Transparent timeline distinguishing shipped milestones (v0.8.0, v0.8.1, v0.8.2), active maintenance candidates, and future Milestone 3+ research.",
      searchEntries: [
        { title: "Shipped Milestones (v0.8.0, v0.8.1, v0.8.2)", snippet: "Milestone 1 capture, Milestone 2 offline diagnosis & retrieval, and v0.8.2 public portability.", anchor: "#shipped", keywords: "roadmap shipped v0.8.0 v0.8.1 v0.8.2 milestone 1 milestone 2" },
        { title: "Near-Term Maintenance (v0.8.3 Candidates)", snippet: "Concrete audit findings queued cleanly without mutating frozen v0.8.2.", anchor: "#maintenance", keywords: "maintenance p2 check-publish-preflight create-snapshot" },
        { title: "Open Research Agenda (Milestone 3+)", snippet: "Live knowledge application, counterfactual attribution, capability distillation, separate-UID trust.", anchor: "#milestone-3", keywords: "milestone 3 future research roadmap" }
      ],
      body: `
<section class="page-banner">
  <div class="container">
    <div class="page-banner-grid">
      <div>
        <span class="folio-label">Transparent Roadmap · No Unbuilt Promises</span>
        <h1>Shipped Foundations, Maintenance &amp; <em>Future Research</em></h1>
        <p class="lead">
          Every item below is strictly classified as <strong>Shipped &amp; Verified</strong>,
          <strong>Near-Term Engineering Maintenance</strong>, or <strong>Open Future Research (Milestone 3+)</strong>.
        </p>
      </div>
      <div class="banner-meta">
        CURRENT: HARNESS_v0.8.2<br>
        SHIPPED: MILESTONES 1 &amp; 2<br>
        MAINTENANCE: v0.8.3 QUEUE<br>
        RESEARCH: MILESTONE 3+
      </div>
    </div>
  </div>
</section>

<nav class="chapter-rail" aria-label="Roadmap sections">
  <div class="container chapter-rail-inner">
    <a href="#shipped">01 · Shipped Strata</a>
    <a href="#maintenance">02 · v0.8.3 Queue</a>
    <a href="#milestone-3">03 · Milestone 3+ Horizon</a>
  </div>
</nav>

<section class="section" id="shipped" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Solid Strata · Completed &amp; Independently Verified</span>
        <h2>Shipped Milestones</h2>
      </div>
      <p>Every stratum below is frozen, cryptographically hashed, and backed by <code>353</code> automated tests.</p>
    </div>

    <div class="strata-timeline">
      <article class="strata-item">
        <span class="strata-node m3" aria-hidden="true"></span>
        <span class="tag tag-verified">Milestone 1 · v0.8.0</span>
        <h3 style="margin-top:10px;">Trust &amp; Capture Perimeter</h3>
        <ul>
          <li>External Ed25519-pinned Trusted Learning Store (<code>~/.local/state/meta-harness/</code>, <code>mh_state.py</code>).</li>
          <li>Crash-resilient DLP capture spool (<code>~/.local/state/opencode/harness-spool/</code>).</li>
          <li>Idempotent <code>EpisodeRecord</code> ingestion separating env failures from agent mistakes (<code>mh_ingest.py</code>).</li>
          <li><code>2.5 GiB</code> default <code>RLIMIT_AS</code> enforcement in <code>lab_exec</code> / <code>scripts/lab.py</code>.</li>
        </ul>
      </article>

      <article class="strata-item">
        <span class="strata-node" aria-hidden="true"></span>
        <span class="tag tag-verified">Milestone 2 · v0.8.1</span>
        <h3 style="margin-top:10px;">Diagnosis, Validation &amp; Read-Only Retrieval</h3>
        <ul>
          <li>Deterministic offline diagnosis &amp; anti-contaminated <code>KnowledgeUnit</code> lifecycle (<code>mh_diagnose.py</code>).</li>
          <li>Read-only, negation-aware <code>mh_retrieve --m2-safe</code> tool.</li>
          <li>Kernel-overlaid allowlist-only sanitized <code>lab.py git</code> &amp; zero-trust shell/git/gh guards.</li>
          <li>9 independent adversarial audit rounds (<code>0 P0</code>, <code>0 P1</code>).</li>
        </ul>
      </article>

      <article class="strata-item">
        <span class="strata-node now" aria-hidden="true"></span>
        <span class="tag tag-m1">Current Release · v0.8.2</span>
        <h3 style="margin-top:10px;">Public Release Portability &amp; Security</h3>
        <ul>
          <li>Identity-agnostic <code>opencode.jsonc</code> (<code>ask</code>-default publishing) + fail-closed dynamic <code>local-contributor.json</code> guard.</li>
          <li>Root-<code>.git</code> push confinement &amp; <code>GIT_CEILING_DIRECTORIES</code>.</li>
          <li>One-command <code>bootstrap-workspace.py</code>, atomic key-init, Apache-2.0 license, CI, <code>353</code> tests.</li>
        </ul>
      </article>
    </div>

    <div class="horizon-divider">Solid Shipped v0.8.2 &nbsp;|&nbsp; Open Future Horizon Below</div>
  </div>
</section>

<section class="section section-tinted" id="maintenance" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 02 · Engineering Queue</span>
        <h2>Near-Term Maintenance (<code>v0.8.3</code> Candidates)</h2>
      </div>
      <p>Concrete rough edges and inconsistencies discovered transparently during our own independent audits—queued cleanly rather than hidden.</p>
    </div>

    <div class="index-rows">
      <div class="index-row">
        <div class="index-row-id">FIX · 01</div>
        <div class="index-row-title"><code>check-publish-preflight.py:280</code></div>
        <div class="index-row-body"><p>Update <code>--live --command</code> gate from <code>pre_eff == "allow"</code> to <code>pre_eff in {"allow", "ask"}</code> matching <code>v0.8.2</code>'s safer <code>ask</code>-default publishing rules.</p></div>
      </div>
      <div class="index-row">
        <div class="index-row-id">FIX · 02</div>
        <div class="index-row-title"><code>create-snapshot.py:129</code></div>
        <div class="index-row-body"><p>Auto-discover <code>baseline_common.latest_snapshot(root)</code> as the default <code>--from-manifest</code> instead of archived <code>HARNESS_v0.1.0</code>.</p></div>
      </div>
      <div class="index-row">
        <div class="index-row-id">FIX · 03</div>
        <div class="index-row-title"><code>harness-kernel/index.ts:119</code></div>
        <div class="index-row-body"><p>Update <code>FRONTIER_DISTILLED_SYSTEM</code> wording from "Two-Membrane" to "Three-Membrane", list <code>mh_retrieve</code> alongside <code>lab_exec</code>/<code>ctx_lens</code>, and close the P2 <code>python3 -m</code> flag scan edge case.</p></div>
      </div>
      <div class="index-row">
        <div class="index-row-id">FIX · 04</div>
        <div class="index-row-title"><code>verify-workspace.sh</code>, <code>mh_state.py</code> &amp; <code>pyproject.toml</code></div>
        <div class="index-row-body"><p>Separate optional <code>--require-eval-vault</code> from <code>--strict</code>, align <code>META_HARNESS_STATE_DIR</code> verifier-pin semantics, surface <code>diagnoses</code>/<code>knowledge</code> counts in human-readable <code>verify</code>, and resolve Python <code>&gt;=3.12</code> extra constraint for optional <code>[harbor]</code> in <code>uv</code> resolvers.</p></div>
      </div>
    </div>
  </div>
</section>

<section class="section" id="milestone-3" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Dashed Blueprint Horizon · Explicitly Unclaimed</span>
        <h2>Milestone 3+ Research Agenda</h2>
      </div>
      <p>Every candidate hypothesis below must clear matched-budget, multi-trial (<code>k &gt;= 3</code>) evaluation with explicit human sign-off under <code>EVOLUTION_PROTOCOL.md</code>.</p>
    </div>

    <div class="strata-timeline future-spine">
      <article class="strata-item">
        <span class="strata-node future" aria-hidden="true"></span>
        <span class="tag tag-future">Milestone 3A</span>
        <h3 style="margin-top:10px;">Controlled Live Knowledge Application</h3>
        <p class="measure">Evaluate explicit agent retrieval vs. bounded automatic context injection on versioned multi-session suites (e.g., <code>m3_cross_session_v1</code>) with counterfactual masking.</p>
      </article>
      <article class="strata-item">
        <span class="strata-node future" aria-hidden="true"></span>
        <span class="tag tag-future">Milestone 3B</span>
        <h3 style="margin-top:10px;">Capability Distillation</h3>
        <p class="measure">Investigate structured pipelines that graduate corroborated <code>KnowledgeUnit</code>s into sandbox-tested <code>lab/tools/*.py</code> instruments or deterministic middleware checks.</p>
      </article>
      <article class="strata-item">
        <span class="strata-node future" aria-hidden="true"></span>
        <span class="tag tag-future">Milestone 3C</span>
        <h3 style="margin-top:10px;">Scaled External Benchmarking</h3>
        <p class="measure">Multi-trial (<code>k &gt;= 3</code>) paired evaluations on Terminal-Bench 3.0 and SWE-bench Pro via Harbor, comparing ablated vs. full Three-Membrane arms across model families.</p>
      </article>
      <article class="strata-item">
        <span class="strata-node future" aria-hidden="true"></span>
        <span class="tag tag-future">Security Horizon</span>
        <h3 style="margin-top:10px;">Beyond Same-UID Trust</h3>
        <p class="measure">Investigate separate-UID signing daemons and remote C2SP transparency witness cosigning to close the residual <code>local_same_uid_ed25519</code> host-compromise boundary.</p>
      </article>
    </div>
  </div>
</section>
`
    }
  ];
}
