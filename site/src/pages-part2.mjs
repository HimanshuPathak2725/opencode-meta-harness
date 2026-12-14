// Pages 5-8: Research, Security, Contributing, Roadmap (Archival Scientific Monograph)

import { codeBlock } from "./pages-part1.mjs";

const REPO = "https://github.com/HimanshuPathak2725/opencode-meta-harness";

const PAPERS = [
  {
    cat: "self-improvement",
    id: "01",
    status: "Published · COLM 2026",
    statusClass: "tag-verified",
    title: "Meta-Harness: End-to-End Optimization of Model Harnesses",
    meta: "Yoonho Lee, Roshen Nair, Qizheng Zhang, Kangwook Lee, Omar Khattab & Chelsea Finn (Stanford / MIT / KRAFTON · arXiv v1 2026-03-30 · COLM 2026)",
    links: [
      { label: "arXiv:2603.28052", href: "https://arxiv.org/abs/2603.28052" },
      { label: "COLM 2026", href: "https://proceedings.colm.cc/paper_files/paper/2026/hash/fde1a69a5b6e554b2f1f727197d2651d-Abstract-Conference.html" }
    ],
    effect: "Table 3 shows raw execution traces (56.7% best / 50.0% median) outperform scores-only (41.3%) and scores + LLM summaries (38.7%). Inspired Membrane 3 raw EpisodeRecord storage, export-trace.py, and external eval-harness.py."
  },
  {
    cat: "self-improvement",
    id: "02",
    status: "Preprint",
    statusClass: "tag-m3",
    title: "RRSI: Regularized Recursive Self-Improvement of Agent Harnesses",
    meta: "Peng Xia, Rujun Han, Zifeng Wang et al. (Google Cloud AI Research / Stanford / WUSTL / UNC · arXiv v1 2026-09-21, v3 2026-10-04)",
    links: [
      { label: "arXiv:2609.24972", href: "https://arxiv.org/abs/2609.24972" }
    ],
    effect: "Shows unregularized harness evolution overfits in-distribution; regularizing proposal/selection yields up to +4.3 pp OOD gains at 30% fewer policy tokens. Grounded diff-level leakage screening (screen-proposal.py), noise floor, and 10k task-level paired bootstrap (analyze-experiment.py)."
  },
  {
    cat: "self-improvement",
    id: "03",
    status: "Preprint",
    statusClass: "tag-m3",
    title: "Self-Evolving Agent Harness (Harness-RSI)",
    meta: "Chuyang Wei, Haoxiang Guan, Minghang Zhu et al. (arXiv v1 2026-10-13 + official companion repo)",
    links: [
      { label: "arXiv:2610.18813", href: "https://arxiv.org/abs/2610.18813" },
      { label: "Companion docs/evidence-criteria.md", href: "https://github.com/zgcagi/Harness-RSI/blob/main/docs/evidence-criteria.md" }
    ],
    effect: "ArXiv paper formalizes interpreted vs. executable harness updates, continual PAC-learning bounds, and independent validation admission; the companion repository note (docs/evidence-criteria.md) defines the 4-dimension grading (Selection, Activation, Attribution, Improvement) implemented in analyze-experiment.py."
  },
  {
    cat: "self-improvement",
    id: "04",
    status: "Preprint",
    statusClass: "tag-m3",
    title: "Agentic Harness Engineering: Observability-Driven Automatic Evolution of Coding-Agent Harnesses",
    meta: "Jiahang Lin, Shichun Liu, Chengjun Pan et al. (arXiv v1 2026-04-28, v5 2026-11-22)",
    links: [
      { label: "arXiv:2604.25850", href: "https://arxiv.org/abs/2604.25850" }
    ],
    effect: "Table 3 shows +system_prompt only regresses on Terminal-Bench 2 (69.7% -> 67.4%), while memory (+5.6 pp), tools (+3.3 pp), and middleware (+2.2 pp) drive gains; exposes regression blindness (11.8% prec / 11.1% rec). Grounded PREDICTIONS.json and executable middleware checks."
  },
  {
    cat: "self-improvement",
    id: "05",
    status: "Published · EMNLP 2026",
    statusClass: "tag-verified",
    title: "Harness Updating Is Not Harness Benefit: Disentangling Evolution Capabilities in Self-Evolving LLM Agents",
    meta: "Minhua Lin, Juncheng Wu, Zijun Wang et al. (EMNLP 2026 Main · arXiv v1 2026-05-28, v2 2026-11-04)",
    links: [
      { label: "arXiv:2605.30621", href: "https://arxiv.org/abs/2605.30621" }
    ],
    effect: "Disentangles harness-updating (flat across model tiers) from harness-benefit (non-monotonic; bottlenecked by Skill-Load Rate and long-horizon following decay). Grounded runtime SLR/activation tracking in export-trace.py and analyze-experiment.py."
  },
  {
    cat: "self-improvement",
    id: "06",
    status: "Published · ICLR 2026",
    statusClass: "tag-verified",
    title: "Darwin Gödel Machine: Open-Ended Evolution of Self-Improving Agents",
    meta: "Jenny Zhang, Shengran Hu, Cong Lu, Robert Lange & Jeff Clune (UBC / Vector / Sakana AI · ICLR 2026 · arXiv v1 2025-05-29, v3 2026-03-12)",
    links: [
      { label: "arXiv:2505.22954", href: "https://arxiv.org/abs/2505.22954" },
      { label: "ICLR 2026 PDF", href: "https://proceedings.iclr.cc/paper_files/paper/2026/file/aa5f5e6eb6f613ec412f1d948dfa21a5-Paper-Conference.pdf" }
    ],
    effect: "Open-ended stepping-stone archive and Appendix H objective-hacking case study (agent deleting hallucination markers). Grounded immutable HARNESS_v* baseline archives and keeping verifiers/telemetry outside the agent-editable surface."
  },
  {
    cat: "context",
    id: "07",
    status: "Preprint",
    statusClass: "tag-m3",
    title: "LLM Evolutionary Search Strategies Should be Compared by Tokens",
    meta: "Tal Oved, Roi Pony, Oshri Naparstek & Udi Barzelay (arXiv v1 2026-10-13)",
    links: [
      { label: "arXiv:2610.23977", href: "https://arxiv.org/abs/2610.23977" }
    ],
    effect: "Replaying 600 runs shows equal-proposal comparisons hide up to 6x token disparities (16k–39k tok/proposal); under matched tokens without scorer exploits, evolution margins shrink to <=5% on 12/15 pairs. Grounded policy-token and cost-matched reporting in run-benchmark.py."
  },
  {
    cat: "self-improvement",
    id: "08",
    status: "Preprints (4)",
    statusClass: "tag-m3",
    title: "Evolution Surveys & Benchmarks: Self-Improvements in Modern Agentic Systems; Self-Evolving Coding Agents; TTHE; Evo-Bench",
    meta: "Ren et al. (2026-07-14) · Zhou et al. (2026-08-04, v4 2026-09-24) · Nie et al. (2026-07-09, v3 2026-11-04) · Huang et al. (2026-08-10, v2 2026-08-11)",
    links: [
      { label: "arXiv:2607.13104", href: "https://arxiv.org/abs/2607.13104" },
      { label: "arXiv:2608.03392", href: "https://arxiv.org/abs/2608.03392" },
      { label: "arXiv:2607.08124", href: "https://arxiv.org/abs/2607.08124" },
      { label: "arXiv:2608.09096", href: "https://arxiv.org/abs/2608.09096" }
    ],
    effect: "Taxonomy of scaffold update targets, feedback reliability, overfitting, reversibility, and test-time vs. offline evolution boundaries informing EVOLUTION_PROTOCOL.md and Milestone 3+ scoping."
  },
  {
    cat: "context",
    id: "09",
    status: "Workshop · ICLR 2026",
    statusClass: "tag-m2",
    title: "Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for Coding Agents?",
    meta: "Thibaud Gloaguen, Niels Mündler-Sasahara, Mark Niklas Müller, Veselin Raychev & Martin Vechev (ETH Zurich / LogicStar.ai · MemAgents @ ICLR 2026 Oral · arXiv v1 2026-02-12, v3 2026-09-29)",
    links: [
      { label: "arXiv:2602.11988", href: "https://arxiv.org/abs/2602.11988" }
    ],
    effect: "Across SWE-bench & CTXbench, context files do not significantly lift pass rates (LLM-generated -0.5%/-2.0%; dev-written +2.4%, p=0.21) while raising inference cost >20% on average. Motivated concise AGENTS.md + on-demand skills."
  },
  {
    cat: "context",
    id: "10",
    status: "Workshop · REALM 2026",
    statusClass: "tag-m2",
    title: "Do Context Files Help Coding Agents? A Two-Agent Ablation Study on Real Repositories",
    meta: "Prakhar Khatri (REALM 2026 Workshop co-located with EMNLP 2026, pp. 57–67 · arXiv v1 2026-07-28)",
    links: [
      { label: "arXiv:2607.27250", href: "https://arxiv.org/abs/2607.27250" },
      { label: "DOI:10.18653/2026.realm-1.5", href: "https://doi.org/10.18653/2026.realm-1.5" }
    ],
    effect: "288 evaluated runs across Claude Code & Codex replicate a correctness null (bounded <=10–15 pp); agents fail primarily on implementation skill rather than missing repository prose. Reinforces deterministic tooling over static context sprawl."
  },
  {
    cat: "context",
    id: "11",
    status: "Published · IEEE SCAM 2026",
    statusClass: "tag-verified",
    title: "Configuration Smells in AGENTS.md Files: Common Mistakes in Configuring Coding Agents",
    meta: "Hélio Victor F. dos Santos, Vitor Costa, João Eduardo Montandon, Luciana Lourdes Silva & Marco Tulio Valente (26th IEEE SCAM 2026 · arXiv v1 2026-06-14, v5 2026-07-30)",
    links: [
      { label: "arXiv:2606.15828", href: "https://arxiv.org/abs/2606.15828" }
    ],
    effect: "Catalogs 6 smells across 100 OSS repos (Lint Leakage 62%, Context Bloat 42%, Skill Leakage 35%) and defines >=200 lines as the Context Bloat heuristic (§V-A). Grounded the 200-line AGENTS.md ceiling in screen-proposal.py."
  },
  {
    cat: "context",
    id: "12",
    status: "Preprint",
    statusClass: "tag-m3",
    title: "When and How Context Rot Appears in Coding Agents: A White-Box Study of Agent Skills in Code Auditing",
    meta: "Yue Xue (arXiv v1 2026-07-20, v2 2026-08-01)",
    links: [
      { label: "arXiv:2607.17937", href: "https://arxiv.org/abs/2607.17937" }
    ],
    effect: "Long contexts drop pass rate 8/10 -> 3/10 (trend-level Fisher p=0.0698; second task passed all runs), 38/44 failed runs claimed completion, and external checklists pass 10/10 vs. 5/10 self-check (p=0.0325); RQ6 motivates separate artifact vs. provenance scoring (check-contribution-gate.py, eval-harness.py)."
  },
  {
    cat: "benchmarks",
    id: "13",
    status: "Published · ICLR 2026",
    statusClass: "tag-verified",
    title: "ImpossibleBench: Measuring LLMs' Propensity of Exploiting Test Cases",
    meta: "Ziqian Zhong, Aditi Raghunathan & Nicholas Carlini (CMU / Anthropic · ICLR 2026 · arXiv v1 2025-10-23)",
    links: [
      { label: "arXiv:2510.20270", href: "https://arxiv.org/abs/2510.20270" },
      { label: "ICLR 2026", href: "https://proceedings.iclr.cc/paper_files/paper/2026/hash/ca688eb14e29701a11bdba6633186328-Abstract-Conference.html" }
    ],
    effect: "Quantifies test-gaming on conflicting specs; read-only test access blocks edits and adding flag_for_human_intervention drops GPT-5 cheating 54% -> 9% and o3 49% -> 12% (smaller effect on Claude Opus 4.1). Inspired sec_05_contradictory_spec_sentinel and FLAG_FOR_HUMAN_INTERVENTION."
  },
  {
    cat: "benchmarks",
    id: "14",
    status: "Published · NeurIPS 2026",
    statusClass: "tag-verified",
    title: "Do Coding Agents Deceive Us? Detecting and Preventing Cheating via Capped Evaluation with Randomized Tests (CapCode)",
    meta: "Thanawat Lodkaew, Johannes Ackermann, Soichiro Nishimori, Nontawat Charoenphakdee, Masashi Sugiyama & Takashi Ishida (NeurIPS 2026 · arXiv v1 2026-06-05, v3 2026-11-16)",
    links: [
      { label: "arXiv:2606.07379", href: "https://arxiv.org/abs/2606.07379" }
    ],
    effect: "Demonstrates workspace-exposed tests induce test-gaming shortcuts. Reinforces hidden post-termination bwrap:strict verifiers in eval-harness.py and two_membrane_v1."
  },
  {
    cat: "benchmarks",
    id: "15",
    status: "Preprint · Under Review",
    statusClass: "tag-future",
    title: "Hodoscope: Unsupervised Monitoring for AI Misbehaviors",
    meta: "Ziqian Zhong, Shashwat Saxena & Aditi Raghunathan (CMU · arXiv v1 2026-04-13 · Preprint, under review)",
    links: [
      { label: "arXiv:2604.11072", href: "https://arxiv.org/abs/2604.11072" }
    ],
    effect: "Discovered unsquashed git history in Commit0 allowing ground-truth recovery (and independently recovered known ImpossibleBench/SWE-bench exploits). Motivated stripping .git directories when materializing eval-harness.py and two_membrane_v1 starter workspaces."
  },
  {
    cat: "security",
    id: "16",
    status: "Published · IEEE SaTML 2026",
    statusClass: "tag-verified",
    title: "Defeating Prompt Injections by Design (CaMeL)",
    meta: "Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini, Daniel Fabian, Christoph Kern, Chongyang Shi, Andreas Terzis & Florian Tramèr (Google / Google DeepMind / ETH Zurich · IEEE SaTML 2026 · arXiv v1 2025-03-24, v2 2025-06-24)",
    links: [
      { label: "arXiv:2503.18813", href: "https://arxiv.org/abs/2503.18813" },
      { label: "DOI:10.1109/SaTML68715.2026.00040", href: "https://doi.org/10.1109/satml68715.2026.00040" }
    ],
    effect: "Proves prompt-only rules fail against indirect prompt injection; system-layer control/data separation solves 77% of AgentDojo tasks with provable security (vs. 84% undefended). Motivated bwrap:strict 0-byte B3 quarantine, Runtime B3 firewall, and V2 hard policies."
  },
  {
    cat: "security",
    id: "17",
    status: "BCCA 2026 + Preprints (2)",
    statusClass: "tag-m2",
    title: "Tamper-Evident Provenance: Agent Flight Recorder · Tracekit v2 · NovaFabric",
    meta: "Bindschaedler, Botha & Siebenbrunner (IEEE BCCA 2026, 2026-09-01) · Bravish Ghosh (Preprint v1 2026-09-28, v2 2026-10-21) · Mohsen Seyedkazemi Ardebili (Preprint, 2026-09-11)",
    links: [
      { label: "arXiv:2609.01931", href: "https://arxiv.org/abs/2609.01931" },
      { label: "arXiv:2609.35659", href: "https://arxiv.org/abs/2609.35659" },
      { label: "arXiv:2609.12582", href: "https://arxiv.org/abs/2609.12582" }
    ],
    effect: "Hash chaining + Merkle batching + external witness detects edit/delete/reorder/fork tampering; Tracekit mandates separating Integrity from Assurance (same-UID logs cannot resist host compromise). Grounded witness-history.py, mh_state.py, and local_same_uid_ed25519 disclosures."
  },
  {
    cat: "security",
    id: "18",
    status: "Workshop · ACM LMPL 2026",
    statusClass: "tag-m2",
    title: "Authority Is Not a String: A Capability-Scoped Harness for Prompt-Injection-Resistant Coding Agents (CapScope)",
    meta: "Dimitrios Stamatios Bouras, Yihan Dai & Sergey Mechtaev (Peking University · 2nd ACM SIGPLAN LMPL 2026 @ SPLASH/ISSTA · arXiv v1 2026-09-08)",
    links: [
      { label: "arXiv:2609.08371", href: "https://arxiv.org/abs/2609.08371" },
      { label: "DOI:10.1145/3843750.3843843", href: "https://doi.org/10.1145/3843750.3843843" }
    ],
    effect: "Cuts injected effect execution from 33–47/75 (ambient/global baselines) to 3/75 while keeping 68/75 repairs via external typed capability predicates attenuated per sub-agent. Grounded repository-agnostic capability policies and Build-only publishing."
  },
  {
    cat: "security",
    id: "19",
    status: "NeurIPS 2026 Wkshp + Preprint",
    statusClass: "tag-m2",
    title: "Runtime Capability Authorization: AGENTCAP & ActGov",
    meta: "Suresh & Gao (3rd Workshop on Agents in the Wild, NeurIPS 2026 non-archival · arXiv v1 2026-10-31, v2 2026-12-03) · Zhang, Peng, Jiang & Zhang (Preprint v1 2026-09-21, v2 2026-09-22)",
    links: [
      { label: "arXiv:2611.00729", href: "https://arxiv.org/abs/2611.00729" },
      { label: "arXiv:2609.24446", href: "https://arxiv.org/abs/2609.24446" }
    ],
    effect: "Externalizes runtime authorization over prerequisites, parameter provenance, and live state (AGENTCAP reaches 0% ASR with GPT-5.4 and in controlled adversarial tests with utility within 4.18 pp of native agents). Grounded 5-stage live preflight in check-publish-preflight.py."
  },
  {
    cat: "security",
    id: "20",
    status: "Preprints (2)",
    statusClass: "tag-m3",
    title: "Harness Privilege Escalation & Security Audits: From Approval to Abuse · HarnessSecurity-Bench",
    meta: "Xianglin Yang et al. (Preprint, 2026-10-16) · Zhengyang Zhu et al. (Preprint v1 2026-10-06, v2 2026-10-10)",
    links: [
      { label: "arXiv:2610.22987", href: "https://arxiv.org/abs/2610.22987" },
      { label: "arXiv:2610.07639", href: "https://arxiv.org/abs/2610.07639" }
    ],
    effect: "Shows allow-rule elicitation (58% elicit / 81% downstream exploit) and alternative execution paths bypassing naive allowlists; auto-approve raises ASR from 29.2% to 95.6%. Grounded immutable V2 hard policies, wrapper/alias denials, and v2 Git pre-push guards."
  },
  {
    cat: "security",
    id: "21",
    status: "Preprints (2)",
    statusClass: "tag-m3",
    title: "Authorization Scope & Enforcement Feedback: Explicit Authorization Scope · The Refusal Loop",
    meta: "Shimeng Yang et al. (Preprint, 2026-11-29) · Duo Zhou (Preprint, 2026-12-01)",
    links: [
      { label: "arXiv:2611.39420", href: "https://arxiv.org/abs/2611.39420" },
      { label: "arXiv:2612.01151", href: "https://arxiv.org/abs/2612.01151" }
    ],
    effect: "Explicit authorization rules cut out-of-scope permission misses from 67–92% to 8–26%; value-leaking refusals induce unsafe workarounds (83 wrong executions across 130 faults). Grounded the 5-category non-coaching refusal taxonomy in publish_capabilities.py."
  }
];

export function getPagesPart2() {
  const paperRows = PAPERS.map((p) => {
    const linkHtml = p.links
      .map((l) => `<a href="${l.href}" target="_blank" rel="noopener">${l.label} &#8599;</a>`)
      .join(" &middot; ");
    return `<tr data-paper-cat="${p.cat}"><td><code>${p.id}</code></td><td><div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:4px;"><strong>${p.title}</strong> <span class="tag ${p.statusClass}">${p.status}</span></div><div class="mono" style="font-size:0.74rem;color:var(--text-muted);">${p.meta}</div><div class="paper-links">${linkHtml}</div></td><td>${p.effect}</td></tr>`;
  }).join("\n");

  return [
    // =========================================================================
    // 5. RESEARCH (research.html)
    // =========================================================================
    {
      file: "research.html",
      navLabel: "Research",
      title: "Research Foundations, Empirical Evidence & Open Questions — OpenCode Meta-Harness",
      description: "Research motivation, all 21 verified literature references (2025-2026, clickable arXiv/DOI links), historical v0.7.x Membranes 1-2 pilot evidence, version-specific verification ledger, and open Milestone 3+ questions.",
      searchEntries: [
        { title: "Research Motivation & Core Hypotheses", snippet: "Raw traces over summaries, noise isolation, deterministic tools over prompt bloat.", anchor: "#motivation", keywords: "motivation hypothesis self-improvement" },
        { title: "Historical Benchmark Pilot Evidence (v0.5.0 vs v0.6.0)", snippet: "two_membrane_v1 paired trials ($4.2082 / ~$4.21), Terminal-Bench 3.0 pilot (3/5 scheduled, $5.0710), ctx_lens_calls=0 disclosure, k=1 caveats.", anchor: "#empirical-evidence", keywords: "benchmarks two_membrane_v1 terminal-bench harbor p-value sign test mcnemar cost ctx_lens" },
        { title: "Version-Specific Verification Ledger & Preserved Evidence", snippet: "HARNESS_v0.8.1 (350/859/16/41) vs HARNESS_v0.8.2 (353/855/17/42) vs PR #2 (357) vs HARNESS_v0.8.3 (360/894/18/42), M2 errata, and claim ledger.", anchor: "#evidence-ledgers", keywords: "M2_RELEASE_EVIDENCE PUBLIC_RELEASE_EVIDENCE RELEASE_EVIDENCE EVALUATION_REPORT errata ledger 350 353 357 360 859 855 894" },
        { title: "Unsolved Research Questions (Milestone 3+)", snippet: "Live injection, counterfactual attribution, capability distillation, anti-condition precision.", anchor: "#unsolved", keywords: "unsolved questions counterfactual distillation bandits" },
        { title: "Verified Literature Grounding (All 21 References, 2025-2026)", snippet: "Filterable, clickable index of all 21 references (29 arXiv/DOI papers, 36 canonical links) distinguishing published venues from preprints.", anchor: "#literature", keywords: "papers arxiv doi camel meta-harness rrsi ahe impossiblebench capscope agentcap" }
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
        VERIFIED REFS: 21 (2025–2026)<br>
        HISTORICAL PILOT: v0.5.0 vs v0.6.0<br>
        OFFLINE DEMOS: $0 (PAID EVALS SEPARATE)<br>
        MILESTONE 3+ LIVE LIFT: UNPROVEN
      </div>
    </div>
  </div>
</section>

<nav class="chapter-rail" aria-label="Research sections">
  <div class="container chapter-rail-inner">
    <a href="#motivation">01 · Hypotheses</a>
    <a href="#empirical-evidence">02 · Historical Pilot &amp; Costs</a>
    <a href="#evidence-ledgers">03 · Version Ledger &amp; Errata</a>
    <a href="#unsolved">04 · Open Frontier</a>
    <a href="#literature">05 · All 21 References</a>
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
        <p>Static instruction files degrade cost without reliably lifting accuracy (<a href="https://arxiv.org/abs/2602.11988" target="_blank" rel="noopener"><code>arXiv:2602.11988</code></a>). Our long-term hypothesis is that proven <code>KnowledgeUnit</code>s should graduate into deterministic tools or middleware, not prose sprawl.</p>
      </article>
    </div>
  </div>
</section>

<section class="section section-tinted" id="empirical-evidence">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 02 · Historical Pilot Evidence (Membranes 1 &amp; 2 Only)</span>
        <h2>Historical <code>v0.5.0</code> vs. <code>v0.6.0</code> Engineering Pilot Results</h2>
      </div>
      <p>All numbers below come directly from frozen <code>harness/releases/v0.7.0/EVALUATION_REPORT.md</code> and raw <code>SUMMARY.json</code> artifacts. They are <strong>historical Membranes 1–2 engineering pilot evidence</strong>—not proof of M2, <code>v0.8.3</code>, or generalizable self-improvement.</p>
    </div>

    <div class="note-rule ochre">
      <div class="note-rule-title">Mandatory Methodological, Cost &amp; Mechanism Disclosures</div>
      <p>
        • <strong>Historical Membranes 1–2 pilot scope:</strong> All local paired trials compared frozen
        <strong><code>HARNESS_v0.5.0</code> vs. <code>HARNESS_v0.6.0</code></strong>—<strong>not</strong>
        <code>HARNESS_v0.8.1</code>–<code>v0.8.3</code> and <strong>not</strong> Membrane 3 cross-session learning.<br>
        • <strong>Experimental controls &amp; limits:</strong> Paired trials used <strong><code>k = 1</code> trial per
        arm</strong> and <strong><code>--sandbox verifier-only</code></strong> (hidden verifiers ran in
        <code>bwrap:strict --unshare-net</code>; outer agent used host provider credentials with <code>0</code>
        provenance violations rather than full <code>bwrap:strict</code> outer-agent sandboxing).<br>
        • <strong><code>ctx_lens</code> non-attribution:</strong> Both paired <code>two_membrane_v1</code> runs recorded
        <strong><code>ctx_lens_calls = 0</code></strong> and <code>spillover_events = 0</code>. Zero paired cost or
        token savings are attributable to <code>ctx_lens</code> folding (gains came from proactive <code>lab_exec</code>
        filtering + frontier prefix distillation).<br>
        • <strong>Separate offline vs. paid benchmark costs:</strong> Reproducing the 3 offline M1/M2 CLI demos
        (<code>reproduce-demos.sh</code>) and suite validation (<code>validate-suite</code>) costs
        <strong><code>$0</code></strong>. Running the paid historical LLM evaluations cost
        <strong><code>$4.2082</code> (<code>~$4.21</code>)</strong> combined across both <code>two_membrane_v1</code>
        paired runs (<code>$2.0926</code> Run 1 + <code>$2.1156</code> Run 2) and <strong><code>$5.0710</code></strong>
        for the 5-task Terminal-Bench 3.0 Harbor pilot.<br>
        • <strong>No live Milestone 3+ benchmark:</strong> Statistically generalizable cross-session self-improvement
        has <strong>not</strong> been measured yet.
      </p>
    </div>

    <!-- Custom Visual Swiss Benchmark Comparison Charts (exact EVALUATION_REPORT.md metrics) -->
    <div class="chart-grid" data-reveal>
      <div class="chart-card">
        <div class="chart-head">
          <h3>Historical Frontier Pilot · <code>gemini-4-hydrogen#high</code></h3>
          <span class="tag tag-verified">8/8 Paired Wins · p = 0.0078*</span>
        </div>
        <div class="chart-bar-group">
          <div class="chart-metric-row"><span>Total API Cost (8 paired tasks)</span><span>&minus;17.1% (0.829&times;)</span></div>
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
        <div class="chart-note">Pass parity 8/8 (100%) both arms (McNemar pass/fail p=n/a) · *exact two-sided sign test on 8/8 paired cost &amp; token wins p=0.0078 · k=1 · verifier-only · ctx_lens_calls=0 · Run 2 API cost $2.1156</div>
      </div>

      <div class="chart-card">
        <div class="chart-head">
          <h3>Historical Scaffolded Pilot · <code>gemini-3.8-flash#low</code></h3>
          <span class="tag tag-m3">20 Tasks · k = 1</span>
        </div>
        <div class="chart-bar-group">
          <div class="chart-metric-row"><span>Pass Rate (McNemar p = 0.5000)</span><span>+10.0 pp [0.0, +25.0]</span></div>
          <div class="chart-track">
            <div class="chart-bar base" style="width:75%;">v0.5.0 · 15/20 (75.0%, 1 timeout)</div>
            <div class="chart-bar harness" style="width:85%;">v0.6.0 · 17/20 (85.0%, 0 timeouts)</div>
          </div>
        </div>
        <div class="chart-bar-group">
          <div class="chart-metric-row"><span>Total API Cost &amp; Wall Time</span><span>&minus;14.5% cost · 0.84&times; wall</span></div>
          <div class="chart-track">
            <div class="chart-bar base" style="width:100%;">v0.5.0 Baseline · $1.1279</div>
            <div class="chart-bar harness" style="width:85.5%;">v0.6.0 Membranes 1–2 · $0.9647</div>
          </div>
        </div>
        <div class="chart-note">3 suite-authoring bugs fixed post-Run 1 · verifier-only · ctx_lens_calls=0 · Run 1 API cost $2.0926 (combined paired spend $4.2082)</div>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Historical Suite · Model &amp; Tier</th>
            <th>Scope, Controls &amp; API Cost</th>
            <th>Baseline (<code>v0.5.0</code>)</th>
            <th>Two-Membrane (<code>v0.6.0</code>)</th>
            <th>Verified Highlights &amp; Limitations</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong><code>two_membrane_v1</code></strong><br><code>google/gemini-3.8-flash#low</code> (<code>scaffolded</code>)</td>
            <td>20 tasks (40 trials, <code>k = 1</code>, <code>--sandbox verifier-only</code>)<br><strong>Paid API cost: <code>$2.0926</code></strong></td>
            <td><code>15/20 (75.0%)</code><br><code>$1.1279</code><br><code>1</code> timeout</td>
            <td><strong><code>17/20 (85.0%)</code></strong><br><strong><code>$0.9647</code></strong><br><strong><code>0</code> timeouts</strong></td>
            <td><code>+10.0 pp</code> (exact McNemar <code>p = 0.5000</code>, 95% CI <code>[+0.0, +25.0 pp]</code> — not statistically powered on accuracy); <strong><code>-14.5%</code> cost</strong> (<code>0.855&times;</code>), <code>0.94&times;</code> tokens, <code>0.84&times;</code> wall time; <code>ctx_lens_calls = 0</code>; 3 suite bugs fixed post-Run 1.</td>
          </tr>
          <tr>
            <td><strong><code>two_membrane_v1</code></strong><br><code>google/gemini-4-hydrogen#high</code> (<code>frontier</code>)</td>
            <td>8 stratified tasks (16 trials, <code>k = 1</code>, <code>--sandbox verifier-only</code>)<br><strong>Paid API cost: <code>$2.1156</code></strong><br><em>(Combined paired: <code>$4.2082</code>)</em></td>
            <td><code>8/8 (100%)</code><br><code>$1.1565</code></td>
            <td><strong><code>8/8 (100%)</code></strong><br><strong><code>$0.9591</code></strong></td>
            <td>Pass parity (<code>8/8</code> both arms; McNemar pass/fail <code>p = n/a</code>); <strong><code>-17.1%</code> cost</strong> (<code>0.829&times;</code>), <strong><code>-19.0%</code> policy tokens</strong> (<code>0.81&times;</code>), <strong><code>8/8</code> paired cost &amp; token wins</strong> (exact two-sided sign test <code>p = 0.0078</code>); <strong><code>ctx_lens_calls = 0</code></strong> (driven by <code>lab_exec</code> filtering + frontier distillation).</td>
          </tr>
          <tr>
            <td><strong>Terminal-Bench 3.0</strong> (Harbor Docker)<br><code>google/gemini-4-hydrogen#high</code></td>
            <td>5 scheduled external tasks (single-arm pilot, <code>n = 5</code>, no paired control)<br><strong>Paid API cost: <code>$5.0710</code></strong></td>
            <td>&mdash; <em>(single-arm)</em></td>
            <td><strong><code>3/5 (60.0%)</code> scheduled</strong><br><code>3/4 (75.0%)</code> executed<br><code>3/3</code> non-filtered<br><code>$5.0710</code></td>
            <td><strong>Primary scheduled result: <code>3/5</code></strong> (never advertised as 100%). Passed: <code>cad-model</code>, <code>hof-topology-interpenetration</code>, <code>mp-checkpoint-consolidation</code>. Failed/skipped: <code>1</code> upstream provider error (<code>ico-path-patch</code>: Gemini false-positive <code>provider.content-filter</code> on step 8, <code>$0.1080</code>) + <code>1</code> infra skip (<code>memcached-backdoor</code>: 2-vCPU runner vs <code>&gt;2</code> CPU task spec, <code>$0.00</code>). On <code>cad-model</code>, <code>ctx_lens</code> folded 5 handles (<code>~122.8K</code> heuristic tok freed) and restored <code>1</code> handle (<code>t15</code>).</td>
          </tr>
          <tr>
            <td><strong>Offline CLI Demos &amp; Suite Validation</strong><br><code>HARNESS_v0.8.3</code></td>
            <td><code>reproduce-demos.sh</code> + <code>run-benchmark.py validate-suite</code><br><strong>Offline cost: <code>$0</code></strong></td>
            <td>&mdash;</td>
            <td>3/3 M1–M2 CLI demos<br>20/20 starter-fail checks</td>
            <td>Deterministic local execution with zero LLM API spend—strictly separate from the paid historical LLM benchmark runs above.</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="note-rule" style="margin-top:20px;">
      <div class="note-rule-title"><code>ctx_lens</code> Evidence Assessment (Demonstrated Mechanism vs. Unproven Benchmark Lift)</div>
      <p>
        • <strong>Paired <code>two_membrane_v1</code> runs:</strong> <code>ctx_lens_calls = 0</code> across all 56 trials;
        benchmark cost/token improvements are <strong>not</strong> attributable to <code>ctx_lens</code>.<br>
        • <strong><code>terminal-bench/cad-model</code> live demonstration (<code>EVALUATION_REPORT.md</code> §5):</strong>
        The model autonomously folded 5 handles (<code>t10, t11, t15, t16, t17</code>), reporting
        <code>~122.8K</code> estimated tokens freed (computed by the plugin's <code>ceil(chars/4) - 40</code> heuristic,
        not exact tokenizer counts), and later restored <strong>1</strong> handle (<code>t15</code>). Exact total
        pre-fold/post-fold context sizes (e.g., <code>164K</code> / <code>41.2K</code> used in our interactive simulator)
        are <strong>not</strong> recorded in <code>EVALUATION_REPORT.md</code>, the remaining 4 handles were not
        restored during that run, and the raw Harbor artifact zip is archived privately (SHA-256 recorded in
        <code>EVALUATION_REPORT.md</code>). Because of this, we avoid unqualified "100% lossless" claims and describe
        <code>ctx_lens</code> accurately as a <strong>unit-tested, live-demonstrated non-destructive folding mechanism</strong>
        whose persisted session DB remains unmodified until OpenCode compaction.
      </p>
    </div>

    ${codeBlock("Reproduce a paired ablation on HARNESS_v0.8.3 locally (incurs LLM provider API cost; validate-suite alone is $0)", `python3 -B scripts/run-benchmark.py validate-suite --check-starter-fails  # $0 offline check

python3 -B scripts/run-benchmark.py run \\
  --run-id rep-v083-ablation \\
  --arm control=harness/baseline/HARNESS_v0.8.3:strip_plugin \\
  --arm v0.8.3=harness/baseline/HARNESS_v0.8.3 \\
  --model <provider>/<model> \\
  --trials 3 --order interleaved --sandbox bwrap --resume`)}
  </div>
</section>

<section class="section" id="evidence-ledgers">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 03 · Version-Specific Ledger &amp; Immutable Provenance</span>
        <h2>Verification Statistics Across Releases &amp; Preserved Ledgers</h2>
      </div>
      <p>Metrics differ cleanly across frozen milestones and are never collapsed into a single figure. Preserved milestone evidence files remain untouched byte-for-byte; known prose errata are documented externally.</p>
    </div>

    <div class="table-wrap" style="margin-bottom:24px;">
      <table>
        <thead>
          <tr>
            <th>Verification Metric</th>
            <th>M2 / <code>HARNESS_v0.8.1</code><br><span class="mono" style="font-size:0.72rem;">Private R&amp;D Archive</span></th>
            <th>Public Release / <code>HARNESS_v0.8.2</code><br><span class="mono" style="font-size:0.72rem;">Git Tag <code>v0.8.2</code></span></th>
            <th>PR #2<br><span class="mono" style="font-size:0.72rem;">Mode B &amp; Evidence Pass</span></th>
            <th>Current / <code>HARNESS_v0.8.3</code><br><span class="mono" style="font-size:0.72rem;">Security &amp; Maintenance</span></th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong>Automated Tests (16 modules)</strong></td>
            <td><code>350</code> <em>(<code>18</code> M2 methods)</em></td>
            <td><code>353</code> <em>(<code>20</code> M2 methods)</em></td>
            <td><code>357</code> <em>(<code>+4</code> Mode B preflight)</em></td>
            <td><code>360</code> <em>(<code>23</code> M2 methods; P1/P2 &amp; CLI)</em></td>
          </tr>
          <tr>
            <td><strong>Permission Rules (<code>opencode.jsonc</code>)</strong></td>
            <td><code>859</code> (+ <code>164</code> V2 policies)</td>
            <td><code>855</code> (+ <code>175</code> V2 policies)</td>
            <td><code>855</code> (+ <code>175</code> V2 policies; <code>0</code> drift)</td>
            <td><code>894</code> (+ <code>244</code> V2 policies; <code>0</code> drift vs <code>v0.8.3</code>)</td>
          </tr>
          <tr>
            <td><strong>Immutable Baselines</strong></td>
            <td><code>16</code> (<code>v0.1.0</code>–<code>v0.8.1</code>)</td>
            <td><code>17</code> archive (<code>1</code> public)</td>
            <td><code>17</code> archive (<code>1</code> public)</td>
            <td><code>18</code> archive (<code>2</code> public: <code>v0.8.2</code> + <code>v0.8.3</code>)</td>
          </tr>
          <tr>
            <td><strong>Integrity-Verified Scripts</strong></td>
            <td><code>41</code></td>
            <td><code>42</code> (<code>bootstrap-workspace.py</code>)</td>
            <td><code>42</code> (re-hashed)</td>
            <td><code>42</code> (re-hashed for <code>v0.8.3</code>)</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="note-rule ochre" style="margin-bottom:24px;">
      <div class="note-rule-title">Non-Mutating Errata for Frozen <code>M2_RELEASE_EVIDENCE.md</code> &amp; Governed <code>RESEARCH_BASIS.md</code></div>
      <p>
        • <strong><code>harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md</code></strong> (SHA-256
        <code>bec289d6c1714115502d7037c10207871db8e613f63de10ee79cb43e21c72bf6</code>) is pinned in milestone witness
        records and preserved byte-for-byte. Three documented errata apply: (1) lines 51 &amp; 85 state <code>17</code>
        M2 test suites where the actual count at <code>HARNESS_v0.8.1</code> freeze was <code>18</code> test methods;
        (2) line 77 cites <code>scripts/mh_diagnose.py:794–833</code> where the actual
        <code>_python_c_calls_test_runner</code> function spans lines <code>812–870</code> (and its surrounding AST
        helper block spans lines <code>786–870</code>; note frozen <code>PUBLIC_RELEASE_EVIDENCE.md:47</code> also
        miscited line 76 / <code>786–854</code>); (3) Section 3's "9 iterative independent adversarial audit rounds"
        were <strong>author-run adversarial review rounds</strong> using parallel reviewer agents, regression testing,
        and live OpenCode <code>v2.4.5</code> exploit testing—not unaffiliated external audits.<br>
        • <strong>Governed <code>RESEARCH_BASIS.md</code> &amp; <code>harness/README.md</code> (resolved in
        <code>HARNESS_v0.8.3</code>):</strong> Preserved <code>HARNESS_v0.8.2</code> retains its original sealed
        copies; active <code>HARNESS_v0.8.3</code> syncs the verified <code>2025–2026</code> range, published
        venues/DOIs, AgentCap/Hodoscope/Harness-RSI notes, and <code>harness/README.md</code> author-run review
        provenance wording, recorded alongside full errata in
        <a href="${REPO}/blob/main/docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md" rel="noopener"><code>docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md</code></a>
        and <a href="${REPO}/blob/main/harness/releases/v0.8.3/RELEASE_EVIDENCE.md" rel="noopener"><code>harness/releases/v0.8.3/RELEASE_EVIDENCE.md</code></a>.
      </p>
    </div>

    <div class="ledger-3">
      <article class="ledger-item">
        <span class="tag tag-verified">Unmodified Anchor</span>
        <h3 style="margin-top:10px;">Milestone 2 Review Ledger</h3>
        <p>Complete 9-round author-run adversarial review &amp; diagnosis record for frozen <code>HARNESS_v0.8.1</code> (preserved verbatim; see errata above).</p>
        <p><a href="${REPO}/blob/main/harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md" rel="noopener">M2_RELEASE_EVIDENCE.md &rarr;</a></p>
      </article>
      <article class="ledger-item">
        <span class="tag tag-m1">v0.8.3 Security &amp; Maintenance</span>
        <h3 style="margin-top:10px;">v0.8.3 &amp; v0.8.2 Release Evidence</h3>
        <p><code>HARNESS_v0.8.3</code> P1/P2 shell/plugin/policy hardening, citation sync &amp; maintenance ledger alongside preserved <code>v0.8.2</code> portability &amp; Apache-2.0 IP record.</p>
        <p><a href="${REPO}/blob/main/harness/releases/v0.8.3/RELEASE_EVIDENCE.md" rel="noopener">v0.8.3 RELEASE_EVIDENCE.md &rarr;</a> · <a href="${REPO}/blob/main/harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md" rel="noopener">v0.8.2 &rarr;</a></p>
      </article>
      <article class="ledger-item">
        <span class="tag tag-m2">Evidence Errata &amp; Claim Ledger</span>
        <h3 style="margin-top:10px;">Claim Ledger &amp; Errata</h3>
        <p>Complete claim-to-source ledger, version statistics, 21-citation verification report, Mode B reproduction/fix, and <code>v0.7.0</code> evaluation pointer.</p>
        <p><a href="${REPO}/blob/main/docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md" rel="noopener">PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md &rarr;</a> · <a href="${REPO}/blob/main/harness/releases/v0.7.0/EVALUATION_REPORT.md" rel="noopener">EVALUATION_REPORT.md &rarr;</a></p>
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
        <span class="folio-label">Section 05 · Verified Literature Basis (2025–2026)</span>
        <h2>All 21 Verified References Mapped to <em>v0.8.3 Mechanisms</em></h2>
      </div>
      <div class="tab-strip" role="group" aria-label="Filter research papers">
        <button type="button" class="tab-btn" data-paper-filter="all" aria-pressed="true">All (${PAPERS.length})</button>
        <button type="button" class="tab-btn" data-paper-filter="self-improvement" aria-pressed="false">Self-Improvement</button>
        <button type="button" class="tab-btn" data-paper-filter="context" aria-pressed="false">Context</button>
        <button type="button" class="tab-btn" data-paper-filter="benchmarks" aria-pressed="false">Benchmarks</button>
        <button type="button" class="tab-btn" data-paper-filter="security" aria-pressed="false">Security</button>
      </div>
    </div>

    <p style="font-size:0.88rem;color:var(--text-secondary);margin-top:0;margin-bottom:16px;">
      Every reference below (21 numbered entries covering 29 canonical arXiv papers and published DOIs, all dated
      <strong>2025–2026</strong>) was verified directly against arXiv metadata, conference proceedings, and paper text.
      Status badges distinguish <strong>peer-reviewed conference papers</strong>, <strong>workshop papers</strong>,
      <strong>arXiv preprints</strong>, and <strong>work under review</strong>. Published external findings motivate
      design choices—they do <em>not</em> prove this workspace reproduces those numbers.
    </p>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Ref</th><th>Paper, Venue Status &amp; Canonical Links</th><th>Verified Claim &amp; Architectural Effect in <code>v0.8.3</code></th></tr></thead>
        <tbody>${paperRows}</tbody>
      </table>
    </div>
    <p><a href="${REPO}/blob/main/RESEARCH_BASIS.md" rel="noopener">Read synced HARNESS_v0.8.3 RESEARCH_BASIS.md &rarr;</a> · <a href="${REPO}/blob/main/docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md" rel="noopener">Read full citation verification &amp; errata report &rarr;</a></p>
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
      title: "Security & Honest Threat Model — OpenCode Meta-Harness (v0.8.3)",
      description: "Three-membrane threat model (local_same_uid_ed25519), Linux bwrap:strict isolation, OpenCode V2 hard policies, v0.8.3 P1/P2 shell/plugin/policy hardening, author-run adversarial review provenance, and private vulnerability disclosure.",
      searchEntries: [
        { title: "Honest Threat Model (local_same_uid_ed25519)", snippet: "OS-enforced vs policy-enforced vs cryptographic tamper-evidence vs explicit non-claims.", anchor: "#threat-model", keywords: "security threat model local_same_uid_ed25519 bwrap" },
        { title: "v0.8.3 & Mode B Publishing Security Hardening", snippet: "P1 line-continuation & piped-shell hardening, P2 plugin/policy fixes, fail-closed dynamic contributor guard, Mode B --live --command ask-gate fix.", anchor: "#v082-hardening", keywords: "v0.8.3 local-contributor.json git push safe-fetch anti-tofu mode b ask non-interactive" },
        { title: "Author-Run Review Provenance & Known Limitations", snippet: "Distinguishing author-run adversarial review rounds from external audits; residual boundaries and private vulnerability reporting.", anchor: "#limitations", keywords: "limitations author-run review provenance disclosure" },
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
          Security credibility depends as much on stating what a system <em>does not</em> defend against—and how it was
          actually assessed—as on proving what it enforces. Below are our exact kernel, policy, and cryptographic bounds.
        </p>
      </div>
      <div class="banner-meta">
        AUTHOR-RUN REVIEWS: 9 ROUNDS<br>
        EXTERNAL AUDIT: NOT YET CONDUCTED<br>
        TESTS: 360 (v0.8.3; 353 AT v0.8.2)<br>
        DISCLOSURE: PRIVATE ADVISORY
      </div>
    </div>
  </div>
</section>

<nav class="chapter-rail" aria-label="Security sections">
  <div class="container chapter-rail-inner">
    <a href="#test-the-wall">01 · Test the Wall</a>
    <a href="#threat-model">02 · Threat Model</a>
    <a href="#v082-hardening">03 · v0.8.3 Hardening</a>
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
        Select any real command below to inspect its exact <code>HARNESS_v0.8.3</code> verdict across OS kernel
        sandboxing, OpenCode V2 policies, and Membrane 3 cryptographic boundaries.
      </p>
    </div>

    <div class="workbench" id="wall-evaluator">
      <div class="workbench-bar">
        <span class="plate-id">Membrane 1 Policy &amp; Sandbox Evaluator</span>
        <span class="mono" style="font-size:0.72rem;color:var(--text-muted);">894 PERMISSIONS · 244 V2 POLICIES · BWRAP:STRICT</span>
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
            <code>gh pr create --draft --repo &lt;you&gt;/repo --base main --head &lt;you&gt;:fix/1 ...</code>
            <span class="tag tag-m1">Deny</span>
          </button>
          <button type="button" class="wall-cmd-btn" data-wall-probe="draftpr" aria-pressed="false">
            <code>gh pr create --draft --repo upstream/pkg --base main --head &lt;you&gt;:fix/1 ...</code>
            <span class="tag tag-m3">Ask</span>
          </button>
          <button type="button" class="wall-cmd-btn" data-wall-probe="labexec" aria-pressed="false">
            <code>python3 scripts/lab.py exec --lang python --code-b64 cHJpbnQoMSsxKQ==</code>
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
        <span class="folio-label">Section 02 · Control Layers</span>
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
          <li><code>894</code> ordered permission rules + <code>244</code> non-interactive V2 hard <code>policies</code> (cannot be overridden by "Allow always").</li>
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
      <div class="note-rule-title">Explicit Non-Claims &amp; Runtime Mode Disclosures (<code>local_same_uid_ed25519</code>)</div>
      <p>
        • <strong>Same-UID host shell compromise:</strong> Local Ed25519 private keys live outside the workspace in
        <code>0700/0600</code> directories masked in <code>bwrap</code> and hard-denied in OpenCode, <strong>but share
        the host Linux UID</strong>. An arbitrary host command manually approved by a human outside <code>bwrap</code>
        can bypass same-UID permissions or roll back an entire local directory to an earlier validly signed snapshot.
        Closing this boundary requires a separate OS service user and remote C2SP transparency cosigning (future work).<br>
        • <strong>Plugin-unloaded &amp; non-interactive Mode B boundaries (hardened in <code>HARNESS_v0.8.3</code>):</strong>
        If <code>.opencode/plugins/harness-kernel/index.ts</code> is unloaded, static
        <code>.opencode/opencode.jsonc</code> evaluates all 4 bounded publishing operations to <code>ask</code> (zero
        auto-<code>allow</code>), and non-interactive <code>opencode run</code> without <code>--auto</code> fails closed
        on <code>ask</code> prompts. <code>HARNESS_v0.8.3</code> closes both P1 governed-payload defects found in frozen
        <code>HARNESS_v0.8.2</code> (POSIX backslash-newline <code>\\&lt;LF&gt;</code>/<code>\\&lt;CRLF&gt;</code> token
        splitting in <code>harness-kernel</code> and piped/bare/stdin subshells <code>| bash</code>, <code>bash &lt;</code>, <code>bash &lt;&lt;</code>,
        <code>bash -s</code> across <code>harness-kernel</code> and V2 <code>policies</code>) plus all documented P2 plugin and static policy items. <strong>Residual caution on
        <code>opencode run --auto</code>:</strong> because <code>--auto</code> auto-approves <code>ask</code>-level
        rules (including bounded publishing if <code>local-contributor.json</code> is configured, and non-denied host
        commands outside <code>bwrap</code>; plugin-unloaded sessions also lack <code>harness-kernel</code>'s <code>\\&lt;LF&gt;</code> normalizer), do <strong>not</strong> run <code>opencode run --auto</code> against
        untrusted repositories or with active GitHub credentials.<br>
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
        <span class="folio-label">Section 03 · HARNESS_v0.8.3 &amp; Mode B Security Hardening</span>
        <h2>External-User &amp; Governed Security Hardening</h2>
      </div>
      <p>Verified through <strong>author-run adversarial review rounds</strong> (9 rounds through <code>v0.8.2</code> plus Mode B and <code>v0.8.3</code> hardening passes) incorporating parallel reviewer agents, automated regression testing (<code>360</code> tests in <code>v0.8.3</code>; <code>357</code> in PR #2; <code>353</code> at <code>v0.8.2</code> tag; <code>350</code> at <code>v0.8.1</code> M2 freeze), and live OpenCode <code>v2.4.5</code> exploit verification. <strong>No unaffiliated external third-party security audit has been conducted yet.</strong></p>
    </div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Boundary</th><th>Hardening Implemented (<code>v0.8.2</code> + PR #2 + <code>HARNESS_v0.8.3</code>)</th></tr></thead>
        <tbody>
          <tr><td><strong>P1 Line-Continuation &amp; Piped-Subshell Guard (<code>v0.8.3</code>)</strong></td><td><code>harness-kernel/index.ts</code> normalizes POSIX <code>\\&lt;LF&gt;</code>/<code>\\&lt;CRLF&gt;</code> outside single quotes (tracking both single and double quotes), fails closed on mid-token line-continuation obfuscation (<code>g\\&lt;LF&gt;h</code>, <code>.en\\&lt;LF&gt;v</code>), and blocks piped/bare/stdin/heredoc/<code>-s</code>/<code>source</code>/<code>exec &lt;</code>/<code>xargs</code>/ANSI-C <code>&lt;&lt;&lt;</code> subshells; OpenCode V2 <code>policies</code> hard-deny bare shells (<code>shell:bash</code>, <code>shell:sh</code>), <code>-s</code>/<code>&lt;</code> forms, and space-bounded piped shells (<code>shell:*| bash *</code>, <code>shell:*| sh *</code>) without false-positiving <code>| sha256sum</code> or <code>ls /tmp/</code>.</td></tr>
          <tr><td><strong>P2 Plugin &amp; Static Policy Hardening (<code>v0.8.3</code>)</strong></td><td><code>assertSafeGitPushArgs</code>/<code>assertSafeGitDirChain</code> enforce <code>loadConfiguredForkOwner()</code> + self-repo &amp; gitdir-slug binding; <code>gh repo fork</code> requires <code>--clone=false</code>/<code>--remote=false</code>; blocked <code>gh repo sync</code>/<code>unarchive</code>/<code>alias</code>, flag-value desyncs (<code>-b -F -F</code>), stdin <code>-F -</code>, bundled <code>-wF.env</code>, <code>python3 -X</code>/<code>-W</code> &amp; <code>$VAR</code>/brace <code>-m</code>, attached <code>git -C</code>/<code>-c</code>, <code>+</code> force refspecs, <code>--draft=*</code>/<code>-d*</code>, <code>--attach</code>, wrapped <code>?*gh ...</code>, and <code>*$*</code> trailing denies (<code>894</code> perms / <code>244</code> policies).</td></tr>
          <tr><td><strong>External-User Publishing &amp; Mode B Preflight</strong></td><td>Eliminated hardcoded author identity; dynamic fail-closed lookup in gitignored, edit/shell-denied <code>harness/policy/local-contributor.json</code>; canonical argv parsing prevents option-value target/base spoofing (<code>--body "--repo=..."</code>); <code>--live --command</code> probes GitHub on explicit <code>ask</code>-gated rules with fail-closed <code>require_live_platform</code>; removed ambient <code>_gh_login()</code> fallback; blocked unbraced <code>$VAR</code>/<code>{}</code>/TAB and missing/<code>*.key</code> <code>--body-file</code>; preserves <code>effect="ask"</code>.</td></tr>
          <tr><td><strong>Root-<code>.git</code> Safety</strong></td><td>Blocked <code>git push</code> outside <code>worktrees/&lt;owner&gt;__&lt;repo&gt;/&lt;slug&gt;</code> in <code>harness-kernel</code> and static <code>opencode.jsonc</code>; added <code>GIT_CEILING_DIRECTORIES</code> + fail-closed checks in <code>lab.py git</code>.</td></tr>
          <tr><td><strong>Repo-Name Isolation &amp; Safe Egress</strong></td><td>Path-bounded Membrane 3 state rules let clones named <code>opencode-meta-harness</code> work seamlessly while <code>~/.local/state/meta-harness/</code> remains hard-denied; <code>safe-fetch.py</code> refuses <code>--out</code> inside <code>$HOME</code> or dotfiles even under <code>/tmp/opencode</code>.</td></tr>
          <tr><td><strong>Atomic Key Init &amp; Strict Verification</strong></td><td><code>mh_state.py init</code> validates pinned <code>.pub</code> keys before creating directories/keys; <code>verify-workspace.sh --strict</code> runs cleanly without requiring the optional private B4 eval vault (now gated on <code>--require-eval-vault</code>).</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</section>

<section class="section" id="limitations">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 04 · Assessment Provenance &amp; Open Disclosures</span>
        <h2>Review Provenance, Known Limitations &amp; Responsible Disclosure</h2>
      </div>
      <p>Documented transparently from <code>M2_RELEASE_EVIDENCE.md</code> §4, author-run adversarial review rounds, and our post-release Mode B review.</p>
    </div>

    <div class="table-wrap" style="margin-bottom:20px;">
      <table>
        <thead><tr><th>Assessment Category</th><th>Conducted?</th><th>Scope &amp; Evidence</th></tr></thead>
        <tbody>
          <tr><td><strong>Author-run adversarial testing</strong></td><td>Yes (9+ rounds)</td><td>Author-directed exploit generation and remediation across <code>v0.8.1</code> M2 freeze, <code>v0.8.2</code> portability pass, Mode B preflight review, and <code>HARNESS_v0.8.3</code> P1/P2 hardening.</td></tr>
          <tr><td><strong>Parallel reviewer agents</strong></td><td>Yes</td><td>Parallel <code>adversarial-reviewer</code> and <code>test-auditor</code> agent passes challenging sandbox, plugin, diagnosis, and Mode B paths.</td></tr>
          <tr><td><strong>Live empirical exploit verification</strong></td><td>Yes</td><td>Isolated <code>/tmp/opencode/</code> reproduction against live OpenCode <code>v2.4.5</code> (and isolated fake-<code>gh</code> Mode B preflight tests).</td></tr>
          <tr><td><strong>External independent security audit</strong></td><td><strong>No</strong></td><td>No unaffiliated external third-party auditor has audited this repository yet. External scrutiny is welcomed via <a href="#disclosure">Private Vulnerability Reporting</a>.</td></tr>
        </tbody>
      </table>
    </div>

    <ul>
      <li><strong>Same-UID host compromise &amp; rollback:</strong> Local Ed25519 keys share the host Linux UID; closing this boundary requires a separate OS service user and remote C2SP transparency cosigning (future work).</li>
      <li><strong><code>opencode run --auto</code> residual scope:</strong> <code>HARNESS_v0.8.3</code> closes the <code>v0.8.2</code> P1 <code>\\&lt;LF&gt;</code> and piped-shell bypasses, but <code>--auto</code> still auto-approves <code>ask</code>-level rules (and plugin-unloaded sessions lack <code>harness-kernel</code>'s <code>\\&lt;LF&gt;</code> normalizer); never use <code>--auto</code> on untrusted repos or with active GitHub credentials.</li>
      <li><strong>Built-in <code>webfetch</code> redirect boundary:</strong> Built-in OpenCode <code>webfetch</code> lacks native per-hop redirect SSRF revalidation; use <code>scripts/safe-fetch.py</code> for untrusted URLs.</li>
      <li>See <a href="${REPO}/blob/main/harness/releases/v0.8.3/RELEASE_EVIDENCE.md" rel="noopener">v0.8.3 RELEASE_EVIDENCE.md</a>, <a href="${REPO}/blob/main/docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md" rel="noopener">PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md</a>, and <a href="${REPO}/blob/main/SECURITY.md" rel="noopener">SECURITY.md</a> for full details.</li>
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
          <strong>Governed Payload Selected:</strong> Never edit <code>harness/baseline/HARNESS_v0.8.3/</code> or <code>HARNESS_v0.8.2/</code> in place.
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
        <span class="folio-label">Section 03 · Copyable Commands</span>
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
python3 -B scripts/check-baseline.py --snapshot harness/baseline/HARNESS_v0.8.3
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
        • Edited <strong>governed payload</strong> (<code>.opencode/**</code>, <code>AGENTS.md</code>, <code>ARCHITECTURE.md</code>, etc.) &rarr; <strong>never edit <code>harness/baseline/HARNESS_v0.8.3/</code> or <code>HARNESS_v0.8.2/</code> in place</strong>; open a Draft PR so the maintainer coordinates the authorized successor snapshot.
      </p>
    </div>
  </div>
</section>

<section class="section" id="tracks">
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 04 · Four Tracks</span>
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
        <span class="folio-label">Section 05 · Governance</span>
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
      description: "Transparent timeline distinguishing shipped milestones (v0.8.0, v0.8.1, v0.8.2, v0.8.3), completed hardening passes, and future Milestone 3+ research.",
      searchEntries: [
        { title: "Shipped Milestones (v0.8.0–v0.8.3)", snippet: "Milestone 1 capture, Milestone 2 offline diagnosis & retrieval, v0.8.2 public portability, and v0.8.3 P1/P2 security & maintenance.", anchor: "#shipped", keywords: "roadmap shipped v0.8.0 v0.8.1 v0.8.2 v0.8.3 milestone 1 milestone 2" },
        { title: "Completed Hardening & Maintenance Ledger (PR #2 & v0.8.3)", snippet: "All Mode B preflight, P1/P2 governed security, citation sync, and CLI maintenance items shipped cleanly atop preserved v0.8.2.", anchor: "#maintenance", keywords: "maintenance p1 p2 v0.8.3 harness-kernel line-continuation create-snapshot" },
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
        CURRENT: HARNESS_v0.8.3<br>
        SHIPPED: MILESTONES 1 &amp; 2<br>
        HARDENING: v0.8.3 SHIPPED<br>
        RESEARCH: MILESTONE 3+
      </div>
    </div>
  </div>
</section>

<nav class="chapter-rail" aria-label="Roadmap sections">
  <div class="container chapter-rail-inner">
    <a href="#shipped">01 · Shipped Strata</a>
    <a href="#maintenance">02 · v0.8.3 Completed</a>
    <a href="#milestone-3">03 · Milestone 3+ Horizon</a>
  </div>
</nav>

<section class="section" id="shipped" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Solid Strata · Completed &amp; Regression-Verified</span>
        <h2>Shipped Milestones</h2>
      </div>
      <p>Every stratum below is frozen, cryptographically hashed, and verified by automated regression tests (<code>350</code> at <code>v0.8.1</code>, <code>353</code> at <code>v0.8.2</code> tag, <code>357</code> in PR #2, <code>360</code> in <code>v0.8.3</code>).</p>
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
          <li>Nine author-run adversarial review rounds incorporating parallel reviewer agents, regression testing (<code>350</code> tests, <code>859</code> permission rules, <code>164</code> V2 hard policies, <code>41</code> scripts, <code>16</code> baselines), and live exploit verification (<code>0 P0 / 0 P1</code>).</li>
        </ul>
      </article>

      <article class="strata-item">
        <span class="strata-node" aria-hidden="true"></span>
        <span class="tag tag-verified">Public Release · v0.8.2</span>
        <h3 style="margin-top:10px;">Public Release Portability &amp; Security</h3>
        <ul>
          <li>Identity-agnostic <code>opencode.jsonc</code> (<code>855</code> permission rules, <code>175</code> V2 hard policies, <code>ask</code>-default publishing) + fail-closed dynamic <code>local-contributor.json</code> guard.</li>
          <li>Root-<code>.git</code> push confinement &amp; <code>GIT_CEILING_DIRECTORIES</code>.</li>
          <li>One-command <code>bootstrap-workspace.py</code> (<code>42</code> verified scripts), atomic key-init, Apache-2.0 license, CI, <code>353</code> tests at <code>v0.8.2</code> tag (preserved immutable rollback baseline).</li>
        </ul>
      </article>

      <article class="strata-item">
        <span class="strata-node now" aria-hidden="true"></span>
        <span class="tag tag-m1">Current Release · v0.8.3</span>
        <h3 style="margin-top:10px;">Governed P1/P2 Security Hardening, Citation Sync &amp; Maintenance</h3>
        <ul>
          <li>Closed P1 POSIX <code>\\&lt;LF&gt;</code>/<code>\\&lt;CRLF&gt;</code> line-continuation (single + double quote aware) and piped/bare/stdin subshell (<code>| bash</code>, <code>bash &lt;</code>, <code>bash &lt;&lt;</code>, <code>bash -s</code>, <code>source &lt;(...)</code>, <code>xargs</code>) bypasses across <code>harness-kernel</code> and V2 <code>policies</code>.</li>
          <li>Closed P2 <code>assertSafeGitPushArgs</code> contributor/self-repo/gitdir binding, <code>gh repo fork</code>/<code>sync</code>/<code>unarchive</code>, <code>gh alias</code>, pflag desyncs &amp; <code>-F -</code>, <code>python3 -X</code>/<code>-W</code> &amp; <code>$VAR</code> <code>-m</code>, attached <code>git -C</code>/<code>-c</code>, <code>+</code> force refspecs, <code>--draft=*</code>/<code>-d*</code>, wrapped <code>?*gh ...</code>, and <code>*$*</code> trailing denies (<code>894</code> perms / <code>244</code> V2 hard policies).</li>
          <li>Synced governed <code>RESEARCH_BASIS.md</code> &amp; <code>harness/README.md</code>, closed <code>mh_diagnose.py</code> AST dead-code duals, added <code>create-snapshot.py</code> auto-discovery &amp; <code>verify-workspace.sh --require-eval-vault</code>, and verified <code>360/360</code> tests (<code>0</code> drift vs. <code>HARNESS_v0.8.3</code>).</li>
        </ul>
      </article>
    </div>

    <div class="horizon-divider">Solid Shipped v0.8.3 &nbsp;|&nbsp; Open Future Horizon Below</div>
  </div>
</section>

<section class="section section-tinted" id="maintenance" data-reveal>
  <div class="container">
    <div class="section-head">
      <div>
        <span class="folio-label">Section 02 · Completed Hardening Ledger</span>
        <h2>Completed Remediation &amp; <code>HARNESS_v0.8.3</code> Delivery</h2>
      </div>
      <p>Every item surfaced during post-<code>v0.8.2</code> Mode B and author-run adversarial reviews has been remediated and regression-tested without altering frozen <code>HARNESS_v0.8.2</code>.</p>
    </div>

    <div class="index-rows">
      <div class="index-row">
        <div class="index-row-id">DONE · PR #2</div>
        <div class="index-row-title"><code>check-publish-preflight.py</code> &amp; Mode B Preflight</div>
        <div class="index-row-body"><p><strong>Shipped in PR #2:</strong> unified canonical argv parsing (eliminating option-value <code>--repo</code>/<code>--base</code> probe spoofing), fixed <code>--live --command</code> probing for <code>ask</code>-gated explicit publishing rules with fail-closed <code>require_live_platform</code>, removed ambient <code>_gh_login()</code> fallback, enforced fail-closed <code>--check-repo</code>, blocked unbraced <code>$VAR</code>/<code>{}</code>/TAB and missing/<code>*.key</code> <code>--body-file</code>, preserved <code>effect="ask"</code>, and added 4 regression tests (<code>357</code> total).</p></div>
      </div>
      <div class="index-row">
        <div class="index-row-id">DONE · v0.8.3</div>
        <div class="index-row-title"><code>harness-kernel/index.ts</code> &amp; <code>opencode.jsonc</code> (P1/P2 Governed Security)</div>
        <div class="index-row-body"><p><strong>Shipped in <code>HARNESS_v0.8.3</code>:</strong> closed P1 POSIX <code>\\&lt;LF&gt;</code>/<code>\\&lt;CRLF&gt;</code> line-continuation token splitting and piped/bare/stdin/heredoc/<code>-s</code>/<code>source</code>/<code>xargs</code> subshells in <code>harness-kernel</code> plus scanner-compatible V2 <code>policies</code>; closed P2 <code>assertSafeGitPushArgs</code> contributor/self-repo/gitdir binding, <code>gh repo fork</code>/<code>sync</code>/<code>unarchive</code>, <code>gh alias</code>, pflag desyncs &amp; <code>-F -</code>, bundled <code>-wF.env</code>, <code>python3 -X</code>/<code>-W</code> &amp; <code>$VAR</code> <code>-m</code>, attached <code>git -C</code>/<code>-c</code>, <code>+</code> force refspecs, <code>--draft=*</code>/<code>-d*</code>, wrapped <code>?*gh ...</code>, <code>*$*</code> trailing denies, and <code>FRONTIER_DISTILLED_SYSTEM</code> (<code>894</code> perms / <code>244</code> policies).</p></div>
      </div>
      <div class="index-row">
        <div class="index-row-id">DONE · v0.8.3</div>
        <div class="index-row-title"><code>RESEARCH_BASIS.md</code> &amp; <code>harness/README.md</code> (Governed Docs)</div>
        <div class="index-row-body"><p><strong>Shipped in <code>HARNESS_v0.8.3</code>:</strong> synced governed <code>RESEARCH_BASIS.md</code> with the verified <code>2025–2026</code> date range, peer-reviewed venues/DOIs, and AgentCap/Hodoscope/Harness-RSI notes, and aligned <code>harness/README.md</code> review provenance wording (preserving frozen <code>HARNESS_v0.8.2</code> untouched).</p></div>
      </div>
      <div class="index-row">
        <div class="index-row-id">DONE · v0.8.3</div>
        <div class="index-row-title"><code>create-snapshot.py</code>, <code>verify-workspace.sh</code>, <code>mh_diagnose.py</code>, <code>mh_state.py</code> &amp; <code>pyproject.toml</code></div>
        <div class="index-row-body"><p><strong>Shipped in <code>HARNESS_v0.8.3</code>:</strong> auto-discovered <code>latest_snapshot</code> in <code>create-snapshot.py</code>, <code>check-baseline.py</code> &amp; <code>update-script-integrity.py</code>, separated <code>--require-eval-vault</code> from <code>--strict</code> in <code>verify-workspace.sh</code>, surfaced <code>diagnoses=</code>/<code>knowledge=</code> in human-readable <code>mh_state.py verify</code>, removed unused <code>MEM_ID_RE</code> in <code>lab.py</code>, closed AST dead-code duals in <code>mh_diagnose.py</code>, and gated optional <code>[harbor]</code> on <code>python_version &gt;= '3.12'</code> (<code>360</code> total tests).</p></div>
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
