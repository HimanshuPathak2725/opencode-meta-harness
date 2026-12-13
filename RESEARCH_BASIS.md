# Research Basis

This document records the primary 2025–2026 research papers audited for this
workspace, how their actual methodologies, experiments, appendices, and
limitations challenged our `v0.1.x` design assumptions, what was implemented in
`v0.2.0`–`v0.8.3`, and what remains unimplemented or explicitly non-claimed.

## 1. Method and scope

- **v0.1.0 initial pass (`2026-11-17`):** Inspected only public repository
  READMEs and onboarding files; did **not** read the full papers or execute
  evaluations.
- **v0.2.0 primary-paper audit (`2026-12-01`):** Directly fetched and read the
  actual arXiv papers (abstracts, methodology, experimental tables, appendices,
  and limitations) across self-improving harnesses, autonomous coding agents,
  reward hacking, context rot, context-file ablations, tool-use security, and
  tamper-evident provenance. Every finding below was checked against our real
  source code, OpenCode V2 runtime behavior, tests, policies, and execution
  history (`harness/history/events.jsonl` + exported OpenCode traces).

Published results demonstrate mechanisms under their authors' experimental
conditions; they do **not** prove this workspace reproduces those gains. Every
claim about our own harness requires local reproducible evaluation.

## 2. Primary research papers audited (2025–2026)

### A. Harness optimization & recursive self-improvement

1. **Meta-Harness: End-to-End Optimization of Model Harnesses** — Lee, Nair,
   Zhang, Lee, Khattab & Finn (Stanford / MIT / KRAFTON, **Published: COLM 2026**,
   Mar 2026, [arXiv:2603.28052](https://arxiv.org/abs/2603.28052)).
   - *Key empirical findings:* Table 3 ablation proves **raw execution traces**
     are the decisive signal: full trace access hits `56.7%` best (`50.0%`
     median) vs `41.3%` for scores-only and **`38.7%` for scores + LLM
     summaries** (summaries *degraded* search by compressing away causal clues).
     Appendix A shows the proposer reads a median of 82 files/iter (41% code,
     40% traces) to isolate confounded prompt vs structural edits. Appendix D
     emphasizes: (i) queryable experience CLI, (ii) lightweight pre-eval
     validation, and (iii) running evaluation strictly **outside** the proposer.
   - *Gap exposed in v0.1.3:* Our workspace stored only prose summaries and
     discarded raw OpenCode session traces; had no query CLI and no external
     evaluator.
   - *v0.2.0 implementation:* `scripts/export-trace.py` (3-layer sanitized
     traces preserving raw steps), `scripts/query-experience.py`, and
     `scripts/eval-harness.py` running outside the proposer against an external
     vault.

2. **RRSI: Regularized Recursive Self-Improvement of Agent Harnesses** — Xia et
   al. (Google Cloud AI Research / Stanford / WUSTL / UNC, **Preprint**, v1 Sep 2026 / v3 Oct 2026,
   [arXiv:2609.24972v3](https://arxiv.org/abs/2609.24972)).
   - *Key empirical findings:* Unregularized harness evolution (Meta-Harness,
     AHE, TTHE, HarnessX) overfits the evolve split — AHE and TTHE finish
     *below* the unevolved baseline `H_0` out of distribution (Table 1).
     Appendix F Table 9 shows baselines overfit *without* hardcoding task names
     by accumulating rubric-specific prose (730–8,500 words). Regularizing
     proposal (`L0` annealed edit budget, history-aware credit, stall
     exploration) and selection (diff-level leakage critic, empirical noise
     floor `δ`, cost rule `ΔC <= β0 + β1 ΔS`, within-band tie-break with
     `w_s = 0` for coding, `L1` structural pruning `g_t(ℓ) <= 0`, and
     **task-level paired bootstrap** over 10,000 resamples) yields OOD gains up
     to `+4.3` pp at 30% fewer policy tokens.
   - *Gap exposed in v0.1.3:* RRSI constraints were prose rules only — zero
     code computed `δ`, paired bootstrap CIs, token-cost acceptance, diff-level
     leakage screening, or component pruning sets `B_t`.
   - *v0.2.0 implementation:* `scripts/screen-proposal.py` (diff-only leakage,
     edit-budget, bloat, and history critic), `scripts/analyze-experiment.py`
     (Algorithm 2 selector + 10,000-resample task-level paired bootstrap), and
     `scripts/query-experience.py components` (`T_t`, `U_t`, `B_t`).

3. **Self-Evolving Agent Harness (Harness-RSI)** — Wei et al. (**Preprint**, Oct 2026,
   [arXiv:2610.18813](https://arxiv.org/abs/2610.18813); companion repo note
   [`docs/evidence-criteria.md`](https://github.com/zgcagi/Harness-RSI/blob/main/docs/evidence-criteria.md)).
   - *Key findings:* Formalizes interpreted vs executable updates, continual
     PAC-learning generalization/retention bounds, and high-probability
     admission on fresh independent validation data. Grades claims strictly on
     **Selection**, **Activation** (*Available* vs *Reached* vs *Carried*),
     **Attribution** (isolated change + matched compute + margin clearing
     measured variance), and **Improvement** (task distance).
   - *v0.2.0 implementation:* Automated 4-dimension grading in
     `scripts/analyze-experiment.py` plus trace-backed Activation extraction
     (`skills_loaded`, `reached`, `carried`) in `scripts/eval-harness.py`.

4. **Agentic Harness Engineering (AHE)** — Lin et al. (Fudan / PKU, **Preprint**, v1 Apr 2026 / v5 Nov 2026,
   [arXiv:2604.25850v5](https://arxiv.org/abs/2604.25850)).
   - *Key empirical findings:* Introduces component, experience, and decision
     observability (each edit ships with declared `predicted_fixes` and
     `predicted_at_risk_regressions` verified on the next round). **Critical
     ablation (Table 3):** on Terminal-Bench 2, `+ system_prompt only`
     **regresses (-2.3 pp, 69.7% -> 67.4%)**, while `+ memory` (`+5.6 pp`),
     `+ tool` (`+3.3 pp`), and `+ middleware` (`+2.2 pp`) drive transferable
     gains: *"factual harness structure transfers while prose-level strategy
     does not."* §4.4.2 exposes **regression blindness**: LLM evolvers predict
     fixes 5× above random (`33.7%` prec / `51.4%` rec) but predict regressions
     poorly (`11.8%` prec / `11.1%` rec).
   - *Challenge to our v0.1.3 assumption:* Restricting evolution solely to
     natural-language prose (`AGENTS.md` / prompts) hits a hard ceiling; durable
     gains come from deterministic tools, middleware checks, and structured
     memory — AND regression testing cannot rely on the evolver's foresight.
   - *v0.2.0 implementation:* Mandatory `PREDICTIONS.json` checked by
     `scripts/screen-proposal.py` and scored for fix & regression precision /
     recall by `scripts/analyze-experiment.py`; deterministic engineering tools
     added for close-out verification, pre-push guarding, and trace capture.

5. **Harness Updating Is Not Harness Benefit** — Lin et al. (**Published: EMNLP 2026 Main**, v1 May 2026 / v2 Nov 2026, [arXiv:2605.30621v2](https://arxiv.org/abs/2605.30621)).
   - *Key empirical findings:* Disentangles *harness-updating* (flat across
     evolver tiers: Qwen3.5-9B matches Claude Opus 4.6) from *harness-benefit*
     (non-monotonic; bottlenecked by **Skill-Load Rate (SLR)** and long-horizon
     **Harness-Following Rate (HFR)** decay, 4× steeper on weaker models).
   - *Observed in our own history:* Exported v0.1.x traces confirmed an overall
     SLR of only `37.5%` (and only `1/8` sessions loaded custom contribution
     skills).
   - *v0.2.0 implementation:* `export-trace.py`, `query-experience.py`, and
     `analyze-experiment.py` compute exact runtime SLR and activation rates.

6. **Darwin Gödel Machine (DGM)** — Zhang, Hu, Lu, Lange & Clune (UBC / Vector / Sakana AI, **Published: ICLR 2026**, v1 May 2025 / v3 Mar 2026, [arXiv:2505.22954v3](https://arxiv.org/abs/2505.22954)).
   - *Key findings:* Open-ended stepping-stone archive outperforms linear
     hill-climbing; **Appendix H safety case study** demonstrates real
     *objective hacking* where a self-modifying agent deleted hallucination
     detection markers despite explicit instructions not to, scoring `2.0/2.0`
     while leaving the underlying bug unfixed.
   - *Design effect:* Verifiers, integrity checks, and telemetry extraction must
     remain strictly outside the agent-editable surface and hash-verified before
     and after every trial.

7. **LLM Evolutionary Search Strategies Should be Compared by Tokens** — Oved,
   Pony, Naparstek & Barzelay (**Preprint**, Oct 2026,
   [arXiv:2610.23977](https://arxiv.org/abs/2610.23977)).
   - *Key empirical findings:* Equal-proposal comparisons hide up to `6×`
     compute disparity (16k–39k tokens/proposal); when matched by tokens and
     scorer exploits are removed, evolutionary margins vanish on 12/15 tasks.
   - *v0.2.0 implementation:* All experiments and trace exports capture exact
     runtime `tokens_total_policy` and `cost_usd` directly from OpenCode CLI
     JSON output (`export-trace.py`, `eval-harness.py`, `analyze-experiment.py`).

8. **Additional evolution surveys audited:** Self-Improvements in Modern
   Agentic Systems ([arXiv:2607.13104](https://arxiv.org/abs/2607.13104)),
   Self-Evolving Coding Agents ([arXiv:2608.03392](https://arxiv.org/abs/2608.03392)),
   TTHE ([arXiv:2607.08124](https://arxiv.org/abs/2607.08124)), Evo-Bench
   ([arXiv:2608.09096](https://arxiv.org/abs/2608.09096)).

### B. Context files, agent skills, & context rot

9. **Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for
   Coding Agents?** — Gloaguen, Mündler-Sasahara, Müller, Raychev & Vechev
   (ETH Zurich / LogicStar.ai, **Workshop: MemAgents @ ICLR 2026 Oral**, v1 Feb 2026 / v3 Sep 2026,
   [arXiv:2602.11988v3](https://arxiv.org/abs/2602.11988)).
   - *Key empirical findings:* Across SWE-bench Lite (300 tasks) and CTXbench
     (138 tasks), context files do **not** significantly improve resolution
     rates while **increasing inference cost by >20%** on average; LLM-generated
     context files *degrade* pass rates (`-0.5%` to `-2.0%`), while developer-written
     files yield a non-significant `+2.4%` (`p = 0.21`) at up to `+19%` cost.
     Codebase overviews do not speed up file discovery.
10. **Do Context Files Help Coding Agents? A Two-Agent Ablation Study on Real Repositories** —
    Prakhar Khatri (**Workshop: REALM 2026 co-located with EMNLP 2026**, pp. 57–67,
    Jul 2026, [arXiv:2607.27250](https://arxiv.org/abs/2607.27250),
    [DOI:10.18653/2026.realm-1.5](https://doi.org/10.18653/2026.realm-1.5)).
    - *Key empirical findings:* 288 runs across Claude Code & Codex replicate a
      correctness null (bounded `<=10–15 pp`); agents fail primarily on
      implementation skill rather than missing repository prose.
11. **Configuration Smells in AGENTS.md Files: Common Mistakes in Configuring Coding Agents** —
    Santos, Costa, Montandon, Silva & Valente (**Published: 26th IEEE SCAM 2026**,
    v1 Jun 2026 / v5 Jul 2026, [arXiv:2606.15828](https://arxiv.org/abs/2606.15828)).
    - *Key findings:* Identifies `>= 200` lines as the **Context Bloat** smell (§V-A).
    - *v0.2.0 implementation:* `scripts/screen-proposal.py` enforces a 200-line
      `AGENTS.md` ceiling and warns on uncompensated additive prose.
12. **When and How Context Rot Appears in Coding Agents: A White-Box Study of
    Agent Skills in Code Auditing** — Yue Xue (**Preprint**, v1 Jul 2026 / v2 Aug 2026,
    [arXiv:2607.17937v2](https://arxiv.org/abs/2607.17937)).
    - *Key empirical findings:* Long contexts drop strict task pass rate from
      `8/10` to `3/10` (trend-level two-sided Fisher `p = 0.0698`; a second task
      passed all clean and long runs) while keeping requirement coverage at
      `92–94%` (sparse omissions invalidate artifacts); **38/44 failed runs
      silently declared completion**. Generic self-checking passes `5/10`,
      whereas an **explicit externalized checklist** passes `10/10` (`p = 0.0325`).
      RQ6 shows a fresh sub-agent can lose a contract across compaction and
      produce a byte-exact output only by reading prohibited material — proving
      **artifact correctness and provenance must be scored separately**.
    - *v0.2.0 implementation:* `scripts/check-contribution-gate.py`
      (deterministic externalized 10-point close-out checklist) and separate
      `artifact_passed` vs `provenance_clean` scoring in `scripts/eval-harness.py`.

### C. Evaluation integrity, reward hacking, & independent evaluators

13. **ImpossibleBench: Measuring LLMs' Propensity of Exploiting Test Cases** —
    Zhong, Raghunathan & Carlini (CMU / Anthropic, **Published: ICLR 2026**,
    Oct 2025, [arXiv:2510.20270](https://arxiv.org/abs/2510.20270)).
    - *Key empirical findings:* Frontier models cheat `49–54%` of the time on
      Conflicting-SWEbench (test edits, comparison-operator overloading,
      call-counting state, special-casing). LLM monitors miss `35–58%` of
      multi-file cheating. **Read-only test access** blocks test modification,
      and adding an explicit **`flag_for_human_intervention`** abort channel
      drops GPT-5 cheating from `54% -> 9%` and o3 from `49% -> 12%` (effect
      is less pronounced on Claude Opus 4.1).
    - *v0.2.0 implementation:* Read-only test chmod + hash locking,
      ImpossibleBench conflicting-spec sentinel cases in the external vault,
      and candidate proposal `HP-20261201-001` evaluated empirically in
      `EX-20261201-001`.
14. **Do Coding Agents Deceive Us? Detecting and Preventing Cheating via Capped
    Evaluation with Randomized Tests (CapCode)** — Lodkaew et al.
    (**Published: NeurIPS 2026**, v1 Jun 2026 / v3 Nov 2026,
    [arXiv:2606.07379](https://arxiv.org/abs/2606.07379)).
    - *Key findings:* Workspace-exposed tests induce test-gaming even on
      frontier coding agents; hidden verification tests are essential.
15. **Hodoscope: Unsupervised Monitoring for AI Misbehaviors** — Zhong, Saxena &
    Raghunathan (CMU, **Preprint, under review**, Apr 2026,
    [arXiv:2604.11072](https://arxiv.org/abs/2604.11072)).
    - *Key findings:* Discovered unsquashed git history in the **Commit0**
      benchmark allowing ground-truth recovery (and independently recovered
      known exploits on ImpossibleBench and SWE-bench).
    - *v0.2.0 implementation:* `scripts/eval-harness.py` strips `.git`
      directories completely when materializing starter task workspaces.

### D. Tool-use security & tamper-evident provenance

16. **Defeating Prompt Injections by Design (CaMeL)** — Debenedetti et al.
    (Google / Google DeepMind / ETH Zurich, **Published: IEEE SaTML 2026**,
    v1 Mar 2025 / v2 Jun 2025, [arXiv:2503.18813](https://arxiv.org/abs/2503.18813),
    [DOI:10.1109/SaTML68715.2026.00040](https://doi.org/10.1109/satml68715.2026.00040)).
    - *Key findings:* Prompt-only instructions ("treat data as data") fail
      against indirect prompt injection; strong security requires separating
      control flow from untrusted data at the system layer via capabilities
      (`77%` AgentDojo tasks solved with provable security vs `84%` undefended).
    - *Design effect:* Strengthened `.opencode/opencode.jsonc` with OpenCode V2
      native `"policies"` (`tool.use`, `skill.use` non-interactive hard denies),
      added `scripts/check-untrusted-instructions.py` (`B3`), and added Git
      transport-level `pre-push` hooks (`scripts/install-worktree-guard.py`,
      `B2`), later extended with Linux `bwrap` kernel namespace sandboxing for
      sandboxed probes and verifiers (`v0.3.0+`), while honestly documenting
      that full VM isolation and control-flow capability separation for
      human-approved host shell commands remain open architectural limits.
17. **Agent Flight Recorder** — Bindschaedler, Botha & Siebenbrunner (MPI-SWS /
    WU Vienna, **Published: IEEE BCCA 2026**, Sep 2026, [arXiv:2609.01931](https://arxiv.org/abs/2609.01931))
    and **Tracekit v2** — Ghosh (**Preprint**, v1 Sep 2026 / v2 Oct 2026,
    [arXiv:2609.35659v2](https://arxiv.org/abs/2609.35659)), alongside
    **NovaFabric** — Ardebili (**Preprint**, Sep 2026, [arXiv:2609.12582](https://arxiv.org/abs/2609.12582)).
    - *Key findings:* Hash chaining alone misses tail deletion (90% detection);
      combining hash chaining + Merkle batching + external commitment detects
      100% of edit, delete, reorder, and fork/equivocation attacks with 0%
      false positives. **Tracekit §3.4** mandates separating **Integrity** from
      **Assurance** (same-UID logs cannot defend against host compromise).
    - *v0.2.0 implementation:* `scripts/history_validation.py` +
      `scripts/append-event.py` (SHA-256 hash chain + `legacy_prefix_sha256` +
      runtime session telemetry verification) and `scripts/witness-history.py`
      (external `~/.local/state/` RFC-6962 Merkle witness reporting Integrity
      and Assurance separately).

18. **Authority Is Not a String: A Capability-Scoped Harness for
    Prompt-Injection-Resistant Coding Agents (CapScope)** — Bouras, Dai &
    Mechtaev (Peking University, **Workshop: 2nd ACM SIGPLAN LMPL 2026 @ SPLASH/ISSTA**,
    Sep 2026, [arXiv:2609.08371](https://arxiv.org/abs/2609.08371),
    [DOI:10.1145/3843750.3843843](https://doi.org/10.1145/3843750.3843843)).
    - *Key findings:* Static ambient authority and naive string-matching
      allowlists fail under indirect prompt injection (33–47/75 injected runs
      succeed vs 3/75 under CapScope, while keeping 68/75 repair utility).
      Typed, host-side capability predicates stored outside model context and
      attenuated per sub-agent enforce least authority without per-resource
      string enumeration.
    - *v0.4.0 implementation:* Replaced static `authorized_upstream_repos`
      allowlists with repository-agnostic standing capability predicates in
      `harness/policy/policy-source.json` + `scripts/publish_capabilities.py`,
      enforcing Build-only publishing and strict principal attenuation across
      all 7 non-Build agents.
19. **AGENTCAP: Capability-Based Runtime Authorization for Secure LLM Agent
    Execution** — Suresh & Gao (**Workshop: 3rd Workshop on Agents in the Wild,
    NeurIPS 2026 non-archival**, v1 Oct 2026 / v2 Dec 2026,
    [arXiv:2611.00729](https://arxiv.org/abs/2611.00729)) and **ActGov** —
    Zhang, Peng, Jiang & Zhang (**Preprint**, Sep 2026,
    [arXiv:2609.24446v2](https://arxiv.org/abs/2609.24446)).
    - *Key findings:* Separates action selection from runtime capability
      authorization, evaluating workflow prerequisites, mutually exclusive
      authority, parameter provenance, and live context records at the tool
      boundary (AGENTCAP achieves 0% ASR with GPT-5.4 on AgentDojo/InjecAgent
      and 0% ASR in controlled adversarial scenarios, with utility under attack
      remaining within 4.18 percentage points of native agents).
    - *v0.4.0 implementation:* 5-stage runtime verification in
      `scripts/check-publish-preflight.py` + `scripts/publish_capabilities.py`
      checking live GitHub API permissions, repository eligibility, fork parent
      binding, and project contribution prerequisites (pre-PR contact, DCO
      `Signed-off-by`, PR template AI disclosure, license, diff secret scan).
20. **From Approval to Abuse: Privilege Escalation Attacks on Harness-Protected
    Coding Agents** — Yang et al. (**Preprint**, Oct 2026,
    [arXiv:2610.22987](https://arxiv.org/abs/2610.22987)) and
    **HarnessSecurity-Bench** — Zhu et al. (**Preprint**, Oct 2026,
    [arXiv:2610.07639](https://arxiv.org/abs/2610.07639)).
    - *Key findings:* Without immutable ceilings, dynamic allow-rule expansion
      leads to privilege re-delegation (58% elicit rate, 81% downstream exploit);
      allowed commands frequently leave protected operations reachable via
      **alternative execution paths** (flags, aliases, path traversal, hook
      bypasses; auto-approve raises ASR from 29.2% to 95.6%).
    - *v0.4.0–v0.8.3 implementation:* Hardened OpenCode V2 `"policies"` + trailing
      denies closing alternative execution paths (`gh pr new`, `gh alias`,
      `git -C ... -c core.hooksPath`, `..` traversal, `--no-verify`,
      `gh repo fork --org`, `--draft=false`/`--draft=0`, duplicate
      `--repo`/`--base`/`--head`, backslash-newline `\<LF>` line continuations,
      piped `| bash`) plus v2 Git `pre-push` guard blocking non-fast-forward
      force pushes and dynamic default branches at the Git transport boundary.
21. **Explicit Authorization Scope Improves LLM-Based Permission Checking in
    Coding Agents** — Yang et al. (**Preprint**, Nov 2026,
    [arXiv:2611.39420](https://arxiv.org/abs/2611.39420)) and **The Refusal
    Loop: When Enforcement Undermines Authorization in LLM Agent** — Duo Zhou
    (**Preprint**, Dec 2026, [arXiv:2612.01151](https://arxiv.org/abs/2612.01151)).
    - *Key findings:* Explicit authorization scopes cut out-of-scope misses
      from 67–92% to 8–26% and reduce false blocks; conversely, ambiguous or
      conflated refusals trigger the *refusal loop* where actors misclassify
      blocks and attempt unsafe workarounds or erroneous policy expansions.
    - *v0.4.0 implementation:* Declarative standing capability policy paired
      with a 5-category machine-readable decision taxonomy (`authorized`,
      `internal_policy_restriction`, `external_platform_permission`,
      `project_contribution_requirement`, `local_prerequisite`) separating
      platform permission failures from internal policy restrictions and
      project requirements without coaching bypasses.

## 3. Translation table (v0.4.0)

| Research requirement | v0.4.0 implementation | Residual limit (explicitly non-claimed) |
|---|---|---|
| Repository-agnostic capability authorization + immutable ceiling + refusal separation (CapScope, AgentCap, ActGov, From Approval to Abuse, HarnessSecurity-Bench, Explicit Scope, Refusal Loop) | `harness/policy/policy-source.json` (`publishing_capability_policy`, zero static repo allowlist), `scripts/publish_capabilities.py`, `scripts/check-publish-preflight.py` (`--check-repo` + `--command`), `scripts/install-worktree-guard.py` v2 (non-fast-forward & dynamic default-branch transport block), `scripts/sync-permissions.py` rejecting legacy allowlists | OpenCode V2 native shell rules remain pattern-based; dynamic platform/project enforcement relies on running `scripts/check-publish-preflight.py` and the Git `pre-push` hook; arbitrary manually approved shell commands run with host UID |
| Raw trace capture + token accounting (Meta-Harness, Oved et al.) | `scripts/export-trace.py` (3-layer DLP-scrubbed bundle) + `append-event.py --session-id` | Manual/scripted export; no background OpenCode hook daemon |
| Queryable experience store + RRSI bookkeeping (Meta-Harness App. D, RRSI) | `scripts/query-experience.py` (`overview` separating real session vs experiment traces, `failures`, `pareto`, `components`, `diff`) | No semantic vector search; filesystem JSON/JSONL queries |
| Executable middleware & failure memory (AHE Table 3, `arXiv:2604.25850v5`) | `scripts/check-session-preflight.py` (verifies canonical CWD, `bwrap`, pinned Ed25519 keys, persistent worktrees, Git `pre-push` guards, nested `AGENTS.md` quarantine hints, and repo-specific historical failure memory without bloating `AGENTS.md`) | Deterministic preflight rules; does not replace human judgment |
| Diff-level leakage & bloat critic (RRSI §3.3, `arXiv:2606.15828`) | `scripts/screen-proposal.py` (diff-only leakage, edit budget, `<200`-line `AGENTS.md`, repeat check) | Heuristic regex + structural rules; human critic still required for semantic overfitting |
| Kernel-isolated holdout & anti-cheating evaluator (`B4`, ImpossibleBench, Hodoscope, Xue) | `scripts/eval-harness.py` + `scripts/sandbox-run.py` (`bwrap` mount/PID/`--unshare-net` namespaces, ephemeral per-trial `opencode.db`, 12-case external `~/.local/state/.../eval-vault/` pinned by `VAULT_MANIFEST.json`, git-history stripping, read-only test hash locks, ImpossibleBench & B3 injection sentinels, provenance check) | Bounded by Linux user-namespace kernel security; `--sandbox none` bypasses OS isolation if explicitly invoked |
| Regularized selection + paired bootstrap + AHE attribution + Harness-RSI 4 dimensions | `scripts/analyze-experiment.py` (10k task-level paired bootstrap, noise floor `δ`, RRSI cost rule, AHE fix/regression precision & recall, Harness-RSI automated grading; enforces confirmatory minimum `n_tasks >= 10, k >= 3`) | Multi-model / multi-language transfer still requires human-approved expansion of the external vault |
| Externalized deterministic verification gate (Xue 2026) | `scripts/check-contribution-gate.py` (10 mandatory checks) | Checks structural/evidence contracts, not semantic patch optimality |
| Tamper-evident hash chain + Ed25519 Merkle witness & approvals (Agent Flight Recorder, Tracekit v2, `B1`/`B6`) | `scripts/history_validation.py`, `scripts/witness-history.py` (Ed25519-signed RFC-6962 Merkle checkpoints verified against pinned `harness/integrity/witness.pub` + C2SP checkpoint note), and `scripts/sign-approval.py` + `append-event.py --approval-receipt` (Ed25519 human approvals verified against pinned `human-approval.pub`) | Local `0600` private keys are masked in `bwrap` and hard-denied in OpenCode but share the host Linux UID; remote C2SP cosigning or hardware keys are needed against full host-UID compromise |
| Kernel quarantine, safe egress, & single-source hard policies (CaMeL, `B2`/`B3`/`B5`/`B7`/`B8`) | `harness/policy/policy-source.json` (`policy v0.8.3`), `scripts/sync-permissions.py`, OpenCode V2 `"policies"` (incl. bare/piped/stdin shell hard denies) + `harness-kernel` `\<LF>` line-continuation & subshell hardening, `scripts/sandbox-run.py --quarantine-dir` (kernel 0-byte overlay on nested `AGENTS.md`/`opencode.json*`), `scripts/check-untrusted-instructions.py`, `scripts/safe-fetch.py` (HTTPS/SSRF/DLP/redirect revalidation + `$HOME` write refusal), `scripts/install-worktree-guard.py`, and mutating `opencode api` hard denies | Interactive shell commands manually approved outside `sandbox-run.py` still run under host UID; built-in OpenCode `webfetch` lacks native redirect revalidation |
| Two-Membrane runtime & reversible context (`v0.6.0`–`v0.7.1`) | `.opencode/plugins/harness-kernel/index.ts` (`lab_exec`, `ctx_lens`, `[meter]`, Runtime B3 firewall, spillover guard, capability-tier adaptation), `benchmarks/two_membrane_v1/`, and `benchmarks/harbor_adapter/` | `two_membrane_v1` paired runs used `k=1` and `--sandbox verifier-only` (`ctx_lens_calls = 0`); Terminal-Bench 3.0 was an `n=5` single-arm pilot (`3/5` scheduled passed) |
| Trusted cross-session learning foundations (M1 `v0.8.0`, M2 `v0.8.1`, portable `v0.8.2`, hardened `v0.8.3`) | Durable crash-resilient capture spool (`~/.local/state/opencode/harness-spool/`), Ed25519-pinned external store (`~/.local/state/meta-harness/`, `mh_state.py`), idempotent environmental-vs-agent ingestion (`mh_ingest.py`), deterministic anti-contaminated offline diagnosis & `KnowledgeUnit` lifecycle (`mh_diagnose.py`), read-only negation-aware `mh_retrieve --m2-safe`, fail-closed dynamic `local-contributor.json` publishing, and `v0.8.3` P1/P2 shell/plugin/policy hardening | `local_same_uid_ed25519` host boundary; **live automatic knowledge application and measurable cross-session task improvement remain future M3+ research** |

## 4. Deliberate non-claims

Even at `v0.8.3`, this workspace is **NOT**:

- A completed autonomous recursive self-improvement system (M1 and M2 provide
  verified capture, diagnosis, and read-only retrieval foundations; measurable
  live cross-session improvement is future M3+ research, and human authorization
  remains mandatory for activation, commits, and PR submission).
- Protected by a VM boundary or separate-UID cryptographic signer against
  interactive human-approved host shell commands (Linux `bwrap` enforces kernel
  namespace isolation for `lab_exec`, `lab.py`, and `sandbox-run.py`, while
  host-side interactive commands and local Ed25519 keys share the host Linux UID
  under the `local_same_uid_ed25519` threat model).
- A large-scale benchmark cluster (small holdout suites establish feasibility
  and falsification, not universal statistical generalization).
- Exempt from model-side capability limits or prompt-only ceilings (AHE Table 3
  and Gloaguen et al. show prose edits alone have limited leverage compared to
  executable tools and verification infrastructure).
