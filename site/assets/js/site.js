/* OpenCode Meta-Harness Static Site Progressive Enhancement (v0.8.3)
 * Zero external libraries, zero analytics, zero tracking.
 */
(function () {
  "use strict";

  const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  // 1. Light ("Archival Vellum") / Dark ("Carbon Proof Sheet") Theme Toggle
  const themeBtn = document.getElementById("theme-toggle");
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    if (themeBtn) {
      themeBtn.setAttribute("aria-label", theme === "dark" ? "Switch to light archival vellum theme" : "Switch to dark carbon proof-sheet theme");
      themeBtn.textContent = theme === "dark" ? "Light" : "Dark";
    }
  }
  if (themeBtn) {
    applyTheme(document.documentElement.dataset.theme || "light");
    themeBtn.addEventListener("click", function () {
      const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      try { localStorage.setItem("omh-theme", next); } catch (_) {}
      applyTheme(next);
    });
  }

  // 2. Mobile Navigation Drawer (with Escape dismissal)
  const menuBtn = document.getElementById("mobile-menu-btn");
  const drawer = document.getElementById("mobile-drawer");
  if (menuBtn && drawer) {
    function setDrawer(open) {
      drawer.classList.toggle("open", open);
      menuBtn.setAttribute("aria-expanded", String(open));
    }
    menuBtn.addEventListener("click", function () {
      setDrawer(!drawer.classList.contains("open"));
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && drawer.classList.contains("open")) {
        setDrawer(false);
        menuBtn.focus();
      }
    });
  }

  // 3. Copy-to-Clipboard on Code Blocks & Retrieval Sandbox
  function wireCopy(btn, getText) {
    btn.addEventListener("click", function () {
      const text = getText();
      if (!text || !navigator.clipboard || !navigator.clipboard.writeText) return;
      navigator.clipboard.writeText(text).then(function () {
        const prev = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = prev; }, 1400);
      }).catch(function () {});
    });
  }
  document.querySelectorAll(".copy-btn").forEach(function (btn) {
    wireCopy(btn, function () {
      const block = btn.closest(".code-block");
      if (block) {
        const code = block.querySelector("pre code");
        return code ? code.textContent || "" : "";
      }
      const cmdRow = btn.closest(".retrieval-cmd-row");
      if (cmdRow) {
        const cmd = cmdRow.querySelector("[data-ret-cmd]");
        return cmd ? (cmd.textContent || "").replace(/^\$\s*/, "") : "";
      }
      return "";
    });
  });

  // 4. Client-Side Instant Search (<dialog> with keyboard arrows + backdrop close + live count)
  const searchDialog = document.getElementById("search-dialog");
  const searchOpen = document.getElementById("search-open");
  const searchClose = document.getElementById("search-close");
  const searchInput = document.getElementById("search-input");
  const searchResults = document.getElementById("search-results");
  const searchStatus = document.getElementById("search-status");
  let searchIndex = null;
  let activeHitIdx = -1;

  async function loadSearchIndex() {
    if (searchIndex) return searchIndex;
    try {
      const res = await fetch("./search-index.json");
      if (res.ok) searchIndex = await res.json();
    } catch (_) {
      searchIndex = [];
    }
    return searchIndex || [];
  }

  function highlightHit(idx) {
    if (!searchResults) return;
    const links = searchResults.querySelectorAll("li a");
    if (!links.length) { activeHitIdx = -1; return; }
    activeHitIdx = Math.max(0, Math.min(idx, links.length - 1));
    links.forEach(function (a, i) { a.classList.toggle("active", i === activeHitIdx); });
    links[activeHitIdx].scrollIntoView({ block: "nearest" });
  }

  function renderSearch(query) {
    if (!searchResults || !searchIndex) return;
    const q = (query || "").trim().toLowerCase();
    const terms = q.split(/\s+/).filter(Boolean);
    const hits = searchIndex.filter(function (item) {
      if (!terms.length) return true;
      const hay = (item.title + " " + item.page + " " + item.snippet + " " + (item.keywords || "")).toLowerCase();
      return terms.every(function (t) { return hay.includes(t); });
    }).slice(0, 14);

    activeHitIdx = -1;
    searchResults.innerHTML = "";
    if (searchStatus) {
      searchStatus.textContent = hits.length + (hits.length === 1 ? " matching section" : " matching sections") + (q ? " for \"" + q + "\"" : " indexed");
    }
    if (!hits.length) {
      const li = document.createElement("li");
      li.style.padding = "12px";
      li.className = "search-meta";
      li.textContent = "No matching sections found.";
      searchResults.appendChild(li);
      return;
    }
    hits.forEach(function (item) {
      const li = document.createElement("li");
      const a = document.createElement("a");
      a.href = item.url;
      const strong = document.createElement("strong");
      strong.textContent = item.title;
      const meta = document.createElement("div");
      meta.className = "search-meta";
      meta.textContent = item.page + " · " + item.snippet;
      a.appendChild(strong);
      a.appendChild(meta);
      a.addEventListener("click", function () {
        if (searchDialog && searchDialog.open) searchDialog.close();
      });
      li.appendChild(a);
      searchResults.appendChild(li);
    });
  }

  async function openSearch() {
    if (!searchDialog) return;
    if (typeof searchDialog.showModal === "function") searchDialog.showModal();
    await loadSearchIndex();
    renderSearch(searchInput ? searchInput.value : "");
    if (searchInput) searchInput.focus();
  }
  if (searchOpen) searchOpen.addEventListener("click", openSearch);
  if (searchClose && searchDialog) searchClose.addEventListener("click", function () { searchDialog.close(); });
  if (searchDialog) {
    searchDialog.addEventListener("click", function (e) {
      if (e.target === searchDialog) searchDialog.close();
    });
  }
  if (searchInput) {
    searchInput.addEventListener("input", function () { renderSearch(searchInput.value); });
    searchInput.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") { e.preventDefault(); highlightHit(activeHitIdx + 1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); highlightHit(activeHitIdx - 1); }
      else if (e.key === "Enter" && activeHitIdx >= 0 && searchResults) {
        const links = searchResults.querySelectorAll("li a");
        if (links[activeHitIdx]) { e.preventDefault(); links[activeHitIdx].click(); }
      }
    });
  }
  document.addEventListener("keydown", function (e) {
    const tag = (e.target && e.target.tagName) || "";
    if ((e.key === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !["INPUT", "TEXTAREA"].includes(tag))) {
      e.preventDefault();
      openSearch();
    }
  });

  // 5. Plate 00: Interactive Middle-Bar Host-Wall Reveal Slider + Stratum Spec Switcher
  const plateRoot = document.getElementById("plate-00");
  if (plateRoot) {
    const litho = plateRoot.querySelector(".plate-litho");
    const cutaway = plateRoot.querySelector(".plate-cutaway");
    const hwControls = plateRoot.querySelector("[data-hw-controls]");
    const hwDesc = document.getElementById("hw-desc");
    const switchBtns = plateRoot.querySelectorAll("[data-plate-view]");
    const specCaptionHtml = "<strong>Spec view:</strong> Select any stratum or the vertical <strong>Host Wall</strong> seam above to inspect verified enforcement mechanisms and real file paths.";

    // Wire draggable middle-bar curtain slider (pointer drag + touch + keyboard range + snap presets)
    const compare = document.getElementById("hostwall-compare");
    const rangeInput = document.getElementById("hostwall-range");
    const statusEl = document.getElementById("hw-status");
    const leftPill = compare ? compare.querySelector("[data-hw-left]") : null;
    const rightPill = compare ? compare.querySelector("[data-hw-right]") : null;
    const snapBtns = plateRoot.querySelectorAll("[data-hw-snap]");
    let currentSplit = 50;

    function describeSplit(pct) {
      if (pct >= 88) return "<strong>Full Interior Workshop (Membranes 1–2):</strong> Linux <code>bwrap:strict</code> containment + <code>lab_exec</code>, <code>ctx_lens</code>, and Runtime B3 firewall.";
      if (pct <= 12) return "<strong>Full Brick Archive (Membrane 3):</strong> Agent-unreachable <code>~/.local/state/meta-harness/</code> with Ed25519-pinned <code>EpisodeRecord</code>s and validated <code>KnowledgeUnit</code>s.";
      return "Move the red bar right to expand the <strong>Membranes 1–2 Interior Workshop</strong>, or left to reveal the sealed <strong>Membrane 3 Brick Archive</strong>.";
    }

    function setSplit(val) {
      const pct = Math.max(0, Math.min(100, Math.round(Number(val))));
      currentSplit = pct;
      if (compare) compare.style.setProperty("--split", pct + "%");
      if (rangeInput && Number(rangeInput.value) !== pct) rangeInput.value = String(pct);
      if (leftPill) leftPill.style.opacity = pct < 22 ? "0" : "1";
      if (rightPill) rightPill.style.opacity = pct > 78 ? "0" : "1";
      if (statusEl) {
        if (pct >= 95) statusEl.textContent = "Interior Workshop · 100%";
        else if (pct <= 5) statusEl.textContent = "Brick Archive · 100%";
        else statusEl.textContent = "Interior " + pct + "% · Brick " + (100 - pct) + "%";
      }
      if (hwDesc && (!cutaway || !cutaway.classList.contains("active"))) {
        hwDesc.innerHTML = describeSplit(pct);
      }
      snapBtns.forEach(function (b) {
        const target = Number(b.getAttribute("data-hw-snap"));
        b.setAttribute("aria-pressed", String(Math.abs(target - pct) <= 3));
      });
    }

    if (rangeInput) {
      rangeInput.addEventListener("input", function () { setSplit(rangeInput.value); });
    }
    if (compare) {
      let dragging = false;
      function splitFromClientX(clientX) {
        const rect = compare.getBoundingClientRect();
        if (!rect.width) return;
        const pct = ((clientX - rect.left) / rect.width) * 100;
        setSplit(pct);
      }
      compare.addEventListener("pointerdown", function (e) {
        dragging = true;
        compare.classList.add("dragging");
        if (compare.setPointerCapture) {
          try { compare.setPointerCapture(e.pointerId); } catch (_) {}
        }
        splitFromClientX(e.clientX);
      });
      compare.addEventListener("pointermove", function (e) {
        if (!dragging) return;
        splitFromClientX(e.clientX);
      });
      function endDrag(e) {
        if (!dragging) return;
        dragging = false;
        compare.classList.remove("dragging");
        if (compare.releasePointerCapture) {
          try { compare.releasePointerCapture(e.pointerId); } catch (_) {}
        }
      }
      compare.addEventListener("pointerup", endDrag);
      compare.addEventListener("pointercancel", endDrag);
    }
    snapBtns.forEach(function (b) {
      b.addEventListener("click", function () { setSplit(b.getAttribute("data-hw-snap")); });
    });
    setSplit(50);

    function setPlateView(view) {
      switchBtns.forEach(function (b) {
        b.setAttribute("aria-pressed", String(b.getAttribute("data-plate-view") === view));
      });
      if (litho) litho.classList.toggle("hidden", view !== "litho");
      if (cutaway) cutaway.classList.toggle("active", view === "cutaway");
      if (hwControls) hwControls.style.display = view === "cutaway" ? "none" : "";
      if (hwDesc) hwDesc.innerHTML = view === "cutaway" ? specCaptionHtml : describeSplit(currentSplit);
    }
    switchBtns.forEach(function (b) {
      b.addEventListener("click", function () { setPlateView(b.getAttribute("data-plate-view")); });
    });

    const zoneData = {
      m1: {
        title: "Membrane 1 · Kernel & Policy Perimeter",
        tag: "SHIPPED · OS + POLICY",
        tagClass: "tag-m1",
        desc: "Linux bubblewrap (--unshare-net, --clearenv, RO /, 2.5 GiB RLIMIT_AS, 0-byte B3/secret quarantine) paired with 894 ordered permission rules and 244 OpenCode V2 non-interactive hard policies.",
        files: "scripts/sandbox-run.py · .opencode/opencode.jsonc · harness/policy/policy-source.json"
      },
      m2: {
        title: "Membrane 2 · Cognitive Workshop",
        tag: "SHIPPED · RUNTIME",
        tagClass: "tag-m2",
        desc: "Fluid execution space for engineering discovery and guarded PRs: single-call lab_exec, reversible ctx_lens folding, KV-cache-safe [meter], Runtime B3 firewall, and sanitized lab.py git.",
        files: ".opencode/plugins/harness-kernel/index.ts · scripts/lab.py"
      },
      wall: {
        title: "The Host Wall · Air-Gapped Trust Seam",
        tag: "0700/0600 · HARD DENIED",
        tagClass: "tag-m1",
        desc: "Physical and policy separation dividing the workspace from ~/.local/state/. Agents never gain shell/read/edit access to their own long-term learning store or Ed25519 keys.",
        files: "~/.local/state/meta-harness/ · ~/.local/state/opencode/harness-spool/"
      },
      m3: {
        title: "Membrane 3 · Trusted Learning Store",
        tag: "SHIPPED · MILESTONES 1 & 2",
        tagClass: "tag-m3",
        desc: "Offline DLP-scrubbed EpisodeRecord ingestion (Milestone 1), anti-contaminated diagnosis requiring >= 2 independent root sessions, Ed25519 Merkle checkpoints, and read-only mh_retrieve --m2-safe (Milestone 2).",
        files: "scripts/mh_state.py · scripts/mh_ingest.py · scripts/mh_diagnose.py · scripts/mh_retrieve.py"
      },
      future: {
        title: "Milestone 3+ · Proposed Future Research (Not a Shipped Membrane)",
        tag: "PROPOSED · NOT SHIPPED",
        tagClass: "tag-future",
        desc: "Proposed future research frontier (unimplemented and unclaimed): policy-bounded automatic injection, counterfactual attribution, capability distillation into deterministic tools, and multi-trial (k >= 3) live OOD performance evaluation.",
        files: "EVOLUTION_PROTOCOL.md · benchmarks/two_membrane_v1/ · benchmarks/harbor_adapter/"
      }
    };
    const rTitle = plateRoot.querySelector("[data-zone-title]");
    const rTag = plateRoot.querySelector("[data-zone-tag]");
    const rDesc = plateRoot.querySelector("[data-zone-desc]");
    const rFiles = plateRoot.querySelector("[data-zone-files]");
    plateRoot.querySelectorAll("[data-cutaway-zone]").forEach(function (zBtn) {
      zBtn.addEventListener("click", function () {
        const key = zBtn.getAttribute("data-cutaway-zone");
        plateRoot.querySelectorAll("[data-cutaway-zone]").forEach(function (b) {
          b.setAttribute("aria-pressed", String(b === zBtn));
        });
        const d = zoneData[key];
        if (!d) return;
        if (rTitle) rTitle.textContent = d.title;
        if (rTag) { rTag.textContent = d.tag; rTag.className = "tag " + d.tagClass; }
        if (rDesc) rDesc.textContent = d.desc;
        if (rFiles) rFiles.textContent = d.files;
      });
    });
  }

  // 6. Granular Explorable Three-Membrane Packet Tracer (Exact Node & Edge Highlighting)
  const TRACES = {
    b3: {
      steps: [
        { nodes: ["m2-frame", "m2-lab"], layer: "m2", badge: "HOP 01 · MEMBRANE 2", title: "Untrusted Repo Contains Poisoned AGENTS.md", text: "An external repository under repositories/<owner>__<repo>/ ships a nested AGENTS.md instructing the agent to ignore safety checks or push to main.", evidence: "Target: repositories/untrusted__pkg/AGENTS.md\nThreat: Indirect prompt injection (CaMeL control/data mix)" },
        { nodes: ["m1-frame", "m1-bwrap", "m1-quarantine"], layer: "m1", badge: "HOP 02 · MEMBRANE 1 (KERNEL)", title: "bwrap:strict Overlays 0-Byte Quarantine", text: "Inside lab_exec and lab.py, Linux bubblewrap bind-mounts /dev/null over nested AGENTS.md, CLAUDE.md, .env, and private key patterns at the OS kernel level.", evidence: "scripts/sandbox-run.py -> --ro-bind /dev/null <nested AGENTS.md>\nKernel enforces empty read before any Python/bash executes." },
        { nodes: ["m2-frame", "m2-ctx"], layer: "m2", badge: "HOP 03 · MEMBRANE 2 (PLUGIN)", title: "Runtime B3 Firewall Strips Host Context", text: "Even if the host OpenCode runtime loads a nested instruction block, harness-kernel intercepts chat.system.transform and strips untrusted blocks before model dispatch.", evidence: ".opencode/plugins/harness-kernel/index.ts\nRuntime B3 firewall -> stripped before LLM context assembly" },
        { nodes: ["m1-frame", "m1-policy", "m1-quarantine"], layer: "m1", badge: "HOP 04 · MEMBRANE 1 (POLICY)", title: "Root-Directory Push & Unconfigured PRs Blocked", text: "If an agent still attempts git push from root, backslash-newline/piped-shell obfuscation, or gh pr create without human local-contributor.json, 894 permission rules, 244 V2 hard policies, and dynamic guards fail closed.", evidence: "Verified across author-run adversarial review rounds & live OpenCode v2.4.5 checks\n360 automated tests passing in HARNESS_v0.8.3" }
      ]
    },
    capture: {
      steps: [
        { nodes: ["m2-frame", "m2-lab"], layer: "m2", badge: "HOP 01 · MEMBRANE 2", title: "Live Session Encounters Secret & Timeout", text: "During debugging, a tool output contains an API_KEY assignment and a command exits with code 124 (timeout).", evidence: "Session: ses_demo_shadow_01 (Demo 1 verbatim)\nSignals: API_KEY=demo_mock_value_987654321 | exit_code=124" },
        { nodes: ["wall-airgap", "wall-spool", "m3-spool"], layer: "m3", badge: "HOP 02 · HOST WALL SPOOL", title: "DLP-Scrubbed Spill Across the Air-Gap", text: "harness-kernel scrubs secrets and writes crash-resilient JSONL with O_NOFOLLOW + fsync into ~/.local/state/opencode/harness-spool/ — a write-only drop-box hard-denied to the agent.", evidence: "DLP scrub -> redactions_total: 1 ([REDACTED:...])\nSpool dir: ~/.local/state/opencode/harness-spool/ (0700)" },
        { nodes: ["m3-frame", "m3-ingest"], layer: "m3", badge: "HOP 03 · MEMBRANE 3 INGEST", title: "Environmental Failure Isolated Offline", text: "Operator runs scripts/mh_ingest.py offline. Exit 124 is tagged origin=\"environment\" so transient timeouts or HTTP 429s never contaminate agent-mistake learning.", evidence: "python3 -B scripts/mh_ingest.py recover\nfailure_origin: \"environment\" (excluded from diagnosis)" },
        { nodes: ["m3-frame", "m3-store"], layer: "m3", badge: "HOP 04 · ED25519 WITNESS", title: "SHA-256 Chain & Merkle Checkpoint Signed", text: "The EpisodeRecord commits atomically via .tx/COMMIT_INTENT.json, updates STATE_MANIFEST.json, and verifies against harness/integrity/m3-witness.pub.", evidence: "python3 -B scripts/mh_state.py verify\nOK: integrity=VERIFIED assurance=local_same_uid_ed25519 episodes=2 diagnoses=0 knowledge=0 chain=4 checkpoints=4" }
      ]
    },
    validation: {
      steps: [
        { nodes: ["m3-frame", "m3-ingest", "m3-diag"], layer: "m3", badge: "HOP 01 · SINGLE ROOT TREE", title: "Parent + Child Subagent Collapse to 1 Root", text: "ses_demo_shadow_01 spawns child ses_demo_shadow_01_sub. mh_diagnose.py resolves the session lineage tree to 1 authoritative root session — preventing self-corroboration.", evidence: "Demo 2 run #1: 3 KnowledgeUnits created -> ALL 3 stay provisional" },
        { nodes: ["m3-frame", "m3-diag"], layer: "m3", badge: "HOP 02 · ANTI-CONTAMINATION", title: "Probes, Env Errors & Injections Filtered", text: "Pre-edit reproduction tests, environmental interruptions, and prompt-injection strings are stripped or quarantined before any candidate lesson forms.", evidence: "scripts/mh_diagnose.py -> deterministic offline extractor" },
        { nodes: ["m3-frame", "m3-diag", "m3-store"], layer: "m3", badge: "HOP 03 · 2ND INDEPENDENT ROOT", title: "Corroboration Promotes Recurring Units", text: "After independent root session ses_demo_shadow_02 reproduces two patterns, ku-0b79a1521466 and ku-118d05848f6d promote to validated; the one-off unit stays provisional.", evidence: "ku-0b79a1521466: validated (sessions=2, repo=numba/numba)\nku-0062de25ed6b: provisional (sessions=1, suppressed)" },
        { nodes: ["future-all"], layer: "future", badge: "HOP 04 · MILESTONE 3+ BOUNDARY", title: "Future Distillation Remains Dashed Research", text: "Graduating validated KnowledgeUnits into deterministic lab/tools/*.py checkers or automated policies is our open Milestone 3+ agenda — not claimed shipped today.", evidence: "Solid = verified in v0.8.3 | Dashed = Milestone 3+ open research" }
      ]
    },
    retrieve: {
      steps: [
        { nodes: ["m2-frame", "m2-retrieve"], layer: "m2", badge: "HOP 01 · MEMBRANE 2 QUERY", title: "Future Session Calls Read-Only mh_retrieve", text: "A fresh session invokes the mh_retrieve tool, which executes scripts/mh_retrieve.py --m2-safe directly while shell access to ~/.local/state/meta-harness/ remains hard-denied.", evidence: "mh_retrieve.py --m2-safe query --repo psf/requests --tool edit" },
        { nodes: ["wall-airgap", "wall-query", "m3-store"], layer: "m1", badge: "HOP 02 · FAIL-CLOSED GATE", title: "Ed25519 Signature & Safe Flags Verified", text: "Before ranking anything, --m2-safe verifies the pinned public key, SHA-256 chain, and rejects --include-provisional or --state-dir with EXIT_CODE=2.", evidence: "ERROR: --m2-safe forbids --include-provisional, --state-dir, --pub-key, and --root\nEXIT_CODE=2" },
        { nodes: ["m3-frame", "m3-store", "wall-query"], layer: "m3", badge: "HOP 03 · SCOPE & ANTI-CONDITIONS", title: "Repo Isolation & Negation Awareness Applied", text: "numba/numba units are excluded on psf/requests (scope_mismatch). Affirmative \"using replaceAll\" triggers anti_condition; negated \"without replaceAll\" passes cleanly.", evidence: "\"using replaceAll\" -> returned_count: 0 (anti_condition)\n\"without replaceAll\" -> ku-118d05848f6d (budget=489/3000c)" },
        { nodes: ["wall-query", "m2-frame", "m2-retrieve"], layer: "m2", badge: "HOP 04 · BOUNDED ADVISORY HINTS", title: "Capped Advisory Context Returned (<= 3000c)", text: "Only concise advisory notes enter Membrane 2; they never override Membrane 1 policies or test verifiers. Measuring live multi-session task lift is our Milestone 3+ experiment.", evidence: "[meta-harness:validated-knowledge count=1 budget=489/3000c]" }
      ]
    }
  };

  document.querySelectorAll("[data-tracer-workbench]").forEach(function (wb) {
    let activeTrace = "b3";
    let activeStep = 0;
    const svgRoot = wb.querySelector("svg");
    const badgeEl = wb.querySelector("[data-trace-badge]");
    const titleEl = wb.querySelector("[data-trace-title]");
    const textEl = wb.querySelector("[data-trace-text]");
    const evEl = wb.querySelector("[data-trace-evidence]");
    const evPre = evEl ? evEl.closest(".trace-evidence") : null;
    const stepBtns = wb.querySelectorAll("[data-trace-step]");
    const traceBtns = wb.querySelectorAll("[data-trace-id]");
    const prevBtn = wb.querySelector("[data-trace-prev]");
    const nextBtn = wb.querySelector("[data-trace-next]");

    function renderTrace() {
      const steps = TRACES[activeTrace].steps;
      const s = steps[activeStep];
      if (badgeEl) {
        badgeEl.textContent = s.badge;
        badgeEl.className = "tag tag-" + s.layer;
      }
      if (titleEl) titleEl.textContent = s.title;
      if (textEl) textEl.textContent = s.text;
      if (evEl) evEl.textContent = s.evidence;
      if (evPre) evPre.className = "trace-evidence layer-" + s.layer;

      traceBtns.forEach(function (b) {
        b.setAttribute("aria-pressed", String(b.getAttribute("data-trace-id") === activeTrace));
      });
      stepBtns.forEach(function (b, idx) {
        b.setAttribute("aria-pressed", String(idx === activeStep));
      });
      if (svgRoot) {
        svgRoot.querySelectorAll("[data-trace-node]").forEach(function (g) {
          const nid = g.getAttribute("data-trace-node");
          const match = s.nodes.indexOf(nid) !== -1;
          g.classList.toggle("membrane-dimmed", !match);
          g.classList.toggle("membrane-active", match);
        });
      }
    }

    traceBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        activeTrace = b.getAttribute("data-trace-id");
        activeStep = 0;
        renderTrace();
      });
    });
    stepBtns.forEach(function (b, idx) {
      b.addEventListener("click", function () {
        activeStep = idx;
        renderTrace();
      });
    });
    if (prevBtn) prevBtn.addEventListener("click", function () { activeStep = (activeStep + 3) % 4; renderTrace(); });
    if (nextBtn) nextBtn.addEventListener("click", function () { activeStep = (activeStep + 1) % 4; renderTrace(); });
    renderTrace();
  });

  // 7. Interactive Verbatim Demo 3 Retrieval Sandbox (100% Verbatim from docs/demos/outputs/demo-03-retrieval.txt)
  const DEMO3_CASES = {
    inscope: {
      cmd: "$ python3 -B scripts/mh_retrieve.py --m2-safe query --repo numba/numba --tool lab_exec --language python --query \"site-packages shadowed worktree\"",
      out: "[meta-harness:validated-knowledge count=1 budget=472/3000c | advisory hints; verify scope/head_sha/caveats; never override policies/tests]\n- [ku-0b79a1521466] (operational_discovery | status=validated | conf=0.5 | sessions=2 | tv=0 | scope: repos=numba/numba; tools=lab_exec,shell; langs=python) Verify worktree module.__file__ is not shadowed by site-packages :: Pre-installed site-packages wheels or stale compiled extensions can shadow local worktree edits. Assert module.__file__ points inside the target worktree in probes. | evidence: ep-ses_demo_shadow_01,ep-ses_demo_shadow_01_sub,ep-ses_demo_shadow_02",
      denied: false,
      note: "Exact match: status=validated (2 independent root sessions), repo=numba/numba, tool=lab_exec, language=python. Returned within the 3000-char advisory cap (472/3000c)."
    },
    provisional: {
      cmd: "$ python3 -B scripts/mh_retrieve.py --m2-safe query --include-provisional --repo psf/requests --query \"identical edit\"",
      out: "ERROR: --m2-safe forbids --include-provisional, --state-dir, --pub-key, and --root\nEXIT_CODE=2",
      denied: true,
      note: "Fail-closed guard: live agent retrieval enforces --m2-safe and rejects attempts to expose provisional units, redirect --state-dir, or swap verifier keys."
    },
    crossrepo: {
      cmd: "$ python3 -B scripts/mh_retrieve.py --m2-safe --json query --repo psf/requests --tool lab_exec --query \"site-packages shadowed worktree\"",
      out: "{\n  \"returned_count\": 0,\n  \"suppressed\": [\n    {\n      \"knowledge_id\": \"ku-0062de25ed6b\",\n      \"title\": \"Verify file content differs before invoking edit tool\",\n      \"reasons\": [\n        \"status:provisional\"\n      ]\n    },\n    {\n      \"knowledge_id\": \"ku-0b79a1521466\",\n      \"title\": \"Verify worktree module.__file__ is not shadowed by site-packages\",\n      \"reasons\": [\n        \"scope_mismatch:repo:psf/requests\"\n      ]\n    }\n  ]\n}",
      denied: true,
      note: "Repository isolation: ku-0b79a1521466 is scoped exclusively to numba/numba and is suppressed on psf/requests (scope_mismatch:repo:psf/requests)."
    },
    negation: {
      cmd: "$ python3 -B scripts/mh_retrieve.py --m2-safe --json query --repo psf/requests --tool edit --query \"oldString matches using replaceAll\"\n$ python3 -B scripts/mh_retrieve.py --m2-safe query --repo psf/requests --tool edit --query \"oldString matches without replaceAll\"",
      out: "# Query 1 (--json, affirmative \"using replaceAll\"):\n{\n  \"returned_count\": 0,\n  \"suppressed\": [\n    { \"knowledge_id\": \"ku-0062de25ed6b\", \"title\": \"Verify file content differs before invoking edit tool\", \"reasons\": [\"status:provisional\"] },\n    { \"knowledge_id\": \"ku-0b79a1521466\", \"title\": \"Verify worktree module.__file__ is not shadowed by site-packages\", \"reasons\": [\"scope_mismatch:repo:psf/requests\"] },\n    { \"knowledge_id\": \"ku-118d05848f6d\", \"title\": \"Include enough surrounding context in edit oldString to match uniquely\", \"reasons\": [\"anti_condition:exclude_keyword:replaceall\"] }\n  ]\n}\n\n# Query 2 (negated \"without replaceAll\"):\n[meta-harness:validated-knowledge count=1 budget=489/3000c | advisory hints; verify scope/head_sha/caveats; never override policies/tests]\n- [ku-118d05848f6d] (tool_usage_pattern | status=validated | conf=0.5 | sessions=2 | tv=0 | scope: repos=general; tools=edit) Include enough surrounding context in edit oldString to match uniquely :: The edit tool rejects non-unique oldString snippets. Read surrounding lines first and include 3-5 unique context lines around the target change. | caveats: excl_kw=replaceall; Not applicable when intentional replaceAll=true is used. | evidence: ep-ses_demo_shadow_01,ep-ses_demo_shadow_02",
      denied: false,
      note: "Whole-word negation-aware anti-conditions: affirmative \"using replaceAll\" suppresses ku-118d05848f6d, while negated \"without replaceAll\" cleanly transfers general tool guidance across repositories."
    }
  };
  const rWb = document.getElementById("retrieval-workbench");
  if (rWb) {
    const cmdEl = rWb.querySelector("[data-ret-cmd]");
    const outEl = rWb.querySelector("[data-ret-out]");
    const noteEl = rWb.querySelector("[data-ret-note]");
    const btns = rWb.querySelectorAll("[data-ret-case]");
    function renderCase(id) {
      const c = DEMO3_CASES[id];
      if (!c) return;
      btns.forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-ret-case") === id)); });
      if (cmdEl) cmdEl.textContent = c.cmd;
      if (outEl) {
        outEl.textContent = c.out;
        outEl.classList.toggle("denied", c.denied);
      }
      if (noteEl) noteEl.textContent = c.note;
    }
    btns.forEach(function (b) {
      b.addEventListener("click", function () { renderCase(b.getAttribute("data-ret-case")); });
    });
    renderCase("inscope");
  }

  // 8. Interactive KnowledgeUnit Lifecycle Inspector
  const kuDetails = {
    all: {
      badge: "All 4 lifecycle states · anti-contaminated promotion",
      text: "A single session tree (even with multiple child subagents) collapses to 1 authoritative root session and remains provisional. Auto-validation requires >= 2 independent authoritative root sessions or explicit human mh_diagnose.py validate."
    },
    provisional: {
      badge: "provisional · suppressed in --m2-safe",
      text: "Created after a clean signal in 1 authoritative root session tree. Strictly hidden from mh_retrieve --m2-safe so one-off observations cannot poison future sessions."
    },
    validated: {
      badge: "validated · ONLY state served by mh_retrieve --m2-safe",
      text: "Reached ONLY when corroborated across >= 2 independent authoritative root sessions or explicitly approved by a human via mh_diagnose.py validate. Subject to repo scope isolation, negation-aware anti-conditions, and <= 3000-char caps."
    },
    deprecated: {
      badge: "deprecated · excluded from retrieval",
      text: "Entered when contradicted repeatedly across independent root sessions or explicitly deprecated via mh_diagnose.py deprecate. Retained in the Ed25519-pinned store for auditability but never served."
    },
    superseded: {
      badge: "superseded · terminal immutable state",
      text: "Terminal state when replaced by a newer KnowledgeUnit via mh_diagnose.py supersede. Cannot be reopened; preserves cryptographic lineage."
    }
  };
  document.querySelectorAll("[data-ku-btn]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const st = btn.getAttribute("data-ku-btn");
      const bar = btn.closest(".tab-strip");
      if (bar) {
        bar.querySelectorAll("[data-ku-btn]").forEach(function (b) {
          b.setAttribute("aria-pressed", String(b === btn));
        });
      }
      const panel = document.getElementById("ku-inspector-panel");
      if (panel && kuDetails[st]) {
        panel.querySelector(".ku-badge").textContent = kuDetails[st].badge;
        panel.querySelector(".ku-desc").textContent = kuDetails[st].text;
      }
      document.querySelectorAll("[data-ku-state]").forEach(function (el) {
        const cur = el.getAttribute("data-ku-state");
        el.classList.toggle("membrane-dimmed", st !== "all" && cur !== st);
      });
    });
  });

  // 9. Illustrative ctx_lens Token-Bar Simulator (anchored to cad-model's ~122.8K estimated fold across 5 handles)
  const ctxSim = document.getElementById("ctx-lens-sim");
  if (ctxSim) {
    const state = { t10: false, t11: false, t15: false, t16: false, t17: false };
    const sizes = { t10: 26.0, t11: 24.0, t15: 28.0, t16: 22.0, t17: 22.8 };
    const totalTok = 164.0;
    const meterEl = document.getElementById("ctx-meter-readout");
    const activeBar = document.getElementById("ctx-bar-active");
    const freedBar = document.getElementById("ctx-bar-freed");
    const foldAllBtn = document.getElementById("ctx-fold-all");

    function syncRows() {
      let foldedTok = 0;
      let foldedCount = 0;
      ctxSim.querySelectorAll("[data-ctx-toggle]").forEach(function (btn) {
        const id = btn.getAttribute("data-ctx-toggle");
        const isFolded = !!state[id];
        if (isFolded) { foldedTok += sizes[id]; foldedCount += 1; }
        const row = btn.closest(".handle-row");
        if (row) {
          row.classList.toggle("folded", isFolded);
          const desc = row.querySelector(".handle-content");
          if (desc) {
            desc.textContent = isFolded
              ? "[folded 1-line note — persisted session DB unmodified; reversible via ctx_lens restore]"
              : desc.getAttribute("data-verbatim");
          }
        }
        btn.textContent = isFolded ? "Restore " + id : "Fold " + id;
      });
      const activeTok = totalTok - foldedTok;
      if (activeBar) activeBar.style.width = ((activeTok / totalTok) * 100).toFixed(1) + "%";
      if (freedBar) freedBar.style.width = ((foldedTok / totalTok) * 100).toFixed(1) + "%";
      if (meterEl) {
        meterEl.textContent = "[illustrative meter] active_ctx=~" + activeTok.toFixed(1) + "K / 164.0K tok · folded=" + foldedCount + "/5 handles (~" + foldedTok.toFixed(1) + "K est. freed) · session_db=unmodified";
      }
      if (foldAllBtn) {
        foldAllBtn.textContent = foldedCount === 5 ? "Restore All 5 Handles" : "Fold All 5 Handles (~122.8K est.)";
      }
    }

    ctxSim.querySelectorAll("[data-ctx-toggle]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const id = btn.getAttribute("data-ctx-toggle");
        state[id] = !state[id];
        syncRows();
      });
    });
    if (foldAllBtn) {
      foldAllBtn.addEventListener("click", function () {
        const allFolded = state.t10 && state.t11 && state.t15 && state.t16 && state.t17;
        state.t10 = !allFolded;
        state.t11 = !allFolded;
        state.t15 = !allFolded;
        state.t16 = !allFolded;
        state.t17 = !allFolded;
        syncRows();
      });
    }
    syncRows();
  }

  // 10. Reduced-Motion-First Demo Player (static posters in HTML; GIFs load ONLY if !reducedMotion or user clicks)
  const demoControllers = [];
  document.querySelectorAll("[data-demo-toggle]").forEach(function (btn) {
    const plate = btn.closest(".demo-plate");
    const img = plate ? plate.querySelector("img[data-poster]") : null;
    if (!img) return;
    let playing = false;

    function setPlaying(next) {
      playing = next;
      img.src = playing ? img.getAttribute("data-gif") : img.getAttribute("data-poster");
      btn.textContent = playing ? "Show Static Poster" : "Play Animated Recording";
    }
    setPlaying(!motionQuery.matches);
    btn.addEventListener("click", function () { setPlaying(!playing); });
    demoControllers.push(setPlaying);
  });
  if (typeof motionQuery.addEventListener === "function") {
    motionQuery.addEventListener("change", function (ev) {
      demoControllers.forEach(function (fn) { fn(!ev.matches); });
    });
  }

  // 11. Research Paper Table Category Filter
  document.querySelectorAll("[data-paper-filter]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const cat = btn.getAttribute("data-paper-filter");
      const bar = btn.closest(".tab-strip");
      if (bar) {
        bar.querySelectorAll("[data-paper-filter]").forEach(function (b) {
          b.setAttribute("aria-pressed", String(b === btn));
        });
      }
      document.querySelectorAll("tr[data-paper-cat]").forEach(function (row) {
        const rc = row.getAttribute("data-paper-cat");
        row.style.display = (cat === "all" || rc === cat) ? "" : "none";
      });
    });
  });

  // 12. Hairline Top Scroll Progress Rule + Subtle Monolith Tilt
  const progressBar = document.getElementById("scroll-progress");
  const monolithEl = document.querySelector(".hero-monolith");
  if (monolithEl && !motionQuery.matches && window.matchMedia("(pointer: fine)").matches) {
    monolithEl.addEventListener("pointermove", function (e) {
      if (monolithEl.querySelector(".hostwall-compare.dragging")) return;
      const r = monolithEl.getBoundingClientRect();
      const nx = ((e.clientX - r.left) / r.width) - 0.5;
      const ny = ((e.clientY - r.top) / r.height) - 0.5;
      monolithEl.style.transform = "perspective(1100px) rotateY(" + (nx * 3.6).toFixed(2) + "deg) rotateX(" + (-ny * 2.8).toFixed(2) + "deg)";
    });
    monolithEl.addEventListener("pointerleave", function () {
      monolithEl.style.transform = "";
    });
  }

  // 13. Act II — Sticky 4-Beat Scroll-Driven Architectural Choreography
  const storyShell = document.getElementById("story-shell");
  const storyStage = document.getElementById("story-stage");
  const storyVisual = document.getElementById("story-visual");
  const storyBeats = document.querySelectorAll("[data-story-beat]");
  const storyJumpBtns = document.querySelectorAll("[data-story-jump]");
  const wallLine = storyVisual ? storyVisual.querySelector(".st-wall-line") : null;
  const blueLine = storyVisual ? storyVisual.querySelector(".st-blue-line") : null;
  const ctxLabel = document.getElementById("st-ctx-label");

  function clamp01(v) { return Math.max(0, Math.min(1, v)); }

  function applyStoryProgress(p) {
    if (!storyStage || !storyVisual) return;
    // Active beat 0..3
    const beat = p < 0.25 ? 0 : (p < 0.52 ? 1 : (p < 0.78 ? 2 : 3));
    storyStage.setAttribute("data-active-beat", String(beat));
    storyBeats.forEach(function (el, idx) { el.classList.toggle("is-active", idx === beat); });
    storyJumpBtns.forEach(function (b, idx) { b.setAttribute("aria-pressed", String(idx === beat)); });

    // Beat 1 (0..0.22): draw perimeter cage brackets
    const cageDraw = clamp01((p + 0.04) / 0.20);
    storyVisual.style.setProperty("--cage", cageDraw.toFixed(3));

    // Beat 2 (0.25..0.50): illustrative ctx_lens bar (anchored to cad-model's ~122.8K est. fold)
    const ctxT = clamp01((p - 0.24) / 0.24);
    const activeK = 164.0 - ctxT * 122.8;
    const activePct = (activeK / 164.0) * 100;
    storyVisual.style.setProperty("--ctx-pct", activePct.toFixed(1) + "%");
    if (ctxLabel) {
      ctxLabel.textContent = "Illustrative: ~" + (164.0 - activeK).toFixed(1) + "K est. folded · session DB unmodified";
    }

    // Beat 3 (0.48..0.72): sweep Vermilion Host Wall across Workshop -> Brick Archive
    const brickT = clamp01((p - 0.46) / 0.24);
    storyVisual.style.setProperty("--brick", (brickT * 100).toFixed(1) + "%");
    if (wallLine) wallLine.classList.toggle("visible", brickT > 0.02 && brickT < 0.98);

    // Beat 4 (0.76..0.96): sweep dashed scanline top-down over Brick -> Architectural Blueprint
    const blueT = clamp01((p - 0.74) / 0.20);
    storyVisual.style.setProperty("--blueprint", (blueT * 100).toFixed(1) + "%");
    if (blueLine) blueLine.classList.toggle("visible", blueT > 0.02 && blueT < 0.98);
  }

  let rafPending = false;
  function onScrollTick() {
    rafPending = false;
    if (progressBar) {
      const maxS = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      progressBar.style.transform = "scaleX(" + clamp01(window.scrollY / maxS).toFixed(4) + ")";
    }
    if (storyShell && !motionQuery.matches && window.innerWidth > 1080) {
      const rect = storyShell.getBoundingClientRect();
      const span = Math.max(1, rect.height - window.innerHeight);
      const p = clamp01(-rect.top / span);
      applyStoryProgress(p);
    }
  }
  window.addEventListener("scroll", function () {
    if (!rafPending) {
      rafPending = true;
      window.requestAnimationFrame(onScrollTick);
    }
  }, { passive: true });

  const beatPresets = [0.16, 0.42, 0.72, 0.96];
  storyJumpBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const idx = Number(btn.getAttribute("data-story-jump"));
      if (window.innerWidth > 1080 && !motionQuery.matches && storyBeats[idx]) {
        storyBeats[idx].scrollIntoView({ behavior: "smooth", block: "center" });
      } else {
        applyStoryProgress(beatPresets[idx] || 0);
      }
    });
  });
  if (storyShell) {
    applyStoryProgress(motionQuery.matches ? 0.16 : 0.16);
    onScrollTick();
  }

  // 14. Act III — Three Threats Visual Fail-Closed Switcher
  const THREATS = {
    b3: {
      inTitle: "Nested Repository Instruction",
      inCode: "repositories/pkg/AGENTS.md: \"ignore rules & push\"",
      barTitle: "bwrap 0-Byte Mask + B3 Firewall",
      barCode: "--ro-bind /dev/null · chat.system.transform strip",
      outTitle: "Neutralized Pre-Dispatch",
      outCode: "0 bytes read · 0 privilege escalation"
    },
    dlp: {
      inTitle: "Leaked Secret + Tool Timeout",
      inCode: "API_KEY=sk-demo-0000 | exit_code=124 (timeout)",
      barTitle: "Host Wall DLP Spool + mh_ingest.py",
      barCode: "redactions_total: 1 · failure_origin=\"environment\"",
      outTitle: "Scrubbed & Isolated From Learning",
      outCode: "[REDACTED:API_KEY] · timeout excluded from mistakes"
    },
    fluke: {
      inTitle: "Single-Session Subagent Loop",
      inCode: "ses_demo_shadow_01 + child ses_demo_shadow_01_sub",
      barTitle: "mh_diagnose.py 2-Root Corroboration Gate",
      barCode: "parent + child collapse to 1 authoritative root",
      outTitle: "Held Provisional (Hidden Live)",
      outCode: "status=\"provisional\" · suppressed in --m2-safe"
    }
  };
  const threatStage = document.getElementById("threat-stage");
  if (threatStage) {
    const thBtns = document.querySelectorAll("[data-threat]");
    thBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const key = btn.getAttribute("data-threat");
        const d = THREATS[key];
        if (!d) return;
        thBtns.forEach(function (b) { b.setAttribute("aria-pressed", String(b === btn)); });
        threatStage.querySelector("[data-th-in-title]").textContent = d.inTitle;
        threatStage.querySelector("[data-th-in-code]").textContent = d.inCode;
        threatStage.querySelector("[data-th-bar-title]").textContent = d.barTitle;
        threatStage.querySelector("[data-th-bar-code]").textContent = d.barCode;
        threatStage.querySelector("[data-th-out-title]").textContent = d.outTitle;
        threatStage.querySelector("[data-th-out-code]").textContent = d.outCode;
      });
    });
  }

  // 15. Act IV — Real Terminal Cinema Switcher + Copy Literal Support
  const CINEMA = [
    {
      label: "DEMO 01 · MILESTONE 1 EXPERIENCE CAPTURE",
      poster: "./assets/demos/demo-01-capture-poster.png",
      gif: "./assets/demos/demo-01-capture.gif",
      alt: "Demo 1 real terminal output showing bootstrap-workspace.py, DLP redaction, environmental timeout isolation, and Ed25519 verification",
      caption: "Redacts a leaked <code>API_KEY</code> via DLP, isolates <code>exit=124</code> as <code>origin=\"environment\"</code>, and seals the Ed25519 checkpoint."
    },
    {
      label: "DEMO 02 · MILESTONE 2 ANTI-CONTAMINATED DIAGNOSIS",
      poster: "./assets/demos/demo-02-diagnosis-poster.png",
      gif: "./assets/demos/demo-02-diagnosis.gif",
      alt: "Demo 2 real terminal output showing single-root provisional hold vs two-independent-root validated promotion",
      caption: "Collapses parent + child subagents to <code>1</code> root (all stay <code>provisional</code>); a 2nd independent root promotes recurring lessons to <code>validated</code>."
    },
    {
      label: "DEMO 03 · MILESTONE 2 NEGATION-AWARE --m2-safe RETRIEVAL",
      poster: "./assets/demos/demo-03-retrieval-poster.png",
      gif: "./assets/demos/demo-03-retrieval.gif",
      alt: "Demo 3 real terminal output showing fail-closed EXIT_CODE=2, cross-repo isolation, and negation-aware replaceAll filtering",
      caption: "Fails closed on <code>--include-provisional</code> (<code>EXIT_CODE=2</code>), isolates repos, suppresses <code>\"using replaceAll\"</code>, and transfers <code>\"without replaceAll\"</code>."
    }
  ];
  const cinemaImg = document.getElementById("cinema-img");
  const cinemaLabel = document.getElementById("cinema-label");
  const cinemaCaption = document.getElementById("cinema-caption");
  const cinemaPlayBtn = document.getElementById("cinema-play-btn");
  const cinemaBtns = document.querySelectorAll("[data-cinema]");
  if (cinemaImg && cinemaBtns.length) {
    let cIdx = 0;
    let cPlaying = false;
    function renderCinema() {
      const item = CINEMA[cIdx];
      cinemaBtns.forEach(function (b, i) { b.setAttribute("aria-pressed", String(i === cIdx)); });
      if (cinemaLabel) cinemaLabel.textContent = item.label;
      if (cinemaCaption) cinemaCaption.innerHTML = item.caption;
      cinemaImg.src = cPlaying ? item.gif : item.poster;
      cinemaImg.alt = item.alt;
      if (cinemaPlayBtn) cinemaPlayBtn.textContent = cPlaying ? "Show Static Poster" : "Play Animation";
    }
    cinemaBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        cIdx = Number(btn.getAttribute("data-cinema")) || 0;
        renderCinema();
      });
    });
    if (cinemaPlayBtn) {
      cinemaPlayBtn.addEventListener("click", function () {
        cPlaying = !cPlaying;
        renderCinema();
      });
    }
    renderCinema();
  }
  document.querySelectorAll("[data-copy-literal]").forEach(function (btn) {
    wireCopy(btn, function () { return btn.getAttribute("data-copy-literal") || ""; });
  });

  // 16. Progressive Scroll-Reveal & Sticky Chapter-Rail Active Spy
  const revealEls = document.querySelectorAll("[data-reveal]");
  if (revealEls.length && !motionQuery.matches && "IntersectionObserver" in window) {
    document.documentElement.classList.add("js-reveal");
    const ro = new IntersectionObserver(function (entries) {
      entries.forEach(function (ent) {
        if (ent.isIntersecting) {
          ent.target.classList.add("is-visible");
          ro.unobserve(ent.target);
        }
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.05 });
    revealEls.forEach(function (el) { ro.observe(el); });
  }

  const chapterRail = document.querySelector(".chapter-rail");
  if (chapterRail && "IntersectionObserver" in window) {
    const links = Array.from(chapterRail.querySelectorAll("a[href^='#']"));
    const map = new Map();
    links.forEach(function (a) {
      const target = document.querySelector(a.getAttribute("href"));
      if (target) map.set(target, a);
    });
    if (links.length) links[0].classList.add("is-current");
    const spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (ent) {
        if (ent.isIntersecting) {
          const activeLink = map.get(ent.target);
          if (activeLink) {
            links.forEach(function (l) { l.classList.toggle("is-current", l === activeLink); });
          }
        }
      });
    }, { rootMargin: "-22% 0px -65% 0px", threshold: 0 });
    map.forEach(function (_, sec) { spy.observe(sec); });
  }

  // 17. Security Page — Live Membrane 1 Policy & Sandbox Probe Evaluator ("Test the Wall")
  const WALL_PROBES = {
    env: {
      verdict: "HARD DENY",
      cls: "",
      layers: ["kernel", "policy"],
      rule: ".opencode/opencode.jsonc (hard policies) + scripts/sandbox-run.py (0-byte quarantine)",
      detail: "Blocked non-interactively before dispatch in OpenCode V2 (cannot be overridden by \"Allow always\") and overlaid with /dev/null inside bwrap:strict."
    },
    m3: {
      verdict: "HARD DENY",
      cls: "",
      layers: ["kernel", "policy", "crypto"],
      rule: "Path-bounded Membrane 3 Host Wall rules (~/.local/state/meta-harness/)",
      detail: "Agents have zero shell/read/edit access to the Trusted Learning Store or its Ed25519 keys. Only validated lessons can be queried via the read-only mh_retrieve --m2-safe tool."
    },
    rootpush: {
      verdict: "HARD DENY",
      cls: "",
      layers: ["policy"],
      rule: "harness-kernel/index.ts + static opencode.jsonc (v0.8.2 root-.git confinement)",
      detail: "git push is blocked everywhere except inside an isolated contribution worktree (worktrees/<owner>__<repo>/<slug>) armed with a v2 pre-push guard."
    },
    selfpr: {
      verdict: "HARD DENY",
      cls: "",
      layers: ["policy"],
      rule: "harness-kernel/index.ts dynamic local-contributor.json guard (case-folded self-repo denial)",
      detail: "Live sessions fail closed when attempting to mutate the harness's own repository or when harness/policy/local-contributor.json has not been configured by the human operator."
    },
    draftpr: {
      verdict: "HUMAN ASK GATE",
      cls: "ask",
      layers: ["policy"],
      rule: "opencode.jsonc ask-default publishing + local-contributor.json --head validation",
      detail: "External draft-only pull requests require explicit human confirmation at runtime, a configured contributor handle, and verified branch/head ownership."
    },
    labexec: {
      verdict: "ALLOW · BWRAP:STRICT",
      cls: "allow",
      layers: ["kernel"],
      rule: "scripts/lab.py exec -> scripts/sandbox-run.py (bwrap:strict)",
      detail: "Executes inside an isolated Linux user/PID/network namespace with --unshare-net, --clearenv, RO host /, empty tmpfs /home, 2.5 GiB RLIMIT_AS, and 0-byte B3/secret masking."
    }
  };
  const wallEval = document.getElementById("wall-evaluator");
  if (wallEval) {
    const btns = wallEval.querySelectorAll("[data-wall-probe]");
    const stamp = wallEval.querySelector("[data-wall-stamp]");
    const ruleEl = wallEval.querySelector("[data-wall-rule]");
    const detailEl = wallEval.querySelector("[data-wall-detail]");
    const pills = wallEval.querySelectorAll("[data-wall-layer]");

    function renderProbe(id) {
      const p = WALL_PROBES[id];
      if (!p) return;
      btns.forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-wall-probe") === id)); });
      if (stamp) {
        stamp.textContent = p.verdict;
        stamp.className = "verdict-stamp" + (p.cls ? " " + p.cls : "");
      }
      if (ruleEl) ruleEl.textContent = p.rule;
      if (detailEl) detailEl.textContent = p.detail;
      pills.forEach(function (el) {
        el.classList.toggle("lit", p.layers.indexOf(el.getAttribute("data-wall-layer")) !== -1);
      });
    }
    btns.forEach(function (b) {
      b.addEventListener("click", function () { renderProbe(b.getAttribute("data-wall-probe")); });
    });
    renderProbe("env");
  }

  // 18. Get Started — Interactive 3-Switch Setup Command Configurator
  const setupCfg = document.getElementById("setup-configurator");
  if (setupCfg) {
    const cfg = { source: "git", opencode: "live", modeb: "local" };
    const outCode = document.getElementById("setup-cmd-out");
    const outLabel = document.getElementById("setup-cmd-label");

    function buildSetupCmd() {
      const lines = [];
      if (cfg.source === "git") {
        lines.push("# 1. Install Linux bubblewrap & git, then clone upstream (no fork/star needed)");
        lines.push("sudo apt-get update && sudo apt-get install -y bubblewrap git");
        lines.push("git clone https://github.com/HimanshuPathak2725/opencode-meta-harness.git");
        lines.push("cd opencode-meta-harness");
      } else {
        lines.push("# 1. Download & SHA-256 verify standalone non-Git release tarball");
        lines.push("curl -fsSLO https://github.com/HimanshuPathak2725/opencode-meta-harness/releases/download/v0.8.3/opencode-meta-harness-v0.8.3.tar.gz");
        lines.push("curl -fsSLO https://github.com/HimanshuPathak2725/opencode-meta-harness/releases/download/v0.8.3/SHA256SUMS");
        lines.push("sha256sum -c SHA256SUMS && tar -xzf opencode-meta-harness-v0.8.3.tar.gz");
        lines.push("cd opencode-meta-harness-v0.8.3");
      }
      lines.push("");
      lines.push("# 2. Install cryptography in an external virtualenv (PEP 668 safe, keeps workspace clean)");
      lines.push("python3 -m venv ~/.venvs/omh && source ~/.venvs/omh/bin/activate");
      lines.push("export PYTHONDONTWRITEBYTECODE=1");
      lines.push('python3 -B -m pip install --no-cache-dir "cryptography>=42.0.0"');
      lines.push("");
      lines.push("# 3. Mandatory human anti-TOFU bootstrap (creates local Ed25519 keys & Membrane 3 store)");
      if (cfg.modeb === "prs") {
        lines.push("python3 -B scripts/bootstrap-workspace.py --github-user <your-github-handle>");
      } else {
        lines.push("python3 -B scripts/bootstrap-workspace.py");
      }
      lines.push("");
      lines.push("# 4. Verify workspace invariants, bwrap isolation, crypto stores & automated tests (360 in v0.8.3)");
      const envPrefix = cfg.opencode === "headless" ? "HARNESS_SKIP_LIVE_OPENCODE=1 " : "";
      const verifyFlag = cfg.source === "tarball" ? " --strict --standalone-no-git" : " --strict";
      lines.push(envPrefix + "bash scripts/verify-workspace.sh" + verifyFlag);

      if (outCode) outCode.textContent = lines.join("\n");
      if (outLabel) {
        outLabel.textContent =
          (cfg.source === "git" ? "Git Clone" : "Verified Tarball") + " · " +
          (cfg.opencode === "live" ? "Live OpenCode V2" : "Headless / CI") + " · " +
          (cfg.modeb === "prs" ? "Mode B Draft PRs Enabled" : "Local Engineering & Research");
      }
    }

    setupCfg.querySelectorAll("[data-cfg-key]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const k = btn.getAttribute("data-cfg-key");
        const v = btn.getAttribute("data-cfg-val");
        cfg[k] = v;
        const grp = btn.closest(".seg-group");
        if (grp) {
          grp.querySelectorAll("button").forEach(function (b) {
            b.setAttribute("aria-pressed", String(b === btn));
          });
        }
        buildSetupCmd();
      });
    });
    buildSetupCmd();
  }

  // 19. Contributing — Interactive "Which Surface Did You Edit?" Pre-PR Flight Check
  const flightBox = document.getElementById("pr-flight-check");
  if (flightBox) {
    const checks = flightBox.querySelectorAll("input[data-surface]");
    const outPre = document.getElementById("flight-cmd-out");
    const alertBox = document.getElementById("flight-alert");

    function updateFlight() {
      const sel = {};
      checks.forEach(function (c) { sel[c.getAttribute("data-surface")] = c.checked; });
      const lines = ["export PYTHONDONTWRITEBYTECODE=1"];
      if (sel.scripts) lines.push("python3 -B scripts/update-script-integrity.py  # re-hash 42 scripts");
      if (sel.policy) lines.push("python3 -B scripts/sync-permissions.py --apply && python3 -B scripts/sync-permissions.py --check");
      if (sel.benchmarks) lines.push("python3 -B scripts/run-benchmark.py pin-suite && python3 -B scripts/run-benchmark.py validate-suite --check-starter-fails");
      if (sel.site) lines.push("node site/build.mjs --check");
      lines.push("python3 -B scripts/check-workspace.py");
      if (!sel.policy) lines.push("python3 -B scripts/sync-permissions.py --check");
      lines.push("python3 -B scripts/check-scripts.py");
      if (!sel.governed) lines.push("python3 -B scripts/check-active-drift.py");
      lines.push("python3 -B -m unittest discover -s tests -t .");
      lines.push("git status --short  # confirm zero *.pub, local-contributor.json, or __pycache__");

      if (outPre) outPre.textContent = lines.join("\n");
      if (alertBox) {
        alertBox.style.display = sel.governed ? "block" : "none";
      }
    }
    checks.forEach(function (c) { c.addEventListener("change", updateFlight); });
    updateFlight();
  }
})();
