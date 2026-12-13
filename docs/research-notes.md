# Research notes: how to improve the compromise model

Literature and practice review, 2026-12-07. Scope: host-based compromise detection from Windows event logs
and Sysmon, provenance-graph detectors, low false-positive operation, domain shift, and data. Each approach is
judged against our constraints: small offline model, pure-Python inference packed into an .exe, few clean
machines (8 + lab VM, COMISET coming), strong domain shift between datasets, and the rule that a clean PC must
(almost) never be called COMPROMISED.

Current state for reference (docs/model.md, v1): gradient-boosted trees on ~120 aggregated per-host/window
features; COMPROMISED at score >= highest clean validation score, UNCLEAR at 5 % clean false alarms. Clean whole
machines: 1 of 8 COMPROMISED (win11-client-2023, Avast installer + Process Explorer touching LSASS). Attacks:
7-10 % COMPROMISED, ~45 % UNCLEAR or worse.

---

## 1. Recommendations, ordered by benefit / effort

| # | Recommendation | Effort | Expected benefit |
|---|---|---|---|
| 1 | Adversarial validation: drop or neutralise features that identify the dataset rather than the attack | low (hours) | fewer "lab artefact" wins, better transfer to real PCs |
| 2 | Context features: signer, path, prevalence of the acting process (fixes the Avast-type false positive) | low-medium | directly targets our only clean-machine false positive class |
| 3 | Honest thresholds: order-statistic / Neyman-Pearson threshold and a conformal "credibility" layer that downgrades out-of-distribution hosts to UNCLEAR | low | protects the "never call a clean PC compromised" rule under drift |
| 4 | Hard-negative clean data: COMISET plus scripted admin/installer/AV activity on the lab VM | medium | the largest single lever on the clean side; also raises the COMPROMISED catch rate once thresholds can move |
| 5 | Two-stage model: score process chains first, then the host = max chain score (ProblemChild / Nodlink style) | medium-high | attacks hidden in large clean logs stop being diluted by aggregation |
| 6 | Lightweight command-line model (hashed char n-grams + linear model; CmdCaliper as teacher) | medium | catches obfuscated/novel command lines that rules miss |
| 7 | Do **not** adopt provenance GNNs (Kairos, MAGIC, Flash, Orthrus) or an LLM as the detector | - | avoids months of work with poor portability and high false positives |

---

## 2. Approach-by-approach findings

### 2.1 Provenance-graph detectors (UNICORN, Kairos, MAGIC, Flash, Nodlink, ThreaTrace, Orthrus, Velox)

- **What they solve:** anomaly detection over full system provenance graphs (process/file/socket edges),
  trained on benign activity of the *same* host(s), with attack-path reconstruction.
- **Reality check (2025-2026):**
  - Bilot et al., *Sometimes Simpler is Better*, USENIX Security 2025: re-implemented eight SOTA PIDSs in one
    framework (PIDSMaker), found nine shortcomings; a simple neural network matched SOTA on 5 of 7 DARPA datasets
    while being faster. https://www.usenix.org/conference/usenixsecurity25/presentation/bilot ,
    https://ubc-provenance.github.io/PIDSMaker
  - *How Far Should We Need to Go: Evaluate PIDS in Industrial Scenarios* (arXiv 2603.22982, 2026): on real
    hosts, MAGIC, Flash and Nodlink exceeded 23 % FPR, Kairos < 12 %, Orthrus < 1 %. AUC dropped 26.8 % across
    hosts and 38 % across platforms. Semantic attributes (command lines, file names, IPs) helped most.
    https://arxiv.org/html/2603.22982v1
  - *Where the Numbers Come From* (arXiv 2609.33532, 2026): test-label checkpoint selection in Orthrus, Velox,
    ThreaTrace and MAGIC; max-of-validation thresholds make the false-alarm rate depend on validation size
    (one case: median FPs 2 -> 464 just by subsampling the validation day). https://arxiv.org/pdf/2609.33532
  - Orthrus (USENIX Security 2025) improves attribution: https://www.usenix.org/conference/usenixsecurity25/presentation/jiang-baoxiang
- **Needs:** continuous, complete audit telemetry (DARPA TC/OpTC style), days of benign history per host,
  GPU training, graph libraries (PyTorch Geometric).
- **Fit for us:** no. Our input is whatever logs a random PC happens to have (often no Sysmon), the model must
  generalise to unseen hosts without per-host training, and inference must stay pure Python. Two transferable
  lessons: (a) semantic attributes of processes matter most; (b) the threshold lesson in 2.4.

### 2.2 Process-chain scoring with prevalence (ProblemChild, NoDoze, DefendCLI)

- **ProblemChild** (Elastic/Endgame, arXiv 2008.04676): XGBoost per process-creation edge (parent/child names,
  signature, integrity, SYSTEM, user mismatch, entropy, TF-IDF of command line); edges weighted by the
  model, grouped with Louvain communities; community score = weight x (1 - prevalence of P(child|parent)).
  APT3 emulation: 50 k events -> 40 suspicious communities. FPR kept < 3 % via leave-one-out threshold;
  most FPs came from an admin machine running PowerShell automation. https://ar5iv.arxiv.org/html/2008.04676
  , productised as Elastic "Anomalous Windows Process Creation":
  https://www.elastic.co/guide/en/security/current/anomalous-windows-process-creation.html
- **NoDoze** (NDSS 2019): ranks alerts by how rare the surrounding provenance path is in historical data.
  https://www.ndss-symposium.org/ndss-paper/nodoze-combatting-threat-alert-fatigue-with-automated-provenance-triage
- **DefendCLI** (arXiv 2508.12553, 2025): command lines as process attributes, Sigma hits boost edge weights,
  PageRank rarity + Leiden communities; ~1.6-2.3x higher precision than Nodlink, including Windows Azure VMs.
  https://arxiv.org/html/2508.12553v2
- Community post-filtering cut Nodlink's FPR from ~25 % to ~10 % in the industrial study (2.1).
- **Fit for us:** high. Everything is computable from Sysmon 1 / Security 4688 which we already parse.
  Concrete path (recommendation 5): per-chain feature vector -> small GBT (same pure-Python runtime);
  host score = max over chains (plus count of chains above threshold). This removes the dilution problem in the
  "attack in clean logs" setting, where our AUC is 0.70-0.94. Prevalence tables (parent->child, image path,
  signer) can be built from COMISET + clean baselines and shipped as a JSON lookup (recommendation 2).

### 2.3 Context features that separate admin tools from attackers (recommendation 2)

- Our one clean-machine false positive is a legitimate installer and Process Explorer touching LSASS; ProblemChild's
  FPs were admin automation; LLM investigators over-react to "unusual names" (2.6). The common missing signal
  is *who* the actor is.
- Cheap features: Sysmon `Signed`/`Signature`/`SignatureStatus` (event 7, and image loads of the source process),
  path class of the actor (System32 / Program Files / %TEMP% / Downloads / user profile), whether the binary
  still exists and is Authenticode-signed by a known vendor (collector can check at scan time), global
  prevalence of the image name/hash in the clean corpus, LSASS access mask + call-trace (dbghelp/dbgcore =
  dump) already partly done in rules.
- Make the LSASS/credential features conditional: "LSASS access by unsigned or rare binary" vs "by signed AV /
  Sysinternals". This should push win11-client-2023 below the COMPROMISED threshold without touching real
  credential theft (Mimikatz, procdump of lsass, comsvcs MiniDump, which are rare or LOLBin-with-dump-args).

### 2.4 Thresholds, calibration and conformal rejection (recommendation 3)

- **Our current COMPROMISED threshold = highest clean validation score.** *Where the Numbers Come From* shows that
  this max-order-statistic threshold has a false-alarm rate that depends heavily on how many clean samples
  were seen. With 8 clean machines it says little about the real FPR.
- **Neyman-Pearson umbrella algorithm** (Tong, Feng, Li 2018; Tong et al., arXiv 1802.02557): choose the k-th
  order statistic of held-out clean scores so that P(FPR > alpha) <= delta. It needs at least
  n >= log(delta) / log(1 - alpha) *independent* clean samples: 299 for alpha = 1 %, delta = 5 %; 2,995 for
  alpha = 0.1 %. Windows from the same machine are not independent, so count machines (or at least days).
  Practical use: report the guarantee we actually have, and use it as a target for how much clean data to
  collect. https://arxiv.org/abs/1802.02557v4
- **Conformal evaluation / TRANSCENDENT** (Barbero et al., IEEE S&P 2022): compute a p-value of a new sample's
  nonconformity against a calibration set; low *credibility* = the sample is unlike training data (drift), so
  reject the confident verdict. Classifier-agnostic, worked with GBDT on Windows PE (EMBER); the inductive
  variant (ICE) only needs one calibration split. https://arxiv.org/pdf/2010.03856
- **Fit for us:** very high, pure Python. Plan: (a) per class, store calibration nonconformity scores
  (e.g. 1 - p for attacks, p for clean, or distance to nearest training vectors in leaf-embedding space);
  (b) if a host is COMPROMISED but its credibility against the attack calibration set is low, or it is far
  from all training data, output UNCLEAR with the reason "unlike anything in training". This is the formal
  version of "when in doubt, say UNCLEAR". Also log the rejection rate on real scans as a drift alarm.
- Related: conformal sets with limited false positives (arXiv 2202.07650), O-RAN conformal false-alarm control
  (ICML 2026, https://icml.cc/virtual/2026/78428) confirm the direction but add nothing we need beyond the above.

### 2.5 Domain shift between datasets (recommendation 1)

- Our attack recordings and clean machines come from different labs, Windows versions, audit policies and
  capture lengths; the model can win by recognising the source (as RDP features did in v0).
- Malware-drift literature: adversarial domain adaptation (arXiv 2407.13918), test-time adaptation (MADCAT,
  arXiv 2505.18734), label-free drift adaptation (LFreeDA, arXiv 2511.14963). All assume neural feature
  extractors and a stream of unlabelled target data; too heavy for us and our features are hand-made anyway.
  https://arxiv.org/html/2407.13918v2 , https://arxiv.org/pdf/2511.14963
- **Cheap equivalent: adversarial validation.** Train a classifier to predict the *source dataset* (or
  "lab capture vs lived-in machine") from the same features, using only clean samples and, separately, only
  attack samples. Features with high importance for source prediction but no attack meaning are artefacts;
  drop them or replace with normalised versions (rates per 1,000 events, presence instead of counts,
  ratios to the host's own baseline). Re-run CV and keep the change only if the "attack in clean logs" AUC
  holds and clean false positives drop. Also keep the existing leave-one-source-out CV: it is the right
  protocol (the PIDS audit papers show most inflated results come from weaker protocols).
- Our "attack in clean logs" mixing is a form of domain mixing (attacks injected into real backgrounds) and
  matches what LMDG and SAGA do at larger scale; keep and extend it (more backgrounds from COMISET).

### 2.6 LLMs on logs

- *Benchmarking LLMs for Attack Investigations* (AuditBench, arXiv 2606.10281, 2026): GPT-5, Gemini 2.5,
  Llama 4 on Windows procmon + OpTC. Models were over-suspicious: on OpTC benign chunks some flagged ~80 %
  (Gemini 2.5 Pro 116 of 145). Explanations of true positives were good (3.8-4.6/5). Errors overlapped little
  between models. https://arxiv.org/pdf/2606.10281
- Survey: *LLM-based event log analysis techniques* (arXiv 2502.00677). https://arxiv.org/pdf/2502.00677
- **Fit for us:** not as the detector (offline .exe, false positives, cost). Possible later as an *optional*
  online "explain these findings" step in the report, never as the verdict.

### 2.7 Command-line representation (recommendation 6)

- **CmdCaliper** (arXiv 2411.01176, CyCraft 2024): command-line embedding models (small 30 M parameters),
  CyPHER dataset of 28.5 k similar command pairs; malicious command detection AUC 0.869 vs 0.800 for a generic
  embedding. BSD licence, https://github.com/cycraft-corp/CmdCaliper , https://arxiv.org/html/2411.01176v1
- 30 M parameters is too big for our pure-Python runtime. Practical variant: hashed character 3-5-gram
  features of command lines (fixed 2^14 buckets) + logistic regression or a small GBT, trained on attack
  command lines from our datasets vs COMISET clean command lines; optionally distil from CmdCaliper offline.
  Output per process = suspiciousness score, feeding the chain model (2.2). ProblemChild used TF-IDF n-grams
  the same way.

### 2.8 Data: more and harder clean data (recommendation 4)

- Every paper above that ran on real hosts reports the same failure mode: benign but rare admin activity
  (automation, installers, AV, IT tools). Our only clean-machine FP is that type.
- Sources:
  - **COMISET** (already downloaded on the notebook): a month of real lab Sysmon. Use machines as independent
    clean units for the NP threshold (2.4) and as backgrounds for attack mixing.
  - **Hard negatives on the lab VM**: script a "busy admin" day: install/uninstall common software (7-Zip,
    Chrome, VS Code, Avast/Defender scans, Office), Sysinternals (procexp, procmon, autoruns), PowerShell admin
    scripts, scheduled tasks, winget/choco, RDP from another VM, GPO refresh. Label as clean.
  - **LMDG** (arXiv 2508.02942, 2025): open-source benign-activity engine (scheduled user sessions running
    behaviour scripts on Windows VMs) used for a 25-day, 25-VM dataset. Its benign engine could drive our VM.
    https://arxiv.org/html/2508.02942v1
  - **SAGA** (arXiv 2411.13138): synthetic audit-log generation for APT campaigns, mixing attack and benign
    traces; Microsoft's AI-assisted synthetic attack logs (2026) for detection engineering. Useful ideas for
    mixing, but synthetic benign data cannot replace real lived-in machines.
    https://arxiv.org/pdf/2411.13138 ,
    https://www.microsoft.com/en-us/security/blog/2026/05/12/accelerating-detection-engineering-using-ai-assisted-synthetic-attack-logs-generation
- Label noise on the attack side (background events in OTRF/Splunk recordings): weak supervision with rules as
  labelling functions (Snorkel, https://arxiv.org/pdf/1812.00417) is possible, but a cheaper first step is to
  keep only events from the attacked host / attack time window, as LMDG's process-tree labelling does.

---

## 3. What not to do (and why)

- **Provenance GNNs / transformers**: need per-host benign training and complete telemetry, lose 27-38 % AUC
  across hosts, and the best-audited ones still show leakage-inflated numbers. A simple model plus semantic
  features is competitive (Bilot et al. 2025).
- **LLM verdicts**: over-suspicious on benign data, not offline.
- **Deep domain adaptation**: designed for neural feature extractors with streams of unlabelled target data.
- **Lowering the COMPROMISED threshold before more clean machines exist**: the NP bound says 8 machines cannot
  support a strict FPR guarantee; move the threshold only after COMISET/VM clean data raise the count.

## 4. Suggested order of experiments

1. Adversarial validation on the current feature table (no re-extraction needed; uses cached features).
2. Add signer/path/prevalence features for LSASS, remote-thread, persistence actors; re-train; check
   win11-client-2023 and the attack catch rate.
3. Conformal credibility + NP threshold report in `training/train.py`; ship calibration scores in model.json.
4. Add COMISET + VM hard negatives; re-compute thresholds by machine count.
5. Prototype chain-level model on Sysmon 1 / 4688 data; compare "attack in clean logs" AUC with v1.
6. Command-line n-gram model as an input to step 5.

---

## 5. General ML best practice for our tabular GBT model

Sources: TabArena living benchmark (arXiv 2506.16791, 2025-2026, https://arxiv.org/html/2506.16791v4),
*Tabular Data: Is Deep Learning all you need?* (arXiv 2402.03970), Confident Learning / cleanlab
(arXiv 1911.00068), InterpretML EBM (arXiv 1909.09223).

| # | Practice | Status in wcs | Action | Effort |
|---|---|---|---|---|
| G1 | Nested, group-aware CV (hold out whole datasets/machines) | done (leave-one-source-out, inner thresholds) | keep; add repeated runs with different seeds and bootstrap CIs **by machine**, so we know if a change is noise | low |
| G2 | Optimise the metric we ship | trees tuned on log-loss | tune on recall at a fixed clean-FPR (or partial AUC at FPR <= 1 %) inside inner folds; small Optuna search (depth, leaves, learning rate, min samples per leaf, subsampling) | low-medium |
| G3 | Ensembling | single GBT | bag 5-10 GBTs with different seeds/subsamples and average; optionally add a logistic regression. TabArena: tuning + post-hoc ensembling is what gets models to their best. Inference stays pure Python (more trees) | low |
| G4 | Learning curves | none | plot clean FPR and attack recall vs number of clean machines / attack datasets; tells us how much COMISET is worth before we spend time | low |
| G5 | Label-noise audit | known noise (background events in attack recordings) | confident learning (cleanlab) on out-of-fold predictions: list attack recordings the model calls clean with high confidence, inspect, relabel or drop | low |
| G6 | Explainability check | feature importances | SHAP / permutation importance on held-out folds; any top feature that is a lab artefact goes to adversarial validation (rec. 1) | low |
| G7 | Strong offline baseline | none | TabPFN v2 (fits our size: < 10 k samples, < 500 features) as a benchmark only; if it is clearly better, distil it into GBT via soft labels. Not shippable (PyTorch) | low-medium |
| G8 | Glass-box alternative | - | Explainable Boosting Machine: additive per-feature curves, accuracy close to GBT, trivial pure-Python inference, and the report can say *why* (top contributing features). Worth one CV run | medium |
| G9 | Imbalance | group weights | keep weights; avoid SMOTE / synthetic oversampling of aggregated features (creates impossible hosts) | - |
| G10 | Calibration | thresholds only | isotonic on out-of-fold scores if we ever show a probability; for verdicts the threshold work (rec. 3) matters more | low |

Recommended order: G1 + G4 first (they make every later comparison trustworthy), then G5, G3, G2, G6;
G7/G8 as one-off experiments.

---

## 6. IEEE Xplore pass (2026-12-13, via institutional access)

Searched IEEE Xplore (full text via the university network) for host-based detection from Windows event logs /
Sysmon, log-window and sequence models, and downloadable host-log datasets. About 25 papers were read at
abstract/method level; PDFs are kept locally only (not in this repo). Honest summary: **IEEE has almost no
downloadable Windows host-log data with benign + attack**; most papers use a self-made, unreleased dataset.

### 6.1 Methods worth trying

| Idea | Source | Why it matters for us | Effort |
|---|---|---|---|
| **Per-log self-supervised next-token model, alert = max anomaly score in a rolling 10-minute window** | Windows Event Log NLP + transformer, ICMCIS 2021 (doi 10.1109/ICMCIS52405.2021.9486307) | Directly addresses "short attack lost in a long log": the host score is the max over short windows, not an average over the whole log. Trained on the benign logs of the machines, cross-entropy per event as anomaly score; event text tokenised word-by-word, IP octets split, timestamps bucketed. Reported near-perfect precision/recall on an emulated network (39 Windows hosts, EternalBlue + botnet), so treat as optimistic. | medium |
| **Window-level max aggregation for our GBT**: score fixed windows (e.g. 10 min / 200 events) and take host score = max (or top-k mean) of window scores, next to the whole-host features | same paper; ProblemChild idea in section 2.2 | Cheap first step before any neural model; reuses existing features per window. Needs per-window labels = attack-time windows only. | low-medium |
| **Privilege Transition Graph**: score short time-ordered logon paths (4624/4648/4672) by per-identity rarity, global Markov sequence abnormality, propagation index | PTG, 2026 (doi n/a in notes; IEEE 11633950) | Lateral-movement signal from Security logs only, no Sysmon needed; Markov-chain abnormality over logon-type sequences is a small, pure-Python feature. | low-medium |
| **Command-line tokenised into semantic patterns** (lightweight, no pretraining) | Detecting LOLBins Abuse Using Pattern Recognition, 2026 (IEEE 11819939); LOLWTC word-embedding CNN 2023 (IEEE 10262997) | Supports section 2.7: pattern tokens ("encoded-arg", "url", "base64", "download-cradle") as features beat per-binary hand engineering. | low |
| **Rule-filtered provenance graph**: filter Sysmon with open Sysmon-modular/Sigma rules first, only then build the graph | GAT + spectral features, IEEE TDSC 2026 (IEEE 11535000) | Confirms our approach (rules as a filter before ML). Reports 0.36 % FPR on its own CALDERA data. Graph model itself not recommended (see section 3). | - |
| **Benign-activity emulator for hard negatives**: AutoItX scripts driving browsers, native apps, file operations | Profile-Agnostic User Activity Emulator for Windows Malware Sandboxes, 2026 (IEEE 11780167; demo https://its.id/user_behaviour_demo) | Another option, besides LMDG, to generate lived-in clean activity on the lab VM. | medium |

### 6.2 Datasets mentioned in the IEEE papers

| Dataset | Access | Verdict |
|---|---|---|
| CSU Ransomware Data (CSCRC-SCREED), 413 k Sysmon events as 19 pre-computed features, 302 k benign / 111 k ransomware | GitHub `CSCRC-SCREED/CSURansomware-Data` returned 404 on 2026-12-13 | Features only, ransomware only, link dead. Not usable. |
| Kellect4APT (used by "Apt Shield", IEEE 11794355) | No source found by GitHub search; the paper gives no link | Unverified. Not usable until a download location is found. |
| MSL-DeepAPT multi-source set (Windows Security 450 GB, NetFlow, EDR, CloudTrail) | Paper says "released dataset" but gives no link | Unverified. Likely not usable. |
| TDSC 2026 CALDERA Sysmon graphs (IEEE 11535000) | "Supplementary downloadable material" at doi 10.1109/TDSC.2026.3695911 (IEEE login/VPN only) | Possible: raw Sysmon of APT29 / APT3 / exfiltration runs, but 4 attack scenarios only and graph-oriented; check later if more attack data is needed. |
| CyberVAN emulated network (ICMCIS 2021 paper) | Not released | No. |
| Atomic Red Team command-line sets | github.com/redcanaryco/atomic-red-team | Already known; attack-side only. |

No new benign-heavy Windows host dataset was found on IEEE. Clean data remains the bottleneck; the better routes
stay COMISET, GAMBiT E02P01 and scripted benign activity (LMDG / the emulator above).
