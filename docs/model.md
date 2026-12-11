# Compromise model (v1.5, experimental)

## v1.5 (2026-12-12)

Changes:
- Data: two real home PCs of the author added as clean machines (Maciste, DESKTOP-BI7SQ2I; collector packages);
  Splunk attack_data logs of 20 MB or more merged into their recordings (639 recordings, was 612); BOTS v1
  attacked hosts we8105desk (Cerber ransomware victim) and we1149srv (attacked web server). The ~1,760 other
  BOTS v1 "hosts" are generated servers with near-identical logs and were not used. Everything was re-extracted
  on the notebook (13 M events); see docs/STATE.md for commands and locations.
- Smoking guns (`training/guns.py`): 206 candidates (Sigma critical, or high with a hack-tool or credential-theft
  title); 198 shipped after dropping rules seen on any clean machine. The ATT&CK credential-access tag criterion
  of the unshipped 296-rule list was dropped: it admitted generic rules that fired on clean BOTS workstations and
  lifted one to COMPROMISED in cross-validation.
- Evaluation (`training/evaluate_cv.py`): verdicts with guns are fold-honest (a gun rule counts for a fold only
  if it fired on none of that fold's training clean machines), plus per-dataset detection and the train-vs-CV gap.

Results (out-of-fold, 9 folds; 36 clean machines, 46 whole attacked hosts):

| | v1.4 (as reported) | v1.5 |
|---|---|---|
| Clean machines COMPROMISED | 0 / 34 | 0 / 36 |
| Clean machines UNCLEAR or worse | 2 / 34 | 4 / 36 |
| Whole attacked hosts UNCLEAR or worse | 28 / 44 | 31 / 46 |
| Whole attacked hosts COMPROMISED | 13 / 44 | 21 / 46 |
| F1 whole hosts vs clean machines (UNCLEAR+) | 0.76 | 0.77 |
| F1 all attack samples vs clean (UNCLEAR+) | 0.77 | 0.66 |
| Clean 1-24 h windows UNCLEAR or worse | | 6 % |

The v1.4 column was measured in an earlier environment with a looser gun evaluation. Re-running the v1.4 data
with the current code gave 29 / 44 and 17 / 44 hosts, 3 / 34 clean UNCLEAR, 0 / 34 COMPROMISED, sample F1 0.77
with 19.6 % of clean windows UNCLEAR or worse, against 6 % now. Thresholds are chosen per fold, so counts move
by about two hosts between runs with a different fold layout. Both new clean PCs score NO SIGNS when held out
(raw model output 0.03 and 0.006). Full table, per-dataset numbers and next steps: docs/STATE.md.

## v1.4 (2026-12-08)

Changes:
- Data: Splunk Boss of the SOC v2 and v3 (CC0) added as a ninth fold: 7 attacked Windows hosts and 9 clean
  workstations of the same simulated company, up to four weeks of Sysmon and Security logs per host. Read
  straight from the Splunk buckets (`training/bots_pass.py`, `training/bots_convert.py`). COMISET
  desktop-mh88805 relabeled as attacked (it ran Atomic Red Team: Mimikatz over PsExec, gsecdump, reg save SAM).
  34 clean machines in total.
- Rules: WCS-047 (boot configuration change) is medium when the parent is a program under Program Files that
  is not a shell (Deep Freeze); WCS-060 no longer treats WOW64 call traces into LSASS as unbacked code.
- Smoking guns (`wcs/data/smoking_guns.json`): 190 Sigma rules for hack tools and credential theft (level
  critical, or high with a hack-tool or credential-theft title). Rules that fired on any clean machine are left
  out (Covenant launcher, SysmonEnte). A hit lifts the verdict one step: NO SIGNS to UNCLEAR, UNCLEAR to
  COMPROMISED. One rule alone never turns a machine with no other signs into COMPROMISED.

Results (out-of-fold, 9 folds, model plus smoking guns):

| | v1.3 | v1.4 |
|---|---|---|
| Clean machines called COMPROMISED | 0 / 26 | 0 / 34 |
| Clean machines UNCLEAR | 2 / 26 | 2 / 34 (GitHub runner, one BOTS v2 workstation) |
| Whole attacked hosts UNCLEAR or worse | 18 / 36 | 28 / 44 |
| Whole attacked hosts COMPROMISED | 3 / 36 | 13 / 44 |
| BOTS hosts (new fold, never trained on) | - | 7 / 7 flagged, 6 / 7 COMPROMISED |
| F1, all attack samples vs clean (UNCLEAR+) | 0.66 | 0.77 |
| F1, whole hosts vs clean machines (UNCLEAR+) | 0.67 | 0.76 |

F1 at the COMPROMISED level stays low (0.21 over all samples, 0.46 over whole hosts): the COMPROMISED
threshold sits above every clean machine seen in validation, by design.

Leave-one-out check of the smoking-gun list: if a clean machine had not been used to drop noisy rules, one of
34 (the lab VM with deliberate PsExec admin work) would have been hit by a gun rule. Because a gun only lifts
the verdict one step, that machine would still have been UNCLEAR, not COMPROMISED.


## v1.3 (2026-12-08, morning)

v1.2 plus whole attacked machines, so the model also learns from complete logs of hacked hosts, not only
from short single-technique captures:

- **OTRF compound campaigns** (MIT): APT29 evaluation day 1 and 2 (4 hosts each), APT3 with Empire (4 hosts)
  and CALDERA (1 host), seven Metasploit LSASS credential-dumping campaigns. 20 attacked hosts, all their logs.
- **ATLASv2** (Riddle et al. 2024, two Windows 7 hosts): four days of normal work per host (2 clean machines)
  and 16 attack scenarios on the fifth day. Each attack export starts with a cleared Security log from the
  capture procedure; those events are dropped, like in Atomic-EVTX.
- Two new folds: "Whole-host campaigns" and "ATLASv2" (the ATLASv2 attacks are tested together with the
  benign days of the same hosts).

Results, out-of-fold (8 folds):

| | v1.2 | v1.3 |
|---|---|---|
| Clean machines called COMPROMISED | 0 of 24 | **0 of 26** |
| Clean machines UNCLEAR | 1 | 2 (GitHub runner; one COMISET PC) |
| Whole attacked machines UNCLEAR or worse | | 18 of 36 |
| Whole attacked machines COMPROMISED | | 3 of 36 |
| F1 on whole machines, UNCLEAR or worse = detected | | 0.64 |
| F1 on all samples, UNCLEAR or worse = detected | 0.63 | 0.66 |
| COMISET red-team PC (8 fold models) | mostly NO SIGNS | UNCLEAR in 3 of 8 |

The F1 target of 0.90 is still out of reach without calling clean machines compromised.


## v1.2 (2026-12-08)

Same model type and verdicts as v1. The scanner shows a suspicion score 0-100 instead of the raw model
output: a monotone mapping that puts the UNCLEAR threshold at 50 and the COMPROMISED threshold at 90. The raw
output is not a probability (clean machines often reach 0.99), so it is no longer shown as a percentage.

Changes since v1:

- **Atomic-EVTX capture artefact removed.** Every Atomic-EVTX recording starts with cleared logs, so "log
  cleared" identified that dataset. Adversarial validation (predict the source dataset from the features) found
  it. Log-clear events are now dropped from those recordings, except for the log-clearing tests (T1070.001).
- **More clean machines, 10 -> 24:** 14 PCs from COMISET (a university computer lab, July 2022, no attacks,
  Sysmon; 8 days each), the lab VM after installing apps, user work, admin work and Windows Update, and a
  GitHub Actions runner (a Packer-built image whose history has log clears, Defender switched off, test
  signing and thousands of encoded PowerShell commands). Clean machines are spread over the 6 folds, so each
  is scored by a model that never saw it.
- **New held-out test: COMISET lab PC**, a Windows 10 machine attacked by a red team for 10 days (Remote Mouse
  exploit, Mimikatz, pass-the-hash, privilege escalation). Never used for training.
- **Density features:** most distinct rules / tactics inside any 10 min and 1 h window.
- **Rules:** `-EncodedCommand` is decoded and graded by what the script contains (WCS-042, WCS-081).

### Results (out-of-fold; F1 counts attack recordings vs clean machines and 1-24 h windows)

| | v1 | v1.1 | v1.2 |
|---|---|---|---|
| Clean machines called COMPROMISED | 1 of 8 | 1 of 8 | **0 of 24** |
| Clean machines UNCLEAR | 0 | 0 | 1 (GitHub runner, raw 0.995) |
| Clean 1 h windows UNCLEAR or worse | 5 % | | 3 % |
| Attacks UNCLEAR or worse | 45 % | 58 % | 46 % |
| Attacks COMPROMISED | 8 % | 10 % | 1 % |
| F1, UNCLEAR or worse counts as detected | 0.62 | 0.73 | 0.63 |
| F1, only COMPROMISED counts | 0.15 | 0.19 | 0.02 |
| Pooled AUC | | | 0.83 |
| COMISET attacked PC (6 fold models) | | | raw 0.90-0.995: UNCLEAR in 2 of 6, otherwise NO SIGNS |

Attacks flagged UNCLEAR or worse per dataset (v1.2): Atomic-EVTX 89 %, OTRF 59 %, Hayabusa 28 %,
EVTX-ATTACK-SAMPLES 12 %, EVTX-to-MITRE 11 %, Splunk 7 %.

What this means:

- The priority holds on every clean machine we have, including the deliberately attack-like ones (PsExec -s,
  procdump, certutil, Defender exclusion, image builds).
- It costs detection. Most attack recordings are single techniques (one `whoami`, one `certutil` download),
  and those look exactly like the admin activity in the clean set. No threshold separates them: at zero
  clean-machine false alarms only 15 % of attacks score higher than the worst clean machine.
- An F1 of 0.90 with zero false alarms on clean machines is out of reach with these features. Tuning the
  gradient boosting (more trees, smaller leaves, stronger L2) did not change the AUC (0.83 both).
- Tried after v1.2, not adopted: a command-line model (hashed character 3-5-grams of every process command
  line, logistic regression, stacked out-of-fold so the host model never sees scores on its own training
  attacks; `wcs/cmdline.py`, `WCS_CMD=1` in training). On its own it separates attack recordings from clean
  samples with AUC 0.73; added to the host model the pooled AUC went from 0.833 to 0.826 and clean machines
  stayed at 0 of 24 COMPROMISED. Kept in the code for later work, switched off.
- What should help next: scoring process chains instead of whole-machine counts (one malicious chain should
  not be diluted by weeks of normal activity), a command-line model, and signer/path context for the actor
  of LSASS access, remote threads and persistence.

# v1

Status 2026-12-07, evening: v1 replaces v0. Goal: **a clean computer must not be called
compromised**, even at the cost of missing attacks. The scanner now gives three verdicts from the model:

| Verdict | Model score | Meaning |
|---|---|---|
| COMPROMISED | ≥ 0.999 | above every clean sample seen in validation |
| UNCLEAR | 0.990 – 0.999 | signs that also occur on clean machines; review findings |
| NO SIGNS OF COMPROMISE | < 0.990 | |

The rule verdict is still printed, labelled as uncalibrated.

## v1 changes

- **Noisy built-in rules fixed** (found by running all rules over the clean machines): LSASS access by
  installed software (AV, updaters, Process Explorer) is medium unless the call trace shows a dump;
  unbacked-code access by JIT runtimes opening themselves ignored; remote threads and Sysmon 25 from installed
  programs medium; Run/COM keys written by Office Click-to-Run, msiexec, TrustedInstaller ignored and by other
  installed programs medium; GPO status keys ignored; "renamed binary" only for binaries attackers rename
  (cmd, powershell, rundll32, certutil, psexec…), not electron.exe -> code.exe; built-in WMI consumers
  ignored; tunnelling-tool names matched as file names (mobsync.exe no longer matches "ncat").
  High/critical hits on the clean machines: ~360,000 -> ~7,000. Detection on EVTX-ATTACK-SAMPLES 82 % -> 81 %.
- **New data: Atomic-EVTX** (arniki/atomic-evtx): 1,064 Atomic Red Team tests (ART artefacts removed) plus
  clean logs **from the same Windows 10 machine**. Same environment on both sides, so the model cannot win by
  recognising the lab. Now 6 folds, 2,460 attack recordings, 8 clean machines.
- **RDP features removed** (`logon_rdp`, `rdp_session`): v0's top feature, a lab artefact.
- **Two thresholds**, both chosen inside the training part of each fold (inner leave-group-out): UNCLEAR at
  5 % false alarms on clean windows/machines, COMPROMISED above the highest clean score.
- **Faster pipeline**: re-extraction reuses cached Sigma hits (`WCS_SIGMA_CACHE`), 14 min instead of 53;
  feature aggregation runs on all cores, training + validation 5 min instead of 15.
- Tried and rejected: monotonic constraints (`WCS_MONO=1`, much lower detection), "rules never seen on clean
  machines" features (`WCS_NOVEL=1`, v0).

## v1 results (6 folds, test dataset and clean machines never seen in training)

| Sample | n | UNCLEAR or worse | COMPROMISED | Rules SUSPICIOUS+ | Rules COMPROMISED |
|---|---|---|---|---|---|
| attack alone | 2,460 | 47 % | 10 % | 78 % | 67 % |
| attack in clean logs | 4,920 | 43 % | 7 % | 98 % * | 88 % * |
| clean small slice | 320 | 1 % | 0 % | 5 % | 3 % |
| clean 1 h window | 225 | 5 % | 0 % | 39 % | 14 % |
| clean 6–24 h window | 105 | 11 % | 2 % | 71 % | 36 % |
| clean whole machine | 8 | 1 of 8 | 1 of 8 | 8 of 8 | 8 of 8 |

\* meaningless: the rules already flag the clean background alone.

AUC, attack hidden in clean logs vs large clean logs: 0.70 to 0.94 per fold (v0: 0.60 to 0.87). On the
Atomic-EVTX fold (same machine for attacks and clean) 0.94.

The one clean machine called COMPROMISED is win11-client-2023 (score 0.9996 when held out). Its logs contain
2,400 LSASS accesses by an Avast installer running from %TEMP% and Process Explorer from Downloads, which is
also what credential theft looks like. The lab VM (never in training): 0.22, NO SIGNS (rules: COMPROMISED).

**Reading:** false alarms on clean machines dropped a lot (rules 8 of 8 -> model 1 of 8), but the strict
COMPROMISED verdict now catches only about 7–10 % of attacks; UNCLEAR or worse catches about 45 %. The
balance will move only with more clean data from real, lived-in machines.

## Next

- **COMISET** (Zenodo 15375146, CC-BY): one month of Sysmon from a real university computer lab (~200 M
  benign events) plus a red-team lab with per-event labels. Not yet added.
- Attacks and clean logs from the lab VM (Atomic Red Team), in progress.

---

# v0 (first version, kept for reference)

## What it does

The model reads all events of one machine and returns a probability that the machine was attacked.
Rules still run and still produce the findings in the report; the model sits on top of them.

```
event ──► built-in rules + Sigma (all levels) ──► findings ─────────────► report
   │                                                 │
   └──► indicator flags (features.event_flags) ──────┴► per-event record ──► aggregate() ──► 124 features ──► model
```

- `wcs/features.py`: per-event indicator flags (60, e.g. Office spawning a shell, LSASS access from an
  unusual process, Run key written, event log cleared, failed logon) and the aggregation of one machine
  into a fixed vector: log-scaled flag counts, number of distinct rules per severity and per ATT&CK tactic
  (built-in and Sigma separately), failed logon statistics, discovery-command bursts.
- `wcs/ml.py`: inference in plain Python. No numpy or scikit-learn at runtime, so the .exe stays small.
  Checked against scikit-learn on 2,000 samples: largest difference 4e-16.
- `wcs/data/model.json`: 150 gradient-boosted trees (12 leaves each), 115 KB.

Deliberately **no volume features** (event count, number of channels, log size, time span). Attack datasets
are short captures and clean baselines are long logs; with volume features a model learns "small file =
attack".

## Data

| Role | Source | Recordings / machines | Events |
|---|---|---|---|
| attack | EVTX-ATTACK-SAMPLES (sbousseaden) | 278 files | |
| attack | EVTX-to-MITRE-Attack (mdecrevoisier) | 293 files | |
| attack | Hayabusa sample EVTX (YamatoSecurity + DeepBlueCLI folders only, the rest are copies) | 34 files | |
| attack | OTRF Security-Datasets, atomic/windows/*/host | 116 recordings | |
| attack | Splunk attack_data, attack_techniques + apt_simulations, Windows XML logs < 20 MB | 675 folders | |
| clean | NextronSystems evtx-baseline (win10, win11, win11-2023, win7, 2022, 2022-AD, 2022-Azure) | 7 machines | 4.9 M |
| clean, held out | Lab VM (collector bundle, Win11 26H2, Sysmon) | 1 machine | 19 k |

6.55 M events in total. Extraction (rules + Sigma at level low on every event) took 53 min on 4 cores.

Labels are per recording: everything in an attack recording counts as "attack", even background events
from other hosts in the same capture (OTRF, Splunk). That is label noise, accepted for v0.

### Samples

| Type | Label | What it is |
|---|---|---|
| attack alone | 1 | one attack recording |
| attack in clean logs | 1 | one attack recording merged with a random clean background (1 h / 6 h / 24 h window or a whole clean machine). This is the real use case: an attack buried in normal activity. 2 per recording. |
| clean whole machine | 0 | all logs of one clean machine |
| clean window | 0 | 1 h, 6 h, 24 h windows of a clean machine |
| clean slice | 0 | N consecutive events (10 to 30,000) of one channel. Mimics the small single-channel attack files. |

Weights: each attack dataset counts the same (Splunk would otherwise dominate); clean samples together
weigh as much as the attacks, 40 % whole machines, 40 % windows, 20 % slices.

## Validation

Leave-one-source-out, 5 folds. Each fold holds out **one whole attack dataset and one or two clean
machines**; "attack in clean logs" test samples use only the held-out clean machines as background. The
model never sees the test dataset, the test machines or their environment. The decision threshold is chosen
inside the training part (inner leave-group-out), not on the test fold.

Script: `training/train.py`. Raw predictions: `cv_predictions.csv` (not in the repo, regenerated by the
script).

## What the numbers say

### Per fold (AUC, 1.0 = perfect, 0.5 = coin flip)

| Held-out attacks | Held-out clean machines | All samples | Attack alone vs small clean slices | Attack in clean logs vs large clean logs |
|---|---|---|---|---|
| EVTX-ATTACK-SAMPLES | win10-client | 0.886 | 0.941 | 0.728 |
| EVTX-to-MITRE-Attack | win11-client | 0.853 | 0.799 | 0.634 |
| OTRF Security-Datasets | win11-client-2023 | 0.933 | 0.989 | 0.602 |
| Splunk attack_data | win2022-ad, win7-x86 | 0.888 | 0.862 | 0.655 |
| Hayabusa + DeepBlueCLI | win2022-evtx, win2022-azure | 0.916 | 0.925 | 0.867 |

The last column is the one that matters for the product, and it is weak (0.60 to 0.87).

### Detection and false alarms, all folds pooled

Share of samples flagged. For attacks higher is better, for clean samples lower is better.

| Sample | n | Model p ≥ 0.95 (shipped threshold) | Model p ≥ 0.5 | Rules SUSPICIOUS or worse | Rules COMPROMISED |
|---|---|---|---|---|---|
| attack alone | 1,396 | 52 % | 76 % | 63 % | 43 % |
| attack in clean logs | 2,792 | 59 % | 92 % | 98 % * | 83 % * |
| clean small slice | 280 | 0 % | 7 % | 2 % | 0 % |
| clean 1 h window | 59 | 20 % | 54 % | 64 % | 49 % |
| clean 6–24 h window | 37 | 27 % | 73 % | 89 % | 65 % |
| clean whole machine | 7 | **2 of 7** | 7 of 7 | **7 of 7** | **7 of 7** |

\* Meaningless on its own: the rules already flag the clean background alone.

The lab VM (never used in training): final model 0.69 (below threshold, "not compromised"); the five fold
models gave 0.51, 0.80, 0.89, 0.95, 0.99, so the result is unstable. The rules say COMPROMISED.

### Conclusions

1. **Rules alone cannot give a machine-level verdict.** Every clean machine is COMPROMISED by the current
   thresholds. Noisiest rules on clean machines: WCS-060 LSASS access (critical, 5 of 7 machines), WCS-062
   Registry persistence key (6 of 7, 167 k hits), WCS-052 unbacked memory access (7 of 7), WCS-050 renamed
   system program (6 of 7), WCS-032 WMI subscription, WCS-068 process tampering.
2. **The model is better at keeping clean machines clean** (2 of 7 vs 7 of 7) but then misses about 40 %
   of attacks. No threshold gives both good detection and few false alarms on whole machines.
3. **On small, focused logs (one attack capture vs a clean slice) it works well**, AUC 0.80 to 0.99.
4. **Shortcut risk.** The most important feature is `flag_rdp_session` (RDP logon events), followed by
   `sigma_max_sev` and `flag_logon_net_remote`. Lab attack captures often contain RDP sessions of the
   operator; the clean baselines rarely do. Part of what the model learned is "lab environment", not attack.
5. **Learning what is normal from clean machines did not help yet.** A variant that counted only rules never
   seen on the clean training machines (`WCS_NOVEL=1`) was worse on large logs (AUC 0.57 to 0.75), because
   each new clean machine brings its own unseen noise. With 6 training machines there is not enough to learn
   "normal" from.

## Why: the clean data

All 7 public clean machines are freshly installed lab VMs: software installs, audit policy changes, log
clearing, Defender configuration, Sysmon in trace mode. That is exactly what an attacker's persistence and
defense evasion look like. The lab VM is the same (setup script, collector run). A real, lived-in PC looks
different, and we have none.

## What would fix it (in order of value)

1. **Attack and clean from the same machines.** Run attack simulations (e.g. Atomic Red Team) on the lab VM,
   collect before and after. Same environment on both sides removes the "lab vs baseline" shortcut.
2. **Many more clean machines**, ideally real ones in normal use for weeks (friends, family, school), using
   the collector. Tens of machines, not 7. Logs can be shared without file contents.
3. **Fix the noisiest built-in rules** listed above (allowlists for Defender, VMware/VirtualBox tools,
   Azure agents, installers).
4. Then retrain; the pipeline is ready (`training/extract.py`, `training/train.py`).

## Assumptions

- Each attack recording is treated as "compromised" as a whole, including other hosts' background events.
- The 7 evtx-baseline machines are treated as not compromised. SigmaHQ tests its rules against this same
  baseline, so Sigma false-positive rates measured here are too optimistic.
- The built-in rules were tuned on EVTX-ATTACK-SAMPLES, so their features are optimistic on that fold.
- Splunk logs larger than 20 MB were skipped (download size).
- "Attack in clean logs" samples are synthetic (events from two different machines merged).

## Reproduce

```bash
pip install -r requirements.txt scikit-learn numpy pandas zipfile-zstd
# download data into /home/user/data (see the source list above; sources in project memory)
python training/extract.py /path/to/records      # ~1 h, 4 cores
python training/train.py /path/to/records out/   # ~15 min, writes out/model.json
cp out/model.json wcs/data/model.json
```
