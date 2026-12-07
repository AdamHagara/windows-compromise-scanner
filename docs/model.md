# Compromise model (v1, experimental)

Status 2026-12-07, evening: v1 replaces v0. Goal set by Adam: **a clean computer must not be called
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
also what credential theft looks like. Adam's VM (never in training): 0.22, NO SIGNS (rules: COMPROMISED).

**Reading:** false alarms on clean machines dropped a lot (rules 8 of 8 -> model 1 of 8), but the strict
COMPROMISED verdict now catches only about 7–10 % of attacks; UNCLEAR or worse catches about 45 %. The
balance will move only with more clean data from real, lived-in machines.

## Next

- **COMISET** (Zenodo 15375146, CC-BY): one month of Sysmon from a real university computer lab (~200 M
  benign events) plus a red-team lab with per-event labels. Being downloaded on the notebook (Zenodo is not
  reachable from the cloud).
- Attacks and clean logs from Adam's VM (Atomic Red Team), in progress.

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
| clean, held out | Adam's lab VM (collector bundle, Win11 26H2, Sysmon) | 1 machine | 19 k |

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

Adam's VM (never used in training): final model 0.69 (below threshold, "not compromised"); the five fold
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
defense evasion look like. Adam's VM is the same (setup script, collector run). A real, lived-in PC looks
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
