# Project state (read this first)

Short handover for the next work session. Details: docs/model.md (model history), docs/DATA_SOURCES.md
(datasets, licenses, rejected sources), docs/research-notes.md (ideas).

## Current model: v1.7 (2026-12-13)

v1.6 plus the GAMBiT dataset (IEEE DataPort, CC BY 4.0): one attacked-network fold, the attacked hosts cut at the
first attacker command, their own pre-attack logs added as clean machines (`out_G`, `metrics_G.md`). 10 folds.

| | v1.6 model + guns | v1.7 model + guns (shipped) |
|---|---|---|
| Clean machines COMPROMISED | 0 / 44 | 0 / 54 |
| Clean machines UNCLEAR or worse | 7 / 44 | 4 / 54 |
| Attacked hosts UNCLEAR or worse | 35 / 46 | 32 / 50 |
| Attacked hosts COMPROMISED | 17 / 46 | 14 / 50 |
| F1 hosts (UNCLEAR+) | 0.80 | 0.74 |
| F1 samples (UNCLEAR+) | 0.67 | 0.74 |
| Pooled CV AUC / train AUC (gap) | 0.852 / 0.904 (0.052) | 0.856 / 0.903 (0.047) |

- The sets differ (GAMBiT adds 4 attacked and 10 clean hosts, of which the attacked ones are hard: 1 of 4 flagged
  held out), so the rows are not paired. Gates passed: no clean machine COMPROMISED, gap smaller, CV AUC higher.
  Trade-off: fewer false alarms on clean machines (16 % -> 7 % at UNCLEAR) at the cost of fewer whole attacked hosts flagged.
- GAMBiT fold AUC 0.903. Shipped thresholds: UNCLEAR 0.8864, COMPROMISED 0.9986, guns re-finalized (198 kept, 8 dropped for clean hits).

## Candidate v1.8 (GAMBiT E02P32 + valid lab-VM pairs), not shipped (2026-12-13)

`out_H`, `metrics_H.md`: v1.7 data plus GAMBiT participant E02P32 (attacked domain controller after the first RDP login,
four pre-attack hosts as clean machines) and 11 valid lab-VM attack twins with 3 clean twins (Defender on).

| | v1.7 model + guns | candidate model + guns |
|---|---|---|
| Clean machines COMPROMISED | 0 / 54 | 1 / 58 (pre-attack E02P32 domain controller) |
| Clean machines UNCLEAR or worse | 4 / 54 | 7 / 58 |
| Attacked hosts UNCLEAR or worse | 32 / 50 | 41 / 62 |
| Pooled CV AUC / train AUC (gap) | 0.856 / 0.903 (0.047) | 0.848 / 0.897 (0.049) |

- Gate failed (a clean machine COMPROMISED, CV AUC lower), so v1.7 stays shipped.
- Held-out lab-VM pairs fold AUC 0.27: the scripted chains on a lived-in VM with Defender on are not separable from the
  clean twin's admin activity by the aggregated features (the clean twin runs the same background load). 8 of 11 attack
  twins stay NO SIGNS. Window-level scoring is the open question for them.
- The E02P32 attacker only used a domain controller (RDP at 16:18 EST); its logs add one attacked host with few events.

## Window-level model with the valid lab-VM pairs (2026-12-13), not deployed

`training/window_model.py` on `out_H` folds (5-minute windows, leave-chain-out for the pairs, max/p90 thresholds from clean
machines of other folds). Within the lab VM the windows separate perfectly (leave-chain-out window AUC 0.999), but the
package maxima (0.96-0.99) sit below the clean-machine thresholds: 0 of 11 pair packages UNCLEAR, 11 of 58 clean machines
flagged at the p90 level, 1 COMPROMISED. The window score learns the VM image, not the attack; same conclusion as the
earlier window-max probe. Not deployed.

## Previous model: v1.6 (2026-12-12)

v1.5 plus eight DEDALE workstations (Winlogbeat, simulated users) as clean machines. Same 9 folds as v1.5; the
DEDALE clients are spread over the folds as held-out clean machines (`out_E`, `metrics_E.md`).

| | v1.5 model | v1.5 + guns | v1.6 model | v1.6 + guns (shipped) |
|---|---|---|---|---|
| Clean machines COMPROMISED | 0 / 36 | 0 / 36 | 0 / 44 | 0 / 44 |
| Clean machines UNCLEAR or worse | 3 / 36 | 4 / 36 | 6 / 44 | 7 / 44 |
| Attacked hosts UNCLEAR or worse | 28 / 46 | 31 / 46 | 25 / 46 | 35 / 46 |
| Attacked hosts COMPROMISED | 3 / 46 | 21 / 46 | 6 / 46 | 17 / 46 |
| F1 hosts (UNCLEAR+) | 0.73 | 0.77 | 0.65 | 0.80 |
| F1 samples (UNCLEAR+) | 0.63 | 0.66 | 0.64 | 0.67 |
| Pooled CV AUC / train AUC (gap) | 0.83 / 0.90 (0.07) | | 0.85 / 0.90 (0.05) | |

- Held-out: all 8 DEDALE clients and both additional own computers are NO SIGNS. Clean UNCLEAR+ machines: bots2 (4),
  bots3-jwortos-l, github-runner, lab-vm. The share of clean machines at UNCLEAR rose from 11 % to 16 %
  (thresholds are recomputed from CV every run; fold-layout noise is about +-2 hosts).
- Train fit: 41 / 46 hosts UNCLEAR+ and 24 / 46 COMPROMISED (no guns); held out 25 / 46 and 6 / 46.
- Per dataset UNCLEAR+ (model + guns): Atomic-EVTX 91 %, BOTS 100 %, campaigns 76 %, OTRF 71 %, Hayabusa 68 %,
  ATLASv2 62 %, EVTX-ATTACK-SAMPLES 45 %, Splunk 40 %, EVTX-to-MITRE 33 %.
- Hosts not flagged (11 / 46): 6 ATLASv2 scenarios, apt29 day 1 utica, apt29 day 2 nashua and scranton,
  apt3 empire acct001 and it001.
- Shipped: UNCLEAR threshold 0.920, COMPROMISED threshold 0.9957, 198 guns.
- DEDALE commands: `dedale_prep.py` (bz2 hours -> per-host parts), symlink `dedale_x` into `$R/train`, then the
  normal extract/train/evaluate steps. Source archive read by ranged requests; see docs/DATA_SOURCES.md.

## Missed hosts and process-edge scoring (2026-12-12, v1.6 + audit floor, no retraining)

`training/proc_extract.py` re-reads all 3271 extraction jobs (3 min on 8 cores) and keeps event-ID counts, time span and
every process creation (Sysmon 1, Security 4688) per recording; `training/procdata.py` groups them into units with the
train.py folds.
- Audit coverage of the 11 missed hosts: all log process creation. The six ATLASv2 scenarios have Sysmon 1 (36-74 events)
  and 4688 without command lines (180-390), 20-35 minute captures; apt29 day2 scranton has 102, apt3 it001 has 42. Only
  three OTRF excerpts are tiny: apt29 day1 utica 18, apt29 day2 nashua 12, apt3 empire acct001 14 process creations. The
  shortest clean machine has 45 (win11-client), the two own computers 78 and 157. So "key events not logged" explains 3 of 11.
- Shipped: `MIN_PROCESS_EVENTS = 25` in `wcs/ml.py`. Fewer process-creation events than that cannot give NO SIGNS: the
  verdict becomes UNCLEAR ("insufficient audit data", shown in CLI and report). `training/coverage_eval.py`: 3 attacked hosts
  lifted (hosts UNCLEAR+ 35 -> 38 / 46), 0 clean machines affected (0 / 44 below 25), COMPROMISED counts unchanged. The
  threshold sits between 18 and 45, so it rests on three hosts: treat it as a floor ("nothing to judge"), not as a detector.
- Process-edge model (`training/chains.py`, `chains_eval.py`): hashed linear model over unique (parent > command line)
  edges, weak labels, host score = mean of the top-K edge scores or best logon session, thresholds from nested inner CV.
  Leave-source-out AUC 0.56-0.68 over four settings (C 0.3 / 0.05 / 0.01, K 1 / 3 / 5, with and without parent/child
  names), 1-3 of 46 hosts at UNCLEAR with 1-5 clean machines UNCLEAR, 0 of the 11 missed hosts caught. Edges that look
  malicious in one dataset do not transfer to another, and the long clean logs (lab-vm, win2022-ad) always hold a high
  scoring edge. Not deployed.

## Paired lab-VM runs, first attempt INVALID (2026-12-12)

`vm/run-pairs.sh` (clean-used snapshot, network unplugged, Defender ON, admin-activity background, then the scripted chain):
all 12 attack packages of the first attempt (pair1-3) contain NO attack. The background script runs a Defender quick scan
and afterwards Defender blocked `Invoke-Chain.ps1` itself ("script contains malicious content", see
`test-runs/attack-logs/pair*-<chain>.log`), so the attack twins equal the clean twins. Consequences: the claims written
earlier today that whole-log scoring cannot separate these pairs, and the v1.7 candidate trained with them as a tenth fold
(`out_F`: clean lab-VM COMPROMISED, pairs-fold AUC 0.008), say nothing about attacks; they are discarded. The `labvm_pairs`
extraction hooks stay in extract.py/train.py for the corrected runs. v1.6 stays shipped.

## Lab-VM Atomic Red Team packages (2026-12-12, v1.6, never trained on)
Nine attack packages from the clean lab VM (execution, persistence, credential_access, discovery, defense_evasion,
lateral_remote, impact, anti_forensics, chain_small_intrusion) plus seven clean packages of the same VM, scanned
with the shipped model and guns (`wcs scan`, results in `~/Claude/datasets/vmtest`):
- Attack packages: 8 / 9 UNCLEAR (through smoking guns), 1 / 9 NO SIGNS (anti_forensics), 0 / 9 COMPROMISED.
- Clean packages: 7 / 7 NO SIGNS (scores 2-8 / 100).
- The model alone scores every package 0.005-0.006, like the clean ones: the log of the attacked VM is almost
  entirely the same clean baseline, so aggregate features hardly change. Not added as a training fold, since
  it would teach the image, not the attacks. Kept as an extra held-out check.

## Szechuan Sauce held-out check (2026-12-12, v1.6, never trained on)
Two whole attacked hosts from The Stolen Szechuan Sauce (DFIR Madness case 001): domain controller DC01 and
DESKTOP-SDN1RPT, logs extracted from the E01 images (`~/Claude/datasets/tools/e01_evtx.py`, dissect in
`~/Claude/datasets/venv_dissect`). Shipped model with Sigma: both UNCLEAR (50/100; raw model output 0.76 and
0.32), neither COMPROMISED. Only two hosts, no Sysmon, about 2 days of logs each: not added as training data,
kept as an extra held-out check. The search for further new data (Zenodo, GitHub, Hugging Face, Kaggle, Mendeley,
IEEE DataPort, arXiv) found no other public real-PC or EVTX source; see docs/DATA_SOURCES.md.

## More held-out checks (2026-12-12, v1.6, never trained on)
- Clean-ish real-looking PCs from public DFIR scenarios (Digital Corpora, event logs only, no Sysmon): Narcos
  Windows 10 PC 7 / 100 and Owl Windows 10 laptop 10 / 100, both NO SIGNS.
- Four scripted multi-stage intrusion chains that are not Atomic Red Team (`vm/attacks/Invoke-Chain.ps1`,
  `vm/run-chains.sh`), run on the lived-in lab VM (`clean-used` snapshot, network unplugged, Defender on):
  ransomware (shadow-copy deletion, file encryption, log clearing, Defender exclusions, Run key and task) UNCLEAR
  (50 / 100, raw 0.036); credential theft + lateral movement, discovery + exfiltration, and LOLBin persistence
  are all NO SIGNS (3 / 100, raw 0.0063, the same as the clean VM). Defender blocked parts of three chains
  (lsass dump, hive save, AMSI-flagged scripts) and `wmic` does not exist on this Windows build, so those
  chains are partial, but the traces that did run (new local admin, service creation, RDP enabled, WMI
  subscription, certutil/bitsadmin, archive creation) did not move the model or the smoking guns.
  Same weakness as the Atomic packages: the log of the attacked VM is almost entirely the clean baseline, so
  whole-log aggregate features barely change. Not added to training (it would teach the image). The model
  needs per-event or per-time-window evidence for such short intrusions on a lived-in machine.

## Window-max probe (2026-12-12, v1.6 model, no retraining)
Question: does scoring sliding time windows and taking the maximum (`training/window_probe.py`) find the short lab-VM
intrusions that the whole-log score misses? The shipped model was scored on 15-minute and 1-hour windows (50 %
overlap) of all 22 lab packages (9 Atomic groups, 4 scripted chains, 7 clean packages, 2 first-boot packages).
- 15-minute windows: no separation. Clean packages reach 0.94-0.99 in their worst window (idle-45min 0.948,
  art-installed 0.986, windows-update-reboots 0.942), attack packages 0.95-0.997. The model was trained on
  1-24 h windows, so short windows are out of distribution.
- 1-hour windows: only the ransomware chain separates (0.97 against a clean maximum of 0.76, admin-activity).
  The other chains score 0.37 (lolbin), 0.47 (credtheft), 0.64 (recon/exfil) and the Atomic groups 0.22-0.94, inside
  the clean range 0.04-0.76.
- The traces of the three weak chains are in the logs (new local admin, service creation, RDP enabled, WMI
  subscription: about 20 events among 40-70 k), but single events of that kind also occur in the clean
  admin-activity package, so no per-window rule or score can tell them apart without training on labelled lab
  windows, which would teach the VM image. Window-max scoring is therefore not deployed; the model stays v1.6.
- Consequence for claims: a short, low-noise intrusion on a lived-in PC can come back NO SIGNS. The verdict is
  evidence, not a guarantee.

## Previous model: v1.5 (2026-12-12)

Cross-validated (9 folds, leave-one-source-out, each test fold = one whole attack dataset + its clean machines),
model + smoking guns, `training/evaluate_cv.py`:

| | model only | model + guns (shipped) |
|---|---|---|
| Clean machines called COMPROMISED | 0 / 36 | 0 / 36 |
| Clean machines UNCLEAR or worse | 3 / 36 | 4 / 36 (3 BOTS v2 workstations, lab VM) |
| Whole attacked hosts UNCLEAR or worse | 28 / 46 | 31 / 46 |
| Whole attacked hosts COMPROMISED | 3 / 46 | 21 / 46 |
| F1, whole hosts vs clean machines (UNCLEAR+) | 0.73 | 0.77 |
| F1, all attack samples vs clean machines and windows (UNCLEAR+) | 0.63 | 0.66 |
| F1, same, COMPROMISED level | 0.25 | 0.32 |
| Clean 1-24 h windows UNCLEAR or worse | 6.0 % | 6.1 % |
| Pooled CV AUC / AUC on training samples | 0.83 / 0.90 | |

- 46 attacked hosts = 20 OTRF campaign hosts, 1 COMISET host (desktop-mh88805), 16 ATLASv2 attack scenarios,
  9 BOTS hosts (v1 2, v2 4, v3 3). 36 clean machines (see `docs/DATA_SOURCES.md`).
- Both new clean PCs (clean-pc-1, clean-pc-2) are NO SIGNS when held out: raw model output 0.03 and 0.006
  against thresholds 0.98 / 0.99. The shipped model also scores both NO SIGNS (0.0075, 0.0012).
- Train-vs-held-out gap: on its own training samples the final model puts 40 / 46 hosts at UNCLEAR or worse
  and 14 / 46 at COMPROMISED (no guns), 0 / 36 clean machines at UNCLEAR or worse; held out (model only) the
  hosts are 28 / 46 and 3 / 46.
- Per dataset, attack recordings alone, UNCLEAR or worse (model + guns): Atomic-EVTX 94 %, BOTS 100 %,
  campaign hosts 76 %, OTRF 64 %, EVTX-ATTACK-SAMPLES 42 %, ATLASv2 38 %, Hayabusa 35 %, Splunk 34 %,
  EVTX-to-MITRE 30 %.
- Hosts not flagged (15 / 46): 10 ATLASv2 scenarios (Windows 7), apt29 day 1 utica, apt29 day 2 nashua and
  scranton, apt3 empire acct001 and it001.
- Two lab-VM attack packages (`test-runs/attack__execution`, `attack__persistence`, Atomic Red Team on the clean
  lab VM; never trained on) are UNCLEAR through guns only; the model alone scores them 0.007 and 0.006. Same
  machine as the clean lab VM, so the model sees almost no difference there.
- Shipped: `wcs/data/model.json` (150 trees, UNCLEAR threshold 0.969, COMPROMISED threshold 0.999) and
  `wcs/data/smoking_guns.json` (198 Sigma rules).

## Results per version (out-of-fold, model + smoking guns)

| Version | Clean COMPROMISED | Clean UNCLEAR+ | Whole attacked hosts UNCLEAR+ | Hosts COMPROMISED | F1 hosts |
|---|---|---|---|---|---|
| v1.3 | 0 / 26 | 2 / 26 | 18 / 36 | 3 / 36 | 0.67 |
| v1.4 (as reported) | 0 / 34 | 2 / 34 | 28 / 44 | 13 / 44 | 0.76 |
| v1.4 data, rebuilt on notebook | 0 / 34 | 3 / 34 | 29 / 44 | 17 / 44 | 0.76 |
| + 2 clean PCs (36 clean) | 0 / 36 | 4 / 36 | 30 / 44 | 11 / 44 | 0.77 |
| + Splunk >= 20 MB | 0 / 36 | 4 / 36 | 29 / 44 | 16 / 44 | 0.75 |
| **v1.5** (+ BOTS v1 attacked hosts, 46 hosts) | 0 / 36 | 4 / 36 | 31 / 46 | 21 / 46 | 0.77 |

v1.4 numbers were measured in a cloud container with a looser gun evaluation; the "v1.4 data, rebuilt"
row is the same data and code re-extracted on the notebook and scored with the fold-honest gun evaluation
of `training/evaluate_cv.py` (a gun rule counts for a test fold only if it fired on none of that fold's
training clean machines).

## Data locations (notebook, not in git)

| What | Where |
|---|---|
| Python env (evtx, pySigma, sklearn) | `~/Claude/.wcs-venv` (uv, Python 3.12) |
| Sigma rules | `~/Claude/datasets/sigma` (git clone) |
| Training data root (`WCS_DATA`) | `~/Claude/datasets/train` |
| Extracted records (rules + Sigma per event, cache) | `~/Claude/datasets/rec` (~13M events) |
| Training runs | `~/Claude/datasets/out_*`, metrics in `~/Claude/datasets/metrics_*.md` |
| COMISET, ATLASv2 raw + converted | `~/Claude/datasets/comiset`, `~/Claude/datasets/atlasv2` (symlinked into train/) |
| Clean PCs of the author (clean-pc-1, clean-pc-2) | collector ZIPs kept outside the repository (names in a private note) |

Layout of `~/Claude/datasets/train`: `EVTX-ATTACK-SAMPLES`, `EVTX-to-MITRE-Attack`, `hayabusa-sample-evtx`,
`atomic-evtx`, `Security-Datasets` (OTRF repo) -> `otrf_x`, `otrf_campaigns` (`training/otrf_prep.py`),
`attack_data` (Splunk repo without LFS) -> `splunk_arc/x/datasets` (< 20 MB) and `splunk_big/x/datasets`
(>= 20 MB), `baseline/<machine>/*.evtx` (7 evtx-baseline machines from release v0.8.5, `lab-vm` =
test-runs idle-45min + art-installed snapshots, `github-runner`, `clean-pc-1`, `clean-pc-2`),
`bots/bots{1,2,3}/*.ndjson.gz`, `comiset_real`, `comiset_lab`, `atlasv2`.

## Exact commands

```bash
PY=~/Claude/.wcs-venv/bin/python; R=~/Claude/datasets
# 1. data (once): see layout above; OTRF and BOTS helpers
$PY training/otrf_prep.py $R/train/Security-Datasets/datasets $R/train
tar xzf botsvN.tgz -C jN --wildcards '*rawdata/journal*'           # BOTS: unpack journals, then
WORKERS=8 $PY training/bots_pass.py jN pass_botsN && $PY training/bots_convert.py pass_botsN $R/train/bots/botsN
# 2. extraction: incremental, skips finished jobs (~15 min for everything on 8 cores)
WCS_DATA=$R/train WCS_SIGMA=$R/sigma/rules/windows WORKERS=8 $PY training/extract.py $R/rec
# 3. train + CV (~7 min); v1.5 = all sources incl. Splunk >= 20 MB
WORKERS=8 WCS_SPLUNK_BIG=1 $PY training/train.py $R/rec $R/out_X
# 4. metrics (verdicts with fold-honest guns, per dataset, train-vs-CV gap)
$PY training/evaluate_cv.py $R/out_X
# 5. ship
cp $R/out_X/model.json wcs/data/model.json
$PY training/guns.py candidates $R/sigma/rules/windows training/gun_candidates.json   # only if Sigma changes
$PY training/guns.py finalize training/gun_candidates.json $R/out_X/cv_predictions.csv wcs/data/smoking_guns.json
$PY -m pytest -q
```

Switches: `WCS_EXCLUDE=benign_clean-pc-1,bots/bots1-` (leave sources out), `WCS_SPLUNK_BIG=1`, `WCS_SKIP=...`
in extract.py (skip job sources). Long runs: `nohup systemd-inhibit --what=sleep:idle:handle-lid-switch ...`
so the notebook does not sleep (temporary, no settings changed).

## Rules of the project

- Priority: a clean PC must never be COMPROMISED. Thresholds come only from inner CV of the training part.
- Validation is leave-one-source-out (each fold holds out one attack dataset plus clean machines).
- Never commit `vm/lab-credentials.txt`, ISOs, datasets, Sigma rules, caches, test-run ZIPs.

## Next steps

1. More everyday clean PCs from real users (collector ZIPs): the clean side has two own computers, 14
   university lab PCs and 9 company workstations; the thresholds are set by the busiest of them.
2. Attacks seen only on lived-in machines: DEDALE (Inria 2025, 30 Windows workstations, two benign weeks then
   an APT campaign; 63 GB packed system logs, site had a broken TLS certificate on 2026-12-10, license
   unchecked). Take one or two workstations only; check CV: clean machines must stay at 0 COMPROMISED.
3. Use the lab-VM attack packages (Atomic Red Team on the clean VM, `test-runs/`) as a training fold with the
   clean lab VM as its clean side (same-machine pairs worked well for Atomic-EVTX, AUC 0.99).
4. The 15 unflagged hosts are mostly short or single-technique captures (ATLASv2 scenarios, a few OTRF hosts
   with little Sysmon). Process-chain scoring (docs/research-notes.md, item 5) is the idea aimed at them.
5. Run-to-run noise: thresholds are picked per fold, so reshuffling clean machines between folds moved the
   host counts by +-2 and sample F1 by up to 0.1. Compare versions on the same fold layout or average seeds.
6. Rejected data: Cyber Czech 2019, WinLOLBIN-GT, BOTS v1 generated servers (see DATA_SOURCES.md).

## Data generation options (low priority)
- Many VMs at once are possible with Vagrant + VirtualBox using Windows evaluation boxes, or Splunk Attack Range,
  Ludus or Caldera/Atomic Red Team automation on top. The notebook has 30 GiB RAM and a Windows VM needs
  about 4 GB, so 3-4 VMs run at a time.
- Lab VMs give labelled attack data cheaply, but their clean side has artefacts (fresh image, scripted users),
  so held-out real or independent sources matter more than more lab data. Build more VMs only when the model
  work is blocked on data.
- Public simulated benign sets (DEDALE) are cheaper than building them; see docs/DATA_SOURCES.md.
