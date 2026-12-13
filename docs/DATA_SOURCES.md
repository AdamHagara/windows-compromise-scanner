# Data sources and third-party content

No dataset is included in this repository. The datasets below were downloaded separately and used to
train and test the model (`wcs/data/model.json`) and to test the rules.

## Training and test data

| Dataset | Author | License | Used as |
|---|---|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Samir Bousseaden | GPL-3.0 | attacks (278 files); rule development |
| [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | Michel de Crevoisier | CC0 1.0 | attacks (293 files) |
| [hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx) (YamatoSecurity and DeepBlueCLI folders) | Yamato Security; DeepBlueCLI samples by Eric Conrad | not stated in the repository | attacks (34 files) |
| [Security-Datasets](https://github.com/OTRF/Security-Datasets), atomic/windows host data | Open Threat Research Forge (Roberto and Jose Rodriguez) | MIT | attacks (116 recordings) |
| [attack_data](https://github.com/splunk/attack_data) | Splunk Threat Research Team | Apache-2.0 | attacks (675 recordings, Windows logs under 20 MB) |
| [atomic-evtx](https://github.com/arniki/atomic-evtx) | arniki | not stated in the repository | attacks (1,064 Atomic Red Team tests) and the clean baseline of the same machine |
| [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) | Nextron Systems and contributors | Apache-2.0 | clean machines (7) |
| [Security-Datasets](https://github.com/OTRF/Security-Datasets), compound campaigns (APT29 evals, APT3, LSASS campaigns) | Open Threat Research Forge | MIT | whole attacked hosts (20) |
| [COMISET](https://doi.org/10.5281/zenodo.15375145) | Comillas Pontifical University | CC BY 4.0 | clean machines (13, real environment); one real-environment PC that ran Atomic Red Team (desktop-mh88805) as an attacked host; one red-teamed lab PC as test only. Cite: "COMISET: Dataset for the analysis of malicious events in Windows systems", Data in Brief, 2025, doi:10.5281/zenodo.15375145 |
| [ATLASv2](https://bitbucket.org/sts-lab/atlasv2) | Riddle et al., University of Illinois (based on ATLAS, Alsaheel et al., USENIX Security 2021) | no license stated; authors ask for citation | 2 clean machines (4 benign days each) and 16 attack scenarios. Cite: "ATLASv2: ATLAS Attack Engagements, Version 2", arXiv:2401.01341, and the ATLAS paper |
| [Boss of the SOC v2](https://github.com/splunk/botsv2) (attack-only set) and [v3](https://github.com/splunk/botsv3) | Splunk | CC0 1.0 | whole Windows hosts of one simulated company: 7 attacked (PowerShell Empire, hdoor.exe backdoor and other attacker activity seen in their own logs) and 9 clean workstations. [Boss of the SOC v1](https://github.com/splunk/botsv1) (CC0): two attacked hosts (Cerber ransomware victim, attacked web server); its ~1,760 other hosts are generated servers and are not used. Read from the pre-indexed Splunk buckets with `training/bots_pass.py` and `training/bots_convert.py`, without Splunk. Cite: Splunk, "Boss of the SOC" datasets v2 (2017) and v3 (2018) |

Our own clean recordings (not published): a Windows 11 lab VM (install, apps, user and admin work, updates),
a GitHub Actions Windows runner, and two additional own computers of the author collected with the WCS collector (clean-pc-1, clean-pc-2).

Planned, not used in the current model:

| Dataset | Author | License | Citation |
|---|---|---|---|
| [DARPA OpTC](https://github.com/FiveDirections/OpTC-data) | DARPA, Five Directions | public release, Distribution A | Operationally Transparent Cyber (OpTC) data release, DARPA CHASE program |

Reviewed and not used (2026-12-08): Windows-APT 2025 (Mendeley Data, CC BY 4.0; Wazuh alerts, not full
logs), LMDG lateral-movement dataset (repository empty), AInception (CC BY 4.0, 133 GB of military-scenario
captures), SILRAD (Sysmon ransomware/goodware, too small), Multi-source Cybersecurity LAN dataset (Windows logs
normalized into a custom format), Kaggle and Hugging Face (no labelled Windows event-log sets found).

Reviewed 2026-12-12 (search for real, donated everyday-PC logs): no public set of real volunteer PCs with
Windows event logs was found. Academic repositories (Zenodo, IEEE DataPort, Mendeley, Figshare, Kaggle,
arXiv papers) only publish simulated or lab-generated benign activity, or anonymised aggregates:
- LLNL Wintap ACME 3/4 (gdo-wintap.llnl.gov, CC BY 4.0, 14-37 GB per set): simulated business network with
  attack/defence exercises; Parquet process and network summaries, no Windows event IDs or command-line
  events in our schema. Not used.
- DARPA OpTC benign period (public domain, about 1 TB, eCAR JSON of scripted VM users): different event
  schema and size; not used.
- DEDALE (Inria, CC BY 4.0, doi 10.57745/Y5JLDG): 30 simulated Windows workstations (bot-driven users in a
  testbed), Winlogbeat JSON with Sysmon. Only the first two benign weeks (weekdays, about 13 GB) are fetched,
  by ranged reads from the 27 GB archive. The server of dedale.inria.fr sends an incomplete certificate
  chain; the missing intermediate was fetched from the AIA URL in the certificate and verification stayed on.
  Used as clean machines (every fourth client, 8 machines) once validated, see docs/STATE.md.

Reviewed 2026-12-12 (second search, new sources): 
- Cross-platform ransomware campaign (Zenodo 24288523, CC BY 4.0, 100 runs, 4.8 GB): Windows telemetry is Procmon
  PML plus a Sysmon process-tree CSV, no EVTX. Not used.
- BCCC-Mal-NetMemLog-2026 (York University; 2,000 malware and 250 benign samples run one by one in a Windows 11
  VM): per-sample executions, access through a request form; not fetched.
- ADFIR forensic dataset and the Windows forensics artefacts set (Mendeley, CC BY 4.0): Plaso-derived CSV tables,
  no event logs. Not used. SecureCorpus (IEEE DataPort): processed Sysmon features of malware only. Not used.
- arXiv 2606.18190 multi-source ATT&CK-labeled logs: no public download found. Kaggle and Hugging Face: nothing
  with real Windows event logs (BETH is Linux).
- The Stolen Szechuan Sauce (DFIR Madness case 001, 2020): E01 images of a compromised domain controller
  (Server 2012) and a compromised Windows 10 desktop. Logs extracted from the images with dissect (no Sysmon,
  Security/System/PowerShell and about 15 other channels). Used only as a held-out check, see docs/STATE.md.
- Digital Corpora scenarios (public, no registration, S3 with range requests; no download of whole images needed:
  `~/Claude/datasets/tools/http_e01_evtx.py` reads only the NTFS blocks of the event logs, 0.4-2.6 GB fetched per
  image): 2019 Narcos `Narcos-CCleaner.E01` (Windows 10 PC of a scenario user, Security/System/Application and
  about 100 other channels, no Sysmon) and 2019 Owl `HD1.E01` (Windows 10 laptop of a scenario user, Application,
  Security, System only). Both used as held-out clean-ish PCs, see docs/STATE.md. 2019 Tuck is macOS; the
  Narcos-1..3 images are zipped (no range access) and were not fetched. Magnet CTF 2023 Windows 11 (49 GB) is
  hosted at Magnet, not fetched.

Reviewed and not used (2026-12-10): Cyber Czech 2019 (Masaryk University; Security/System/Application only,
no process command lines, a whole exercise network under attack with no per-host labels), WinLOLBIN-GT
(Zenodo 20533434, CC BY 4.0; per-process CSV features, not host logs). Candidate for later: DEDALE (Inria,
2025; 30 Windows workstations, 28 days, two benign weeks then an APT campaign, Winlogbeat JSON with event
labels for two clients; 63 GB packed system logs, license to be checked at dedale.inria.fr).

The model file holds only decision-tree thresholds and leaf values computed from aggregate features, no
events or text from the datasets.

## Bundled or downloaded at run time

| Content | Source | License | Notes |
|---|---|---|---|
| Sigma rules | [SigmaHQ](https://github.com/SigmaHQ/sigma) | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) | Not bundled; `scripts/fetch_sigma.sh` downloads them. Reports show the rule title and ID of every Sigma match; the rule file names the author. |
| MITRE ATT&CK technique and tactic names (`wcs/data/mitre_*`) | [MITRE ATT&CK](https://attack.mitre.org/) | [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) | © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. |
| Source Sans 3 font (`wcs/data/SourceSans3-latin.woff2`) | Adobe | SIL Open Font License 1.1 | Embedded in the HTML report. |

Python dependencies (evtx, pySigma, PyYAML, scikit-learn for training) keep their own licenses.

## Dataset leads checked 2026-12-13 (from a list of general suggestions)

| Lead | Outcome |
|---|---|
| arXiv 2606.18190, "Multi-Source Cybersecurity Logs: An ATT&CK-Labeled Dataset and SLM Evaluation" | Windows 10/11 PCs and VMs, Sysmon + Windows Event Logs via Winlogbeat as JSON per 20-minute session; 870 sessions (800 benign, human-performed by the authors without strict scripts; 70 attack, two-person runs of 50 scenarios, real tools such as Revenge-RAT and rclone), about 2.3 M events, ATT&CK technique labels. The most useful lead found so far (short attack sessions inside human-generated normal activity), but neither the paper nor its HTML names a download location; the paper is CC BY 4.0, no data licence stated. Next step if wanted: ask the authors (University of Dhaka / University of Alabama). Not used. |
| AIT Log Data Set v2 (Zenodo 5789064) | Ubuntu 20.04 testbeds (Apache, auth, DNS, VPN, audit, Suricata, syslog), no Windows event logs. Rejected. |
| SHIELD ("Systematic Hub for Intrusion Event and Log Datasets") | No such hub found; a search returns only an unrelated LLM host-IDS framework named SHIELD. COMIDDS (fkie-cad.github.io/COMIDDS) is the maintained survey and lists the datasets already used here (COMISET, DEDALE, ATLASv2). |
| Cybersecurity Dataset Observatory | Network-traffic catalogue (Zeek, flows, CSV), not host logs. Not useful. |
| IEEE DataPort search (2026-12-13) | Open-access files here need a free IEEE account (no subscription, no VPN) for download. Candidate: **GAMBiT Experiment 2** (https://ieee-dataport.org/open-access/guarding-against-malicious-biased-threats-gambit-experiment-2, CC BY 4.0): 20 human red-team participants attacking a simulated enterprise (~40 VMs, simulated user traffic) over two days, 20 zips of 7-16 GB (~256 GB); a file listing shows Sysmon operational and PowerShell JSON (Elastic export) per participant. Labels are not stated (a spreadsheet maps attacker commands to ATT&CK). Unverified: which hosts the Sysmon files cover and whether benign hosts are separable; look into one participant zip first. Rejected: SecureCorpus (processed Sysmon CSV with explanations, not raw logs; needs subscription), ETW RPC dataset (ETW graph preprocessing), MalVol-25 (memory), UNSW-MG24 (syscalls), Synthetic Ransomware Behavioural Trace (sandbox traces). |
| LANL, CIC-IDS2017/2018, ADFA-WD, BETH, Loghub | Anonymised, network-only, syscall traces, Linux honeypot and non-security logs respectively; rejected earlier or not Windows event logs. |

## Notes

- EVTX-ATTACK-SAMPLES is GPL-3.0. No files from it are included here; it was used to write and test rules
  and to train the model.
- For datasets whose repository states no license, only the data was used locally for training and
  testing; nothing from them is redistributed.

## GAMBiT participants checked (2026-12-13)

- E02P01: used (attacked hosts after the first attacker command, pre-attack logs as clean machines).
- E02P32: used in a candidate model; only the domain controller was reached through RDP, few attacked events (see docs/STATE.md).
- E01P01 (experiment 1, 42 GB): contains pcaps, Zeek/Security Onion sensor data, Kali logs and exfiltrated files, but no
  Windows host event logs. Not usable for this model.
