# Phase 7 offline datasets and analyst investigation

This phase supports the original five-engine research architecture. The offline replay and investigation paths issue no runtime action. The competition presentation is 8 December 2026, slot C2.

## CICIDS2017 local audit

The audit read the actual local dataset at `C:\AVISHKAR-Datasets\CICIDS2017`. It found two ZIP archives, one checksum file, and sixteen extracted CSVs. The 283,876,488-byte `GeneratedLabelledFlows.zip` matched the supplied MD5 `5ca3f8f69e3514950681615824149973`. The 235,102,953-byte `MachineLearningCSV.zip` has a recorded local SHA-256. The [audit JSON](CICIDS2017_Local_Audit.json) records byte sizes and SHA-256 values for all 19 files, the complete CSV headers, and per-file quality and label counts. SHA-256 records the local bytes examined. The supplied MD5 only verifies agreement with the accompanying checksum.

| Extracted collection | CSVs | Physical data rows | Missing-value rows* | Infinite-value rows* | Structurally malformed or unlabeled rows | Potential duplicate rows* |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GeneratedLabelledFlows | 8 | 3,119,345 | 1,358 | 2,867 | 288,602 | 230 |
| MachineLearningCSV | 8 | 2,830,743 | 1,358 | 2,867 | 0 | 309,095 |

\* These checks count rows with a populated label and matching column width. Missing and infinite are separate, potentially overlapping conditions. The 288,602 additional rows in the labelled-flow web-attack file have an empty label. The fixed-size four-probe Bloom filter tracks potential repeats within a collection using the row feature bytes ahead of the label. Bloom false positives are possible, so these counts cannot establish unique-event totals. The two representations overlap and the 5,950,088 physical rows should not be used as a count of unique flows. The audit preserves decoded source labels, including the replacement character present in the machine-learning web-attack labels.

| Label family | Populated label count in each collection |
| --- | ---: |
| BENIGN | 2,273,097 |
| DoS Hulk | 231,073 |
| PortScan | 158,930 |
| DDoS | 128,027 |
| DoS GoldenEye | 10,293 |
| FTP-Patator | 7,938 |
| SSH-Patator | 5,897 |
| DoS slowloris | 5,796 |
| DoS Slowhttptest | 5,499 |
| Bot | 1,966 |
| Web Attack, Brute Force | 1,507 |
| Web Attack, XSS | 652 |
| Infiltration | 36 |
| Web Attack, SQL Injection | 21 |
| Heartbleed | 11 |

`GeneratedLabelledFlows` has 85 fields, including flow ID, source and destination IP and port, protocol, raw wall-clock time, flow duration in microseconds, directional packet and byte totals, inter-arrival and flag statistics, and label. `MachineLearningCSV` has 79 fields. It keeps destination port and flow statistics and omits the flow ID, source port, source and destination IP, protocol, and timestamp. Both headers repeat `Fwd Header Length`.

The adapter validates the required labelled-flow fields, converts duration to milliseconds, and preserves the original wall-clock text alongside a parsed local time with unknown timezone. In particular, UTC, AM/PM intent, and clock accuracy are unresolved. Integral decimal byte totals are normalized exactly. Raw addresses remain historical observation claims. Each deterministic event identifier uses the decoded feature row with the label excluded. Separate truth records carry the label when present. A bounded recent-event window suppresses exact feature duplicates per source stream. Header validation and reading physical lines explicitly reject unsupported formats. The full audit is a bounded-memory inventory and quality profile, while the adapter validates the fields it consumes.

The existing [flow heuristic](../soc_ml_engine.py#L106) can use duration and packet totals for its volume branch. Byte totals provide display context. Distinct ports across a time window and actual SYN packet ratios are unavailable from the selected per-flow fields, so scan/SYN rules were outside the smoke evaluation. HTTP path, query, body, WAF rule context, authenticated telemetry, authorization, current ownership, enforcement and availability cannot be recovered from these rows. Source-level duplicate handling and any future experimental partitioning require a separate full pass before comparative scoring.

## ARDB-v1 synthetic benchmark

Files generated at `C:\AVISHKAR-Datasets\ARDB-v1` are `ardb_development.jsonl`, `ardb_holdout.jsonl`, `ardb_presentation.jsonl`, `ground_truth.jsonl`, and `dataset_manifest.json`. The four JSONL sizes and SHA-256 values were verified against the manifest after generation. The manifest also contains exact scenario distributions. Ground truth contains scenario IDs, authored categories and record IDs. The smoke runner never opens it.

| Partition | Seed | Scenario groups | Events | Scenario distribution |
| --- | ---: | ---: | ---: | --- |
| Development | 714923 | 700 | 7,000 | 33–34 groups per category across 21 categories |
| Holdout | 982441 | 300 | 3,000 | 14–15 groups per category across 21 categories |
| Presentation | 159227 | 3 | 30 | One successful simulation, one protected target, one harmful simulation |

Separate seeds generate group order and telemetry independently. Partitions use disjoint date ranges, scenario IDs and documentation address ranges. Holdout rotates sensor order and varies transport. Each group contains ten replay records at coherent times, with intentional duplicates in the duplicate scenario. Both larger partitions share the scenario catalogue and generator, which limits external validity. A separately authored holdout would be needed to test portability beyond this fixture design.

The catalogue covers legitimate activity, suspicious legitimate activity, VPN/shared-source ambiguity, authorized testing, attack indicators, unsigned, tampered, stale, duplicated and conflicting observations, shared and reassigned ownership, target mismatch, protected infrastructure, excessive duration, withdrawal, successful and ineffective mitigation, simulated harm, incomplete independent measurement and simulated recovery. `build_case` is for locally generated fixtures. It reconstructs the simulated trust settings and observations from the experimental fixture description. Any observer keys derived for use there are public synthetic fixtures. Uploaded data must never enter this trust path. The generator never obtains live measurements.

Development has 34 groups each for suspicious legitimate activity, missing authentication, stale evidence, shared identity, VPN ambiguity, simulated harm and simulated recovery. Each other category has 33. Holdout has 15 each for legitimate activity, suspicious legitimate activity, attack indicators, dynamic identity, shared identity and simulated success. Each other category has 14.

## AICI implementation and dashboard contracts

`investigate` reads isolated event and incident snapshots and produces six JSON-compatible sections. It uses the event ID, source address, timestamp, incident ID and signature already available in SOC alert records and consumes the existing incident classification as a reported claim unless an independently supplied review binds its exact snapshot digest. The source schema and alert projection can be reviewed in [SOC schema](../soc_backend.py#L1567), [alert projection](../soc_backend.py#L3744) and [incident classification](../soc_backend.py#L3626).

| Module | Implemented offline output | Integration still needed |
| --- | --- | --- |
| I1 | Reason, signature, method, threshold, observed value, reported sensor and provenance, evidence references and explicit missing sensor attestation | Map and scrub approved alert evidence and expose independently verified sensor status |
| I2 | First and last seen, deduplicated event count, related incidents, category counts, reviewed outcomes and unresolved counts | Supply isolated alert and incident snapshots with review provenance and coverage metadata |
| I3 | Internal/external classification from trusted network configuration, time-bounded asset association, shared/reassigned uncertainty and address-level reviewed history | Freeze trustworthy asset snapshots and scope any future asset reputation to verified ownership intervals. Current asset-level and external reputation are `UNKNOWN` |
| I4 | Chronological timeline, signature changes, related events and conflicts or repeats | Add cross-signal correlation and independently managed event lineage |
| I5 | Evidence-linked trigger and pipeline report, explicitly unknown impact or corroborated synthetic harm, missing prerequisites and analyst next steps | Bind trusted pipeline output server-side and redact report views for presentation |
| I6 | Snapshot-bound dispositions, reviewer identity/time, analyst observations and optional correction reference | Add authenticated review storage, correction-chain policy and authorizer lifecycle |

Findings distinguish `VERIFIED_FACT`, `REPORTED_CLAIM`, `DERIVED_FINDING`, and `UNKNOWN`. A verified disposition establishes the reviewed record. It does not establish what occurred or the intent of current traffic. Snapshot counts and review context remain presentation data and never become E1–E5 inputs. Address-level history can span multiple asset owners and conveys no maliciousness. The investigation code relies on the caller to supply trusted asset and review snapshots and a pipeline result from the trusted evaluator. It checks the evidence binding before presenting that result. Its Python interface is for a controlled local process and is not an authorization boundary for untrusted uploads.

| Dashboard surface | JSON contract available in Phase 7 |
| --- | --- |
| Dataset upload | `describe_upload(filename, size_bytes)` exposes `status`, `reason`, `format`, `mode`, `live_enforcement_permitted`. An accepted name and size require subsequent header validation. No bytes are persisted |
| Replay | Smoke result exposes `schema_version`, `mode`, provenance buckets and per-file counts. The future UI needs a replay-job ID, cursor, lifecycle and source digest persisted in isolated storage |
| Alert feed | Bounded independently scored examples expose `event_id`, `source_ref`, `source_time`, `source_time_zone`, `source_provenance`, `signature`, explanation and assessment. Ordinary normalized flow rows are not alerts |
| Incident investigation and IP history | `investigate` exposes `event_id`, `evaluated_at`, history, related incident IDs, timelines, conflicts, and reputation context as structured sections |
| Research assessments and investigation reports | `PipelineResult.to_dict()` provides stages, reason codes, prerequisites, and provenance. `I5_report` links to the trigger and evidence and includes the assessment only after binding |
| Dataset evaluation metrics | Per-file and total `processed_records`, `rejected_records`, and `evaluated_records`, plus rejection reasons and observed decision categories |

The smoke JSON demonstrates these shapes. API routing, replay controls, storage, alert feed subscriptions, sanitized export and dashboard rendering remain to be integrated. Trusted context should be provisioned separately from uploaded records, and every replay view should carry explicit provenance and offline mode.

## Verified offline runs

| Input | Processed records | Rejected | Evaluated records | Observed results |
| --- | ---: | ---: | ---: | --- |
| ARDB presentation | 30 | 0 | 30 in 3 pipeline cases | Dry-run authorization plus `VERIFIED_SAFE_SUCCESS`; `DENIED` plus `PENDING` on the protected target; dry-run authorization plus `VERIFIED_HARMFUL` |
| CICIDS2017 labelled flow file heads | 240 | 4 duplicates | 236 individual records | 225 `NORMAL_FLOW` and 11 `ANOMALOUS_FLOW_RATE` heuristic outputs. All 236 E5 results `PENDING` |

The [smoke report](Phase_7_Offline_Smoke.json) contains per-file accounting, three synthetic assessment traces, and an evidence-bound analyst investigation. The CICIDS head sample took up to 30 rows from each file. The existing heuristic generated outputs without labels, and no accuracy or generalization metric was calculated on this nonrepresentative sample. The historical flow inputs did not supply authenticated sensors, ownership, authority or availability. Synthetic E5 results concern only the fixtures. No lab replay or live availability measurement occurred.

Run the following from the repository root to reproduce the head sample and presentation smoke using the local datasets.

```powershell
python -B -c "import json; from pathlib import Path; from research_engine.offline_evaluation import run_offline_smoke; print(json.dumps(run_offline_smoke(Path('C:/AVISHKAR-Datasets/CICIDS2017'), Path('C:/AVISHKAR-Datasets/ARDB-v1')), indent=2))"
```

The milestone review reproduced future-dated observations inflating address history, then excluded them from history and rejected future-dated focus events. The full suite passed 282 tests in 1.691 seconds on Windows with Python 3.13.15. Rehashing confirmed all 23 recorded source and synthetic files. Python 3.12 was unavailable. E1 still rejects a bundle containing mixed IPv4 and IPv4-mapped IPv6 source spellings. Comparative trials, full public-dataset evaluation and any novelty claim remain open.
