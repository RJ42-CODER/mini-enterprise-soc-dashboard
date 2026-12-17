# AAVISHKAR 2026–27 project state

**Attack-Resilient Automated Defence: Preventing Unintended Network Disruption in Enterprise Security Systems**

Vidyalankar Institute of Technology · Engineering & Technology · Undergraduate

**Aavishkar presentation deadline** — 8 December 2026, slot C2 (project-owner supplied).

## Completed milestones and evidence

The following are recorded project results supplied by the project owner. The E1 hardening session used offline synthetic tests and did not reproduce the lab or recovery checks.

| Milestone | Recorded result |
| --- | --- |
| Virtual lab | Four VMs on isolated VirtualBox internal networks with NAT disabled. The router uses persistent default-deny nftables forwarding. The WAF is in MONITOR mode and the SOC is in DRY-RUN mode with enforcement disabled. All VMs were reported powered off at handoff. |
| Forwarding check | Eight controlled cross-network ICMP requests were dropped, as confirmed using a firewall counter. This measures the tested requests only. |
| SOC telemetry | Authenticated telemetry integration was completed and six synthetic attack-signature ingestion tests were completed. |
| Recovery | All four VMs have `AVISHKAR-Baseline` and `AVISHKAR-PreResearch` snapshots. The host backup is `C:\AVISHKAR-Backups\2026-12-04_201034_PreResearch`. Seven critical files passed SHA-256 backup verification. |
| Initial E1 | The standalone Evidence Reliability Engine was implemented and the original 19 unit tests passed in the prior project run. |

## Current implementation

E1 evaluates evidence reliability offline. It checks HMAC authenticity, SHA-256 digests, freshness, registered host and collector lineage, duplicates, contradictions, and corroboration. It returns a categorical tier with structured diagnostics. E1 is independent of the application and performs no enforcement. Branch `avishkar-research` is based on `cc700e87c71d2b0b91584a43deeaf536b9f2352c`.

E1 hardening requires validated HMAC for authenticity, verifies observed provenance against trusted registry records, normalizes replay timestamps, rejects malformed evidence and invalid configuration conservatively, checks all duplicate copies, and counts overlapping trust domains and collectors once per connected group. Optional missing digests limit the tier to `MODERATE` at most. See [the E1 design](research_docs/E1_Evidence_Reliability_Design.md) for grading details.

## Verified E1 test result

**E1 milestone complete.** Final offline verification on 5 December 2026 ran `python -m unittest discover -s research_tests -v` on Windows with Python 3.13.15. All 29 tests passed in 0.021 seconds, including the original 19 cases and 10 new regression cases. Python 3.12 was outside this verification run.

The seven-file E1 milestone was committed locally as `4fdb3e5a22f6a795a5fd2f5b4217450c54f6ee1e` on `avishkar-research`, directly above baseline `cc700e87c71d2b0b91584a43deeaf536b9f2352c`.

## E2 implementation and verified test result

**E2 is implemented and verified with synthetic inputs.** The standalone engine reruns E1 on the supplied observation snapshots at the attribution time. It binds the proposed IP to a unique current asset using independently supplied, time-bounded records. It reports ambiguity for shared IPs, NAT, unresolved proxies, reassignments, and conflicting records. Proxy resolution requires a trusted record for each observation digest. Protection status is reported separately from source identity. See [the E2 design](research_docs/E2_Source_Attribution_Design.md).

The initial E2 run on 5 December 2026 passed 69 tests on Windows with Python 3.13.15 in 0.068 seconds, including 29 E1 and 40 E2 tests. The fixtures were synthetic.

**E2 pre-commit review complete.** Six synthetic regressions reproduced failures for uncorrelated evidence, incomplete lineage, scalar coercion, historical proxy conflicts, omitted protection inventory, and oversized bundles. E2 now requires a trusted activity binding for multiple distinct observations and checks each observation's E1 eligibility. It uses bounded plain-data snapshots, accounts for proxy conflicts across the full event-to-evaluation interval, and distinguishes omitted protection data from an explicitly empty inventory.

**E2 milestone complete.** Final offline verification ran `python -m unittest discover -s research_tests -v` on Windows with Python 3.13.15. All 78 tests passed in 0.082 seconds, including the unchanged 29 E1 tests and 49 E2 tests. Python 3.12 was outside this verification run. The milestone was committed locally as `8c72c9d81d850741639cce83e93a29b4ea596ab2`, directly above the E1 checkpoint `4fdb3e5a22f6a795a5fd2f5b4217450c54f6ee1e` on `avishkar-research`.

## E3 implementation and verified test result

**E3 is implemented and verified with synthetic inputs.** E3 recomputes evidence and attribution through E2. It evaluates the proposal using independently reviewed intent and necessity, current policy, scoped asset and dependency records, duration, expiry, rollback and recovery capability. It produces `PROPORTIONATE`, `MODIFICATION_REQUIRED`, `DEFER`, or `DISPROPORTIONATE` with reason codes. A result conveys no authorization and does not perform enforcement. See [the E3 design](research_docs/E3_Action_Proportionality_Design.md).

The initial `python -m unittest discover -s research_tests -v` run on Windows with Python 3.13.15 passed 136 tests, including 58 E3 tests. The independent review then reproduced six gaps involving review reuse across durations, generic capability flags, missing upstream context binding, custom timezone callbacks, missing reassessment metadata, and signed authorized-testing evidence. E3 now requires exact proposal and enforcement capability records, treats applicable withdrawal as a veto, and fingerprints normalized upstream context fields while excluding credentials.

**E3 milestone complete.** Final offline validation with `python -m unittest discover -s research_tests -v` passed all 147 tests in 0.293 seconds on Windows with Python 3.13.15. This includes 29 unchanged E1 tests, 49 unchanged E2 tests, and 69 E3 tests. Python 3.12 was outside this run. E3 was committed locally as `1224146d8bb90e2e9c967e1185976e56b785bd13`, directly above E2 commit `8c72c9d81d850741639cce83e93a29b4ea596ab2`. Tests used synthetic data and did not measure live enforcement or recovery outcomes.

## E4 implementation and verified test result

**E4 is implemented and tested offline.** E4 recomputes E3, E2 and E1 for the supplied proposal, clock and trusted inputs. Disruptive dry-run decisions require an exact authoritative approval binding, verified role and scope, current approval and grant coverage, and all mandatory upstream checks. Passive investigation may proceed without a containment approval. E4 issues no live enforcement permission and performs no action. See [the E4 design](research_docs/E4_Defensive_Authorization_Design.md).

Initial validation with `python -m unittest discover -s research_tests -v` passed all 195 tests in 0.389 seconds on Windows with Python 3.13.15. This includes 29 E1, 49 E2, 69 E3, and 48 E4 tests. The local Python launcher listed only 3.13. The suite used synthetic inputs and did not measure real authority, enforcement, or availability outcomes.

**E4 adversarial review complete.** The baseline rerun passed all 195 tests in 0.417 seconds. Six failing synthetic tests reproduced five issues involving upstream support expiry, explicit denial precedence, scheduled veto authority, custom object callbacks, and delegated throttle rates. E4 now caps decision expiry at known support boundaries, validates scheduled veto authority even when another gate defers, guards the upstream input boundary, and requires explicit rate limits for throttle grants.

**E4 milestone complete.** Final offline validation with `python -m unittest discover -s research_tests -v` passed all 204 tests in 0.523 seconds on Windows with Python 3.13.15. This includes 29 E1, 49 E2, 69 E3, and 57 E4 tests. Python 3.12 was outside this run. E4 was committed locally as `406942e90a195637ec845bd488a9fdc4711dc705` above E3 commit `1224146d8bb90e2e9c967e1185976e56b785bd13`. E4 remains dry-run only and relies on current authorization snapshots. Its replay identifier does not enforce uniqueness across requests.

## E5 implementation and verified test result

**E5 is implemented and tested offline.** E5 binds independent synthetic measurements to a trusted simulation plan and the matching E4 dry-run record. It evaluates mitigation, service availability, scope, expiry, rollback and recovery separately. Harm takes precedence over mitigation success. Explicit live mode returns `UNVERIFIED`; E5 does not execute or roll back actions. See [the E5 design](research_docs/E5_Enforcement_Verification_Design.md).

The E5 review baseline passed all 242 tests in 0.926 seconds. Six deterministic regressions reproduced gaps in required service inventory, shared collector grouping, retention of earlier corroborated harm, observer-local ID handling, duplicate/conflict ordering, and decision fingerprints for discarded reports. Hardening added an independent inventory gate, collector lineage checks, time-local adverse quorum, observer-local IDs, deterministic deduplication, and a submitted-report fingerprint.

**E5 milestone complete.** Final offline validation with `python -m unittest discover -s research_tests -v` passed all 250 tests in 0.768 seconds on Windows with Python 3.13.15, including 29 E1, 49 E2, 69 E3, 57 E4, and 46 E5 tests. The local Python launcher listed only 3.13. Synthetic unit results do not establish live mitigation, availability, or recovery outcomes. The five-file milestone builds on E4 commit `406942e90a195637ec845bd488a9fdc4711dc705`.

## Known limitations

- E1 assumes correctly provisioned sensor keys, hosts, collectors, and trust domains and bounded clock skew. Key management and independently verified authentication mechanisms beyond HMAC are outside E1.
- **Cross-engine compatibility deferred until after the competition.** When authenticated observations in one bundle use IPv4 and IPv4-mapped IPv6 spellings for the same source, E1 compares the source literals and rejects the bundle. E2 normalizes the addresses for reporting and preserves the E1 rejection. The owner approved retaining this behavior and the three downstream test expectations for Phase 6.
- Replay detection and cross-observation contradictions are scoped to one bundle. Connected grouping can reduce the reported corroboration count when collectors overlap transitively. Bundle construction and evidence correlation remain separate concerns.
- E2 assumes accurate independently provisioned asset mappings, proxy correlations, sensor source semantics, and synchronized clocks. It does not ingest live inventory, resolve per-flow NAT or proxy chains, or establish malicious intent or containment suitability.
- E3 assumes independently provisioned reviews and exact capability attestations, reliable clocks, and complete current inventory, dependency, and withdrawal records. An offline evaluation cannot discover an omitted revocation. E3 supports single-IP proposals, refuses known collateral impact, and does not verify live expiry, recovery, or rollback outcomes. The E1 address-normalization limitation is preserved and covered by an E3 regression test.
- E4 assumes authenticated independent producers and complete current authorization snapshots. Public decision and replay fingerprints are descriptive and do not prove identity or consumption. Cross-request replay prevention and live authorization are outside E4. The E1 mixed IPv4 and IPv4-mapped IPv6 rejection remains unchanged and is covered by an E4 regression.
- E5 assumes independently provisioned observer keys and lineage, current snapshots, a complete service inventory, synchronized clocks and honest measurements. Shared or compromised observers can affect outcomes. Deduplication is local to one verification run and does not prevent cross-request replay. E5 does not verify actual enforcement or recovery.
- Phase 6 reproduced and corrected the direct E3 root `__class__` callback issue using exact-type checks before snapshotting. Untrusted transport data must still cross an application boundary as plain data. The research evaluator is not an in-process sandbox for hostile Python code.
- Synthetic unit tests verify the covered rules. Comparative operational effectiveness, disruption rates, and scientific novelty have not been established.

## Phase 6 integration and verified test result

The unified offline pipeline projects E1–E5 findings into redacted JSON for one case or a bounded batch. It requires an independently supplied provenance binding, keeps dataset ground truth out of the decision input, reuses upstream safety decisions, and accepts only explicitly supplied synthetic E5 observations. The SOC capability audit and minimal competition implementation path are in [the Phase 6 design](research_docs/Unified_Research_Pipeline_Design.md). No application runtime was started or verified.

The baseline passed 250 tests in 0.919 seconds. The new direct E3 regression failed before the fix. Phase 6 final validation reran all 263 tests in 0.884 seconds on Windows with Python 3.13.15, including 29 E1, 49 E2, 69 E3, 57 E4, 46 E5, and 13 Phase 6 tests. Phase 6 was committed locally as `f67a67a3ea6be017cda7467614fc2255a2fe7af0` above `539eb6a70838c066533947e98583031dcaf49b9a`. The working tree and index were clean immediately afterward. These tests used synthetic fixtures.

## Phase 7 offline datasets and analyst investigation

- The local CICIDS2017 audit counted 3,119,345 physical rows in eight labelled-flow CSVs and 2,830,743 rows in eight machine-learning CSVs. These overlapping representations are two sources for analysis. The labelled-flow archive matched its supplied MD5, and SHA-256 and quality statistics are in the [local audit](research_docs/CICIDS2017_Local_Audit.json).
- ARDB-v1 generated 7,000 development records and 3,000 holdout records, with 30 separate presentation records and ground truth in its own file. All four JSONL file hashes matched the manifest at `C:\AVISHKAR-Datasets\ARDB-v1`. The partitions share a fixture generator and use separate seeds, time windows and documentation address ranges.
- The offline AICI projection implements six baseline modules over isolated snapshots. Source-derived history, trusted review provenance, and evidence-bound pipeline assessments are kept distinct. See the [Phase 7 design and dashboard contracts](research_docs/Phase_7_Offline_Datasets_and_AICI.md).
- The [bounded offline smoke](research_docs/Phase_7_Offline_Smoke.json) evaluated 30 of 30 synthetic presentation records in three groups with zero rejections. It scanned 240 actual labelled-flow CSV records, excluded four duplicates, and evaluated 236. The existing volume heuristic returned 225 `NORMAL_FLOW` and 11 `ANOMALOUS_FLOW_RATE` outputs. Every public-data E5 result was `PENDING`. No detection accuracy or live availability was measured.
- Phase 7 milestone review reproduced and corrected inclusion of future-dated events in AICI history. The full suite passed 282 tests in 1.691 seconds on Windows with Python 3.13.15. All 281 previously passing tests were preserved. Rehashing confirmed all 19 audited source files and four ARDB JSONL files matched their recorded SHA-256 values. Python 3.12 was unavailable.
- Remaining Phase 7 gaps included unbiased comparative trials, separately authored holdout scenarios, trustworthy alignment of CICIDS wall-clock times, and authenticated review storage. The conservative E1 mixed-address limitation remains in force. Presentation is 8 December 2026, slot C2.

## Phase 8 Research Lab

- Phase 7 was committed locally as `4371edb34c6a1d70dc0aef05ccbf0628214831a8`. The working tree and index were clean before Phase 8 development.
- The [Research Lab](research_docs/Phase_8_Research_Lab.md) provides isolated dataset replay, a read-only investigation dashboard and an anonymized Slot C2 presentation. It binds to loopback and keeps research state outside the operational SOC. Launch with `python -B -m research_engine.research_dashboard`.
- Windows Python 3.13.15 passed 292 research tests and 162 unchanged operational SOC tests. The latter ran from a temporary source-only copy, with external network and subprocess calls blocked and without operational credentials or databases.
- The actual-data loopback smoke replayed 30 synthetic presentation records in three cases and 240 CICIDS Friday DDoS records without rejections. The public sample yielded 125 packet-volume heuristic alerts and 240 E5 `PENDING` results. No accuracy or measured live availability was established.
- Headless Chrome verified login, the three presentation cards, incident selection and all five decision stages at a 390-pixel mobile viewport.
- Phase 8 milestone validation passed 293 research and 162 isolated operational tests. Independent review reproduced premature access to incomplete case reports and verified the correction. Replay investigations bind the selected evidence ID, local dataset selection rechecks directory containment, and duplicate bearer headers are rejected. The dataset smoke counts were unchanged. Persistent multi-user research storage, live-lab ingestion and comparative research results remain pending.

## Pending roadmap

1. Review the Phase 9 working tree and validate the deployment settings in a separately authorized runtime session.
2. Run comparative experiments against the existing baseline with defensible dataset partitions.
3. Prepare the controlled laboratory demonstration and final evidence for 8 December 2026, slot C2.

## Phase 9 operational SOC modernization

- Phase 8 was committed locally as `780a6154c037fac715e78770f9f517c842fc85d5`. The reviewed Phase 9 milestone was committed locally as `6bc2187e7259b5c3fd51d3bbe19248d5b12bd370` after both isolated suites passed.
- The [Phase 9 audit and launch guide](research_docs/Phase_9_Operational_SOC.md) distinguishes corrected example settings from runtime evidence and records legacy firewall and service migration work.
- The operational UI now presents stored counters, receipt status, configured topology, AICI history and an evidence-linked advisory with no trusted provenance. The Research Lab retains separate storage, credentials and presentation mode. A source-only loopback preview is available using `python -B -m research_tests.run_isolated_soc --preview`.
- Windows Python 3.13.15 passed 293 research tests and 165 isolated operational tests. No live network service health or containment outcomes were measured.

## Phase 10 RESILIENT SOC

- Both modes use the shared offline design while retaining separate origins, credentials and stores. The [Phase 10 guide](research_docs/Phase_10_Resilient_SOC.md) records controls, chart sources, the Slot C2 workflow and anonymized screenshots.
- The isolated Phase 10 test suites passed 293 research tests and 165 operational tests on Windows with Python 3.13.15. The completed UI and pipeline diagnostic are recorded in local commit `345852f7a1617f3920f05d989a2a0e4d769039fc`.
- Final UI refinement kept the same research decisions and replay APIs. Chromium verified the five-stage selector, fingerprint copy interface, dataset-switch guard, drag-and-drop validation, replay counters, sticky navigation and all three Slot C2 outcomes at the requested desktop, laptop and projector widths, plus 390 px mobile. Comparative dataset evaluation remains next.
- The [pipeline diagnostic](research_docs/Pipeline_Diagnostic.md) verified distinct case bindings and actual dataset selections. It clarified E2 applicability when public wall-clock timestamps have no verified UTC offset and corrected binding of public-flow assessments into investigation reports. Final milestone validation passed 295 research tests and 165 isolated operational tests.

## Phase 11 scientific evaluation

- The [Slot C2 scientific summary](research_docs/Phase_11_Slot_C2_Scientific_Summary.md) records the final review of the frozen protocol, metric denominators, detection and decision matrices, and the 14 duplicate-evidence disagreements.
- The frozen [protocol](research_docs/Phase_11_Evaluation_Protocol.md) and [measured results](research_docs/Phase_11_Scientific_Results.md) record 3,000 ARDB records across 300 scenarios and 184,264 CICIDS scores from 200,000 sampled records. ARDB rubric-unsafe positives were 170/214 for the illustrative policy and 14/214 for E1–E5. The existing operational policy was not comparable on these fixtures. CICIDS volume recall was 2.70% and F1 was 4.96%.
- Research Analytics serves the measured aggregate results separately from unit tests and replay counters. Synthetic verification does not measure live service availability.
- Final automated validation passed 295 research and 165 isolated operational tests. In the duplicate controls, keeping both independent observations preserved HIGH reliability. Keeping only the repeated observation yielded MODERATE reliability in all 14 cases. The original rubric and published counts were preserved.

## Approved datasets and demonstration plan

### Phase 14 decision journey

- Research Mode can replay the pinned ten-record ARDB development shared-identity case separately from the existing presentation and holdout. Operational alert and incident views use the same explanation renderer with the existing read-only advisory. The shared case is HIGH on evidence reliability, AMBIGUOUS on attribution, DEFER on proportionality, DEFERRED on authorization and PENDING on verification. No engine rules or Phase 11 artifacts changed.
- Windows isolated validation passed 295 research and 165 operational tests. See the [decision journey guide and poster comparison](research_docs/Phase_14_Decision_Journey.md).

### Phase 15 operational evidence and response safety

- The lab operator reported one failed sign-in, event `EVT-HP-89953EF7` in incident 3, received by the operational SOC as LOW `BRUTE_FORCE_AUTH` / T1110. This was an operator-reported live observation. Phase 15 used isolated storage and did not reopen the operational record.
- The read-only journey now binds a selected operational record or incident bundle to its SOC ingestion receipts. A receipt establishes agent-request acceptance. E1 still requires independent evidence provenance, and E5 live outcome verification remains UNVERIFIED. The response console distinguishes the signature policy suggestion, passive `LOG_MONITOR` proposal and requirements for a disruptive response.
- New Portal failures below threshold are recorded as `AUTH_FAILURE`. Adequately reported threshold events retain `BRUTE_FORCE_AUTH`. Isolated single-failure and threshold-supported fixtures returned LOW, UNATTRIBUTABLE, DEFER, DEFERRED and UNVERIFIED across E1–E5 and produced no response actions. The Portal candidate patch was applied only to a temporary source copy and tested with a mocked detector. Phase 11 results are unchanged.
- Local validation passed 296 research tests and 167 isolated operational tests. Chromium exercised both modes with the synthetic authentication fixture, the ARDB presentation and shared-identity development demo, normal and anomalous CICIDS2017 selections, and the recorded scientific analytics. Guest deployment and live validation remain pending. [Phase 15 findings, limitations and deployment procedure](research_docs/Phase_15_Operational_Evidence.md)

### Phase 16 research-governed response safety

- The lab operator subsequently confirmed Phase 15 deployment, AUTH_FAILURE for one login failure, HIGH BRUTE_FORCE_AUTH / T1110 for three failures within 300 seconds, and LOW → UNATTRIBUTABLE → DEFER → DEFERRED → UNVERIFIED for the passive advisory. The operator reported ACT-10 in PENDING_IMPLEMENTATION being counted as an active control. Phase 16 used isolated storage and did not reopen those live records.
- Incident previews and response requests now share the exact proposal builder and existing research assessment. A policy request records its bounds and findings without dispatching. Approval rechecks the proposal, incident evidence and current review. The agent queue stays empty and E5 live results remain UNVERIFIED. The active-control count requires a recorded implementation and a current timer. Historical rows, including the reported ACT-10, retain their recorded authorization history.
- The isolated AUTH_THROTTLE request at the Portal authentication service for 600 seconds had no supplied rate or verified enforcement point. It returned LOW → UNATTRIBUTABLE → DISPROPORTIONATE → DENIED → UNVERIFIED. The historical pending fixture contributed zero active controls. Phase 15 detection behaviour and the Phase 11 datasets and results were preserved.
- Local validation passed 296 research tests and 171 isolated operational tests. Chromium exercised the denied policy request, historical pending action, both dashboard modes and the existing replays. The Phase 11 reviewer reconciled the frozen results and reproduced all 14 duplicate controls. Guest deployment of Phase 16 remains pending. [Phase 16 findings and operator procedure](research_docs/Phase_16_Governed_Response.md)

### Standalone laboratory demonstration runner

- Five signature-only fixtures reuse the approved SOC ingestion regression catalog. All five produced HTTP 202, a temporary SOC receipt and E1–E5 findings. SQL injection, command injection, path traversal and the XSS compatibility fixture were denied. Directory fuzzing was deferred. All live verification fields remained UNVERIFIED. XSS shares the COMMAND_INJECTION signature in the existing Portal fixture.
- The full offline research suite passed 302 tests. Tests mocked the benign before/after HTTP probes, input binding and result projection. No lab HTTP probes were executed during this validation. The optional live workflow correlates actual HTTP status samples with an operator-provided single-event SOC response.
- A source-only audit identified Portal reporting defaults that can imply enforcement or verification in MONITOR mode. Production Portal and SOC files and the Phase 11 experiments were untouched during this runner work. [Usage, competition checklist and source findings](research_docs/Lab_Demonstration_Runner.md)

The immediate competition scope contains exactly two datasets. UNSW-NB15 and ToN_IoT are outside this scope. The Phase 7 audit and smoke results above precede the planned comparative evaluation.

| Dataset | Planned evaluation |
| --- | --- |
| ARDB-v1 — Attack-Resilient Defence Benchmark | Target 10,000 synthetic records, with separate development scenarios, independently designed holdout scenarios and a 30-record presentation subset. Include normal activity, attack indicators, legitimate VPN activity, authorized testing, misleading telemetry, uncertain attribution, protected infrastructure, unsafe proposals, and simulated outcomes. Label synthetic provenance and keep ground truth separate from decision inputs. Draw holdout scenarios from an independent design as well as regression fixtures. |
| [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) | Use actual public files for external traffic evaluation. Inspect the schema before writing adapters, prevent label leakage, and keep duplicate records out of different partitions. If detection uses heuristics, evaluate frozen rules on compatible unseen records and describe the method accordingly. |

Report detection performance separately from defensive decision correctness. Public traffic labels cannot establish authenticity, asset identity, authorization, enforcement or service availability. Avoid claiming ground truth for those properties from CICIDS2017 labels.

- **Dataset Replay Lab** — Phase 8 implemented isolated CSV, JSON and JSONL uploads and bounded replay. The Lab distinguishes synthetic fixtures, registered public data and unverified uploads. Live-lab input remains pending.
- **Controlled lab demonstration** — Plan security-testing observations and dashboard alert visualization using the isolated Kali, CN-Router, CN-Server and Secure-Dashboard VMs. Preserve default-deny forwarding. No demonstration was executed during E5 implementation.
- **Dashboard and presentation** — Phase 8 implemented the offline SOC overview, replayed event stream, incident and IP investigation, E1–E5 decisions, configured topology, research metrics, and anonymized Slot C2 presentation. The operational dashboard stays separate.

## Approved supporting workstream — AICI

Analyst Investigation and Contextual Intelligence (AICI) supports explainable, provenance-aware SOC investigations and preserves the research title and five-engine architecture. Phase 6 completed the static [capability audit](research_docs/Unified_Research_Pipeline_Design.md#aici-capability-matrix). Phase 7 implemented baseline read-only projections for I1 Alert Explanation, I2 Historical Event Intelligence, I3 Evidence-backed IP Reputation, I4 Incident Timeline and Correlation, I5 Automated Analyst Investigation Report, and I6 Analyst Feedback and Reviewed History. Integration with the application remains pending.

Future AICI outputs must distinguish verified facts, reported claims, inferences, unknowns, and reviewed analyst dispositions. Retain provenance, evidence references, and correction history. Report missing intelligence as `UNKNOWN`. Deduplicate telemetry and account for time-bounded IP ownership. Historical counts and external reputation do not establish current malicious intent, and unverified history must never raise E1 reliability or bypass E1, E2, E3, or future E4 requirements. Private lab IPs must not receive fabricated external intelligence. Any research contribution remains subject to a literature review and experimental validation.

## Phase 17 offline candidate validation (13 December 2026)

Windows Python 3.13.15 via approved host execution because sandbox Python was unavailable. python -m unittest discover -s research_tests -v reported 302 tests OK (7.509 s). python research_tests/run_phase17_candidate.py applied both patches in temporary storage. Node syntax check passed, 7 bridge checks passed, 171 SOC tests OK and 133 Portal tests passed. Initial Portal run had one missing configuration fixture failure, resolved with a disposable synthetic file. Final combined PowerShell output-filter command returned 1 despite all four suite summaries reporting success. Results are from the individual suite summaries. No deployment, operational database, real configuration or live validation. See [Phase 17 candidate notes](research_docs/Phase_17_Live_Detection_Audit.md#phase-17-candidate-update-13-december-2026).
Verification rerun captured Python exit codes explicitly. Candidate runner exited 0 (7 bridge, 171 SOC, 133 Portal passed). Research discovery exited 0 (302 tests OK in 5.597 s). This resolves the earlier wrapper status discrepancy.
