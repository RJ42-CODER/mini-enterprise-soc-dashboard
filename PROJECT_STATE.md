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

**E4 milestone complete.** Final offline validation with `python -m unittest discover -s research_tests -v` passed all 204 tests in 0.523 seconds on Windows with Python 3.13.15. This includes 29 E1, 49 E2, 69 E3, and 57 E4 tests. Python 3.12 was outside this run. E4 remains dry-run only and relies on current authorization snapshots. Its replay identifier does not enforce uniqueness across requests.

## Known limitations

- E1 assumes correctly provisioned sensor keys, hosts, collectors, and trust domains and bounded clock skew. Key management and independently verified authentication mechanisms beyond HMAC are outside E1.
- **Pending cross-engine compatibility issue.** When authenticated observations in one bundle use IPv4 and IPv4-mapped IPv6 spellings for the same source, E1 compares the source literals and rejects the bundle. E2 normalizes the addresses for reporting and preserves the E1 rejection. A coordinated normalization change and compatibility tests remain pending. E1 implementation and tests were unchanged in this milestone.
- Replay detection and cross-observation contradictions are scoped to one bundle. Connected grouping can reduce the reported corroboration count when collectors overlap transitively. Bundle construction and evidence correlation remain separate concerns.
- E2 assumes accurate independently provisioned asset mappings, proxy correlations, sensor source semantics, and synchronized clocks. It does not ingest live inventory, resolve per-flow NAT or proxy chains, or establish malicious intent or containment suitability.
- E3 assumes independently provisioned reviews and exact capability attestations, reliable clocks, and complete current inventory, dependency, and withdrawal records. An offline evaluation cannot discover an omitted revocation. E3 supports single-IP proposals, refuses known collateral impact, and does not verify live expiry, recovery, or rollback outcomes. The E1 address-normalization limitation is preserved and covered by an E3 regression test.
- E4 assumes authenticated independent producers and complete current authorization snapshots. Public decision and replay fingerprints are descriptive and do not prove identity or consumption. Cross-request replay prevention and live authorization are outside E4. The E1 mixed IPv4 and IPv4-mapped IPv6 rejection remains unchanged and is covered by an E4 regression.
- The E4 review reproduced a direct E3 boundary limitation where an arbitrary root object's `__class__` callback could run before evidence validation. E4 rejects unsupported root input types before invoking E3. E3 remains unchanged, and untrusted objects must cross the application boundary as plain data.
- Synthetic unit tests verify the covered rules. Comparative operational effectiveness, disruption rates, and scientific novelty have not been established.

## Pending roadmap

1. E5 Independent Enforcement Verification.
3. Cross-engine security and compatibility review.
4. AICI capability audit and I1–I6 implementation.
5. CICIDS2017 and UNSW-NB15 dataset evaluation.
6. Controlled attack-resilient defence benchmark.
7. Baseline versus proposed framework comparative experiments.
8. Professional dashboard redesign and research visualization.
9. Offline anonymous presentation mode.
10. Final presentation evidence and research documentation.

Dataset evaluation must report detection performance separately from defensive decision correctness. Traffic labels do not provide ground truth for authenticity, attribution, authorization, or availability.

## Approved supporting workstream — AICI (pending)

Analyst Investigation and Contextual Intelligence (AICI) is a proposed supporting workstream for explainable, provenance-aware SOC investigations. It preserves the research title and five-engine architecture. The approved module sequence is I1 Alert Explanation Engine, I2 Historical Event Intelligence, I3 Evidence-backed IP Reputation, I4 Incident Timeline and Correlation, I5 Automated Analyst Investigation Report, and I6 Analyst Feedback and Reviewed History. The capability audit and implementation remain pending separate authorization.

Future AICI outputs must distinguish verified facts, reported claims, inferences, unknowns, and reviewed analyst dispositions. Retain provenance, evidence references, and correction history. Report missing intelligence as `UNKNOWN`. Deduplicate telemetry and account for time-bounded IP ownership. Historical counts and external reputation do not establish current malicious intent, and unverified history must never raise E1 reliability or bypass E1, E2, E3, or future E4 requirements. Private lab IPs must not receive fabricated external intelligence. Any research contribution remains subject to a literature review and experimental validation.
