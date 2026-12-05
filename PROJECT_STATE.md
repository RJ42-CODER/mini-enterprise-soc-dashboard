# AAVISHKAR 2026–27 project state

**Attack-Resilient Automated Defence: Preventing Unintended Network Disruption in Enterprise Security Systems**

Vidyalankar Institute of Technology · Engineering & Technology · Undergraduate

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

Before staging, `avishkar-research` pointed to baseline `cc700e87c71d2b0b91584a43deeaf536b9f2352c` and the tracked-file diff was empty. The seven-file milestone scope contains the standalone engine, synthetic tests, and project documentation. E2 remains pending.

## Known limitations

- E1 assumes correctly provisioned sensor keys, hosts, collectors, and trust domains and bounded clock skew. Key management and independently verified authentication mechanisms beyond HMAC are outside E1.
- Replay detection and cross-observation contradictions are scoped to one bundle. Connected grouping can reduce the reported corroboration count when collectors overlap transitively. Bundle construction and evidence correlation remain separate concerns.
- Synthetic unit tests verify the covered rules. Comparative operational effectiveness, disruption rates, and scientific novelty have not been established.

## Pending roadmap

| Phase | Proposed work |
| --- | --- |
| E2 | Source Attribution Engine |
| E3 | Action Proportionality Engine |
| E4 | Defensive Action Authorization Engine |
| E5 | Independent Enforcement Verification Engine |
| E6 | Comparative experimental evaluation |
| E7 | Research and copyright documentation |
