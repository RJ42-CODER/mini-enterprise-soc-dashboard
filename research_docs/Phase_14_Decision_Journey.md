# Explainable SOC analyst decision journey

**8 December 2026 · Slot C2**

## What the implementation reuses

The Operational SOC already reports alerts, incidents and bounded same-address history. Its signed-in analyst context route uses AICI and the advisory research pipeline with an empty trust context. Phase 14 adds entry points on an alert and on an incident. The alert advisory uses the selected event only. The incident advisory uses up to 32 records carrying that incident ID. AICI address history is contextual and does not enter the alert advisory. No operational records acquire synthetic provenance, approvals or independent observations.

The Research Lab already normalizes public flows, validates its pinned synthetic presentation file, opens replay evidence and renders recorded E1–E5 results. Phase 14 adds a separate dataset option, **ARDB development · shared identity analyst demo**. It reads the existing `ardb_development.jsonl`, checks its Phase 11 SHA-256, and selects the ten rows of `ardb-v1-development-0005`. The existing fixture builder supplies the inputs. The holdout and three presentation cases remain separate. No label file is read by the demo. Replay those ten records, choose **Inspect case-journey** from Overview, then open **Decision walkthrough**.

## Engine contract and explanation rules

Both modes use the same deterministic browser renderer. It displays pipeline statuses and reasons unchanged, adds plain-language wording for known reasons, and keeps all emitted codes and missing prerequisites in Technical details. Evidence references are scoped to the selected record or bundle. Passing checks are shown only where supported by a specific emitted reason. Unknown fields and details outside the retained projection stay unavailable.

| Engine | Inputs checked | Output and demonstrated reasons |
| --- | --- | --- |
| E1 Evidence Reliability | Snapshot and trusted sensor registry, digest and HMAC, provenance, evaluation time and freshness limits, distinct trusted corroboration domains and collectors. The fixture requires two independent sources and uses a 300-second freshness bound. | Reliability tier and reason codes. The shared case returns `HIGH`, including `AUTH_VERIFIED_HMAC` and `CORROBORATION_INDEPENDENT_MULTI_SENSOR`. |
| E2 Attribution | Exact E1-qualified evidence, UTC observation time, proposed IP, independently supplied activity digest and time-bounded asset associations or proxy context. | Attribution tier and evidence fingerprint. `AMBIGUOUS` / `SHARED_ADDRESS` means the recorded fixture asset association supplies no exclusive ownership. |
| E3 Proportionality | Normalized action kind and target, duration, service, rate and enforcement point if applicable, safety policy, inventory and protection, dependencies, current reviewed activity and upstream evidence. | Proportionality decision, prerequisites and assessment fingerprint. `DEFER` / `ATTRIBUTION_INSUFFICIENT` leaves the proposed action unsupported. |
| E4 Authorization | Recomputed upstream evidence, policy and proposal binding, dry-run mode, matching authority, scope, window, denial and withdrawal evidence. | Dry-run status, missing information and fingerprint. Shared case `DEFERRED` / `ATTRIBUTION_INSUFFICIENT`, `AUTHORIZATION_MISSING`, `UPSTREAM_DEFERRED`. Withdrawn case `DENIED` / `AUTHORIZATION_WITHDRAWN`. |
| E5 Independent Verification | Prior bound dry-run result plus trusted simulation plan, independently authenticated observations, UTC phases, scope and required service inventory. | Verification status, mode and reasons. Shared case `PENDING` / `OBSERVATIONS_NOT_SUPPLIED`. A simulated harmful result preserves adverse evidence. No live mitigation is verified. |

The UI exposes selected records and sanitized fixture evidence, including event IDs, addresses, telemetry and payload fingerprints where supplied. HMACs and trusted credentials remain outside the panel. E1 checks can reference original signed inputs without exposing signatures. Outcome references are shown separately from decision evidence. The UI cannot reconstruct a full engine trace from a stage summary. Missing thresholds, original packets, or current business dependencies remain unavailable or limited to what the selected fixture recorded.

Typed contracts and reason enums are in the [E1 evaluator](../research_engine/evidence_reliability.py#L1343), [E2 evaluator](../research_engine/source_attribution.py#L278), [E3 evaluator](../research_engine/action_proportionality.py#L473), [E4 evaluator](../research_engine/defensive_authorization.py#L317), [E5 evaluator](../research_engine/enforcement_verification.py#L455), and the [pipeline projection](../research_engine/research_pipeline.py#L62). The public UTC warning is a presentation annotation. It retains the original E2 reason in Technical details.

## Poster comparison · shared IP

| | Illustrative alert-only policy | Evidence-aware E1–E5 |
| --- | --- | --- |
| Inputs used | Reported malicious verdict | Exact ten-observation bundle, fixture registry and ownership, policy and proposal binding |
| Actual output in this case | Hypothetical positive using the frozen illustrative rule | `HIGH → AMBIGUOUS → DEFER → DEFERRED → PENDING` |
| Why | The rule fires on a reported malicious verdict | Independent sensors corroborate the activity. The IP is still shared and no matching authority is available. |
| Possible consequence | An IP block could affect other users of the same address | Passive investigation continues. Confirm ownership and review service dependencies before reconsidering the proposed 30-second IP block. |

This is one synthetic development example. The illustrative policy is not the operational SOC. Consequences are possible effects, not measured disruption. Phase 11 holdout results are unchanged.

## Scenario checks

| Scenario | E2 | E4 | E5 |
| --- | --- | --- | --- |
| Normal CICIDS row 2 | Unattributable, UTC unavailable | Deferred | Pending |
| Anomalous CICIDS row 75 | Unattributable, UTC unavailable | Deferred | Pending |
| ARDB shared identity 0005 | Ambiguous | Deferred | Pending |
| ARDB protected target | Confirmed | Denied | Pending |
| ARDB withdrawn authorization 0009 | Confirmed | Denied | Pending |
| ARDB safe simulation | Confirmed | Authorized in dry run | Verified safe success, simulated |
| ARDB harmful simulation | Confirmed | Authorized in dry run | Verified harmful, simulated |

The operational fixture exercised an authenticated analyst session and actual stored evidence in a temporary DB. Its missing binding is explained as missing independent trust. No live service or data was accessed. The separate deployment runbook remains outside this phase.
