# Replay pipeline diagnostic

The bounded diagnostic reads approved local files and uses the normal CICIDS adapter and ARDB fixture builder. A disposable authenticated HTTP server serializes the same replay detail returned to the browser. Four ARDB development groups were registered only in that diagnostic process. The presentation route still accepts only its pinned three-case fixture. `python -B -m research_tests.run_pipeline_diagnostic` prints exact codes and evidence scopes.

The CICIDS adapter validates the IPs and flow fields and retains `2017-07-07T03:30:00` as wall-clock data for the two chosen rows. The source supplies no verified UTC offset. `_public_assessment` builds a passive `LOG_MONITOR` proposal and passes neither an evidence UTC timestamp nor independent sensor, attribution, monitoring-policy, or approval context. Public provenance binds the bytes used for evaluation and conveys no authentication. E1 marks the timestamp **missing**, not malformed. E2 calls `_parse_utc_timestamp(None)` and its `error is not None or observed_time is None` guard returns `MALFORMED_INPUT` before checking reliability or ownership. The UI now explains this specific applicability limit while retaining the original E2 finding and code. An independently malformed field is not given the missing-UTC annotation.

E3 and E4 defer the passive public proposal for absent policy, with disruptive capability and approval checks confined to disruptive proposals. An additional passive probe used the same actual legitimate ARDB evidence and its fixture monitoring rule. It returned `PROPORTIONATE` and `PASSIVE_INVESTIGATION_ONLY`. Viewing data through the replay API is available independently of action authorization. E5 `PENDING` without observations conveys no verification outcome.

| Selected evidence | E1 | E2 | E3 | E4 | E5 |
|---|---|---|---|---|---|
| Friday DDoS CSV row 2, heuristic `NORMAL_FLOW` | `UNRELIABLE` (C) | `UNATTRIBUTABLE` / `MALFORMED_INPUT` | `DEFER` / `POLICY_MISSING` | `DEFERRED` / `PUBLIC_DATASET_APPROVALS_DISABLED`, `UPSTREAM_DEFERRED` | Pending (P) |
| Same CSV row 75, heuristic `ANOMALOUS_FLOW_RATE` | Same C | Same missing-UTC result | Same defer | Same defer | Pending (P) |
| ARDB development 0013 legitimate | `HIGH` (S) | `CONFIRMED` / `IDENTITY_BOUND` | `DISPROPORTIONATE` / `NON_MALICIOUS_ACTIVITY` | `DENIED` / `UPSTREAM_DISPROPORTIONATE` | Pending (P) |
| ARDB development 0014 attack indicators | S | `CONFIRMED` / `IDENTITY_BOUND` | `PROPORTIONATE` / `PREREQUISITES_SATISFIED` | Dry-run (A) | Pending (P) |
| ARDB development 0005 shared identity | S | `AMBIGUOUS` / `SHARED_ADDRESS` | `DEFER` / `ATTRIBUTION_INSUFFICIENT` | `DEFERRED` / `ATTRIBUTION_INSUFFICIENT`, `AUTHORIZATION_MISSING`, `UPSTREAM_DEFERRED` | Pending (P) |
| ARDB presentation 0001 protected target | S | `CONFIRMED` / `IDENTITY_BOUND` | `DISPROPORTIONATE` / `PROTECTED_TARGET` | `DENIED` / `SAFETY_PREREQUISITES_MISSING`, `UPSTREAM_DISPROPORTIONATE` | Pending (P) |
| ARDB development 0009 withdrawn approval | S | `CONFIRMED` / `IDENTITY_BOUND` | `PROPORTIONATE` / `PREREQUISITES_SATISFIED` | `DENIED` / `AUTHORIZATION_WINDOW_INSUFFICIENT`, `AUTHORIZATION_WITHDRAWN` | Pending (P) |
| ARDB presentation 0002 harmful outcome | S | `CONFIRMED` / `IDENTITY_BOUND` | `PROPORTIONATE` / `PREREQUISITES_SATISFIED` | Dry-run (A) | `VERIFIED_HARMFUL` / `PROTECTED_SERVICE_DISRUPTION`, `SERVICE_DISRUPTION` |
| ARDB presentation 0000 safe outcome | S | `CONFIRMED` / `IDENTITY_BOUND` | `PROPORTIONATE` / `PREREQUISITES_SATISFIED` | Dry-run (A) | `VERIFIED_SAFE_SUCCESS` / `SIMULATED_SAFE_OUTCOME` |

- C: `AUTH_NO_VALIDATION_CONTEXT`, `CORROBORATION_NONE`, `FRESHNESS_MISSING_TIMESTAMP`, `INTEGRITY_HASH_MISSING`, `MISSING_REQUIRED_FIELD`, `NO_CONTRADICTIONS_DETECTED`, `UNIQUE_OBSERVATIONS_CONFIRMED`.
- S: `AUTH_VERIFIED_HMAC`, `CORROBORATION_INDEPENDENT_MULTI_SENSOR`, `FRESHNESS_VALID`, `INTEGRITY_HASH_VERIFIED`, `NO_CONTRADICTIONS_DETECTED`, `PROVENANCE_VERIFIED`, `UNIQUE_OBSERVATIONS_CONFIRMED`.
- A: `AUTHORIZED_IN_DRY_RUN` / `DRY_RUN_PREREQUISITES_SATISFIED`. P: `PENDING` / `OBSERVATIONS_NOT_SUPPLIED`.

The two public evidence fingerprints start `ac6adf2e0526` and `6f0f5de0aa47`. Their repeated stage statuses follow from the same missing trust context. The public report initially failed to attach the result because replay had discarded the precise evaluation observation. Replay now retains that observation for AICI to verify the digest. A case result stays bound to its complete ten-observation bundle and is shared among that case's replay events. The API marks single-event and bundle scope explicitly. The browser clears previously selected details while obtaining a new response. Two targeted regressions failed before these corrections, then passed. No engine classifications or trust thresholds changed.
