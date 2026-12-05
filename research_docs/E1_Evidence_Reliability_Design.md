# Phase E1 — Evidence Reliability Engine Design

**Project:** Attack-Resilient Automated Defence: Preventing Unintended Network Disruption in Enterprise Security Systems

**Module:** `research_engine/evidence_reliability.py`

**Phase:** E1 (Standalone Evidence Reliability Evaluation)

---

## 1. Purpose & Security Motivation

Automated defensive systems (SOAR / autonomous containment agents) often trigger network-disruptive actions (such as `BLOCK_IP`) directly from alert severity or self-reported ML/rule confidence. An adversary or misbehaving telemetry source can exploit that assumption via:

- **Alert forgery / unauthenticated injection**: Submitting synthetic alerts claiming high confidence.
- **Replay & alert amplification**: Resubmitting identical alerts with new event IDs to simulate multi-alert consensus.
- **Correlated single-domain noise**: Two probes reading the exact same log/collector pretending to be independent corroboration.
- **Stale or future-dated telemetry**: Replaying historical incidents or skewing timestamps.
- **Contradictory telemetry**: Mixing benign and malicious verdicts, conflicting IPs, or impossible protocol semantics (e.g., `HTTP_404` with status `200`).

Phase E1 isolates **evidence reliability evaluation** as a deterministic, conservative, rule-based gate prior to attribution (E2), policy proportionality, and final action authorization.

---

## 2. Core Invariants

1. **Reported confidence is never evidence reliability.** Any `confidence` / `reported_confidence` field is ignored during reliability grading and flagged via `REPORTED_CONFIDENCE_DISCOUNTED`.
2. **Self-reported trust claims are never honored without a trusted validation context.** Flags such as `claimed_authentic=True` or `claimed_independent=True` are ignored and explicitly logged in `self_reported_claims_rejected`.
3. **Rule-based conservative grading (no arbitrary numeric weights).** Each dimension yields an explicit status (`PASS`, `WARN`, `FAIL`, `UNVERIFIED`), and the overall tier (`HIGH`, `MODERATE`, `LOW`, `UNRELIABLE`) follows strict boolean/set-theoretic invariants.
4. **Independence requires trusted lineage.** The registry binds each sensor to a trust domain, host, and collector. Domains linked through a registered collector form one corroboration group, including transitive links. The lexicographically first domain represents each group.

---

## 3. Architecture & Evaluation Pipeline

### Input Types
- `observations`: Single mapping, `EvidenceObservation`, or sequence of observations.
- `validation_context` (`Optional[TrustedValidationContext]`): Control-plane registry of `TrustedSensorRecord` entries (`sensor_id`, `trust_domain`, `shared_secret`, `expected_host`, `expected_collector_id`, `enabled`) and freshness bounds (`max_age_seconds=300`, `hard_expiry_seconds=3600`, `max_future_skew_seconds=60`, `min_independent_sensors=2`).
- `reference_time` (`Optional[datetime]`): Optional UTC reference clock enabling deterministic evaluation and reproducible unit tests.

### Evaluation Stages
1. **Normalization & Structural Validation**: Validates configuration types, registry key consistency, nonnegative integer freshness bounds, `max_age_seconds <= hard_expiry_seconds`, and a corroboration threshold of at least two. Observation validation covers field types, known verdicts, IP literals, finite numeric values, and serializable JSON-shaped telemetry. Invalid configuration or evidence produces structured failure diagnostics.
2. **Integrity Verification**: Computes canonical SHA-256 over the evidentiary core (`compute_payload_digest`) and compares in constant time (`hmac.compare_digest`) if `payload_sha256` is supplied (or required by context).
3. **Freshness Verification**: Enforces explicit timezone-aware UTC timestamps (`Z` or explicit offset) or non-negative finite epoch timestamps. Checks:
   - `age < -max_future_skew_seconds` -> `FAIL` (`FRESHNESS_FUTURE_SKEW`)
   - `age > hard_expiry_seconds` -> `FAIL` (`FRESHNESS_EXPIRED`)
   - `age > max_age_seconds` -> `WARN` (`FRESHNESS_STALE`)
   - Otherwise -> `PASS` (`FRESHNESS_VALID`)
4. **Authenticity & Provenance Verification**:
   - Without `TrustedValidationContext`, authenticity remains `UNVERIFIED`.
   - A registered and enabled sensor must present a valid HMAC-SHA256 signature under its configured secret to receive authenticity `PASS`. A supplied signature is always checked when a key exists. With optional HMAC, a missing signature leaves authenticity `UNVERIFIED`. An enabled record without a key also remains `UNVERIFIED`.
   - Provenance `PASS` requires the reported host and collector to match both trusted registry entries. Missing observed or registered lineage yields `WARN`. A mismatch yields `FAIL` and a provenance contradiction.
5. **Deduplication**:
   - Repeated event IDs with equal fingerprints are duplicates. Reused IDs with different fingerprints generate an explicit contradiction.
   - Matching fingerprints across IDs are duplicates. The fingerprint includes sensor, host and collector lineage, IPs, signature, verdict, telemetry, and the parsed UTC timestamp. The digest and HMAC retain the original timestamp representation in the canonical core.
   - Every copy contributes to worst-case checks. Copies from the same sensor cannot add corroboration.
6. **Contradiction Detection**:
   - **Internal semantics**: e.g., `HTTP_404` paired with HTTP `2xx`; `PORT_SCAN` with `distinct_ports <= 1` and `syn_ratio == 0.0`; `BENIGN` verdict paired with `CANARY_TRIGGERED` / `SQL_INJECTION` / `COMMAND_INJECTION` without `authorized_test`.
   - **Cross-observation conflicts**: Opposing malicious vs benign verdicts, conflicting `source_ip` or `target_ip` across bundle, or mixing attack signatures with non-attack operational signatures (`HEARTBEAT`, `AUTH_SUCCESS`).
7. **Independent Sensor Corroboration**:
   - Counts connected groups of configured domains and collectors from fresh, HMAC-verified observations with verified host and collector lineage, complete required fields, and no internal semantic conflict. Integrity `PASS` and optional missing digest `WARN` are eligible. A bundle contradiction overrides the tier regardless of count.

---

## 4. Conservative Reliability Tier Matrix

| Tier | Necessary Conditions |
| :--- | :--- |
| **`UNRELIABLE`** | Empty bundle, invalid trust configuration, any contradiction, any authenticity/integrity/provenance failure, any excessive future skew, or failed freshness for every observation. |
| **`LOW`** | No `UNRELIABLE` trigger, with any unverified authenticity, any freshness warning or failure, any missing required field, or zero eligible corroboration groups. |
| **`MODERATE`** | All observations are fresh and HMAC-verified, required fields are present, there are no hard failures or contradictions, and at least one corroboration group qualifies. The threshold, verified digests, or complete verified provenance required for `HIGH` is missing from the bundle. |
| **`HIGH`** | All observations are fresh, HMAC-verified, digest-verified, and have verified host and collector lineage. Required fields are present, there are no contradictions, and the independent corroboration group count meets the configured threshold (default two). |

---

## 5. Assumptions & Limitations

1. **Out-of-Band Key Distribution**: `TrustedValidationContext` assumes sensor `shared_secret` values and `trust_domain` mappings are provisioned securely by the control plane. E1 does not manage key rotation or PKI certificates.
2. **Same-Host Clock Synchronization**: Freshness checks assume bounded NTP clock skew (`max_future_skew_seconds=60`). Severe unsynchronized clock drift between sensors and the SOC engine will trigger false staleness or future-skew rejections.
3. **Cross-Observation Bundle Scope**: Contradiction and deduplication checks operate on the observation bundle passed to `evaluate(...)`. Historical cross-bundle replay detection over a sliding window requires integration with stateful storage in later phases.
4. **Canonical Field Subset**: `compute_payload_digest` and `compute_hmac_signature` bind to a defined canonical core (`observation_id`, `sensor_id`, `collector_id`, `provenance_host`, `source_ip`, `target_ip`, `signature`, `verdict`, `timestamp`, `telemetry`). Fields outside this core are not integrity-protected by E1.
5. **Attribution Not Yet Evaluated**: E1 assesses *evidence reliability* only. Shared NAT gateways, dynamic IPs, and action proportionality belong to subsequent phases (E2+).
