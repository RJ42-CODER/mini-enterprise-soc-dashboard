# Aavishkar standalone laboratory demonstration runner

Run these commands from the Resilient SOC repository root. The runner uses the existing Python environment. Fixture mode also needs the SOC's already-installed Flask and Requests dependencies. There is no Portal deployment step.

## Competition checklist

1. Prepare the fixture presentation first. Pick one case, show the actual temporary SOC signature and receipt, then open the E1–E5 findings. Use a second case to contrast a denial with a deferral.
2. Identify the provenance before presenting any result. **Mocked signature input** means the Portal detector is represented by the expected fixture signature. **Synthetic telemetry** means the fixture was really ingested and assessed by an in-process SOC with disposable storage. **Actual HTTP availability** means the runner received a status from the fixed lab endpoint. **Operator-supplied SOC response** means the operator copied the existing single-event read-only review.
3. If the supervised live lab is available, confirm the approved isolated network, WAF MONITOR and Phase 16 dispatch-disabled state off-screen. Use the before/after commands around an independently authorized observation. Keep analyst credentials and the raw SOC response off the projector. If the lab or the capture is unavailable, use the offline fixture.
4. Show the receipt separately from E1 sensor provenance. End with the actual E4 outcome and E5 UNVERIFIED. Two availability samples establish only the HTTP status at those times. They do not measure containment, continuous service availability or performance.

## Mode 1. Offline signature-only fixtures

```powershell
python -B -m research_engine.lab_demo fixture sql-injection
python -B -m research_engine.lab_demo fixture command-injection
python -B -m research_engine.lab_demo fixture path-traversal
python -B -m research_engine.lab_demo fixture xss
python -B -m research_engine.lab_demo fixture directory-fuzzing
```

The runner extracts the literal signature/MITRE mapping from the existing [SOC signature-ingestion regression](../test_soc_backend.py). XSS uses the compatibility signature asserted by the existing Portal test `tests/test_waf.py::test_cross_site_scripting_blocked`. Fixture mode supplies only a normalized signature, fictional IP, event ID and timestamp. The in-process Flask test client records ingestion and runs the Phase 16 assessment. The database and one-run credentials are disposable. Socket access is blocked and the runner never imports or begins a Portal service. Fixture mode cannot measure live HTTP availability.

| Case | Actual isolated SOC signature | E1 | E2 | E3 | E4 | E5 |
| --- | --- | --- | --- | --- | --- | --- |
| SQL injection | SQL_INJECTION | LOW | UNATTRIBUTABLE | DISPROPORTIONATE | DENIED | UNVERIFIED |
| Command injection | COMMAND_INJECTION | LOW | UNATTRIBUTABLE | DISPROPORTIONATE | DENIED | UNVERIFIED |
| Path traversal | PATH_TRAVERSAL | LOW | UNATTRIBUTABLE | DISPROPORTIONATE | DENIED | UNVERIFIED |
| XSS compatibility mapping | COMMAND_INJECTION | LOW | UNATTRIBUTABLE | DISPROPORTIONATE | DENIED | UNVERIFIED |
| Directory fuzzing | DIR_FUZZ | LOW | UNATTRIBUTABLE | DEFER | DEFERRED | UNVERIFIED |

All five isolated ingestions returned HTTP 202 with a recorded receipt. These outcomes validate signature ingestion, assessment wiring and the report. They do not measure the Portal detector, exploitability, or true or false positives.

## Mode 2. Capture real availability and review an existing observation

The fixed endpoints are Portal `http://192.168.30.10/` and SOC `http://192.168.57.20:8443/api/health`. Each capture sends one benign GET to each endpoint. It records status, 2xx availability and a UTC interval. It discards response bodies, does not follow redirects and accepts no URL override or credential. Use this mode only from the approved lab host after verifying those addresses.

1. Before the approved observation, run the first command. Keep its file private to the host.

   ```powershell
   python -B -m research_engine.lab_demo before sql-injection --isolated-lab | Out-File -Encoding utf8 "$env:TEMP\aavishkar-before.json"
   ```

2. In the already authenticated Operational SOC, open the selected alert's **Decision Journey**. In the browser's Network panel, locate the existing GET response for `/api/soc/context/investigation?event_id=…`. Save **only its JSON response body** as `$env:TEMP\aavishkar-review.json`. Keep the raw response private because it may include analyst notes. Copy neither request headers nor a browser request command. Use the exact `EVT-HP-XXXXXXXX` event ID from the alert.
3. Run the after command, substituting the actual event ID. Repeat the pair separately for each selected case. Omit both review arguments to capture availability when the SOC did not produce usable evidence.

   ```powershell
   python -B -m research_engine.lab_demo after sql-injection --isolated-lab --before "$env:TEMP\aavishkar-before.json" --soc-review "$env:TEMP\aavishkar-review.json" --event-id EVT-HP-AB12CD34
   ```

The after report checks the selected ID, single-event scope, evidence digest and Phase 16 safety fields. It reports whether the recorded ingestion time falls between the captures. A saved JSON response is operator-supplied evidence and has no independent transport attestation. A signature match is an association for review, not proof that an experiment generated the event. Both the command injection and XSS cases can yield `COMMAND_INJECTION`, so the runner reports shared-signature uncertainty for live records. Without separately reviewed Portal category evidence, report the case as ambiguous.

## Source-only review of legacy mitigation reporting

| Location in the inspected source | Finding |
| --- | --- |
| [Portal detector, lines 286–304](<C:/secure-portal/security_agent/detector.py:286>) | A detection without an explicit action defaults to `BLOCKED`; the evidence dictionary defaults to `VERIFIED` and a proposed status code. This can coexist with an outcome of `MONITORED`. The detector separately derives the actual response gate from WAF mode. |
| [WAF pattern rules, lines 590–750](<C:/secure-portal/security_agent/waf.py:590>) and [Flask request hook, lines 193–214](<C:/secure-portal/app.py:193>) | Multiple SQL injection, command injection, XSS and traversal rule dictionaries carry a block action and `VERIFIED` even when they select a monitored outcome and mark perimeter enforcement false. The Flask hook returns a WAF rejection only if the detector's separate block flag is true. The dictionary's status is not the observed response. |
| [Portal directory tracker, lines 500–563](<C:/secure-portal/security_agent/detector.py:500>) | The explicit suspicious-path branch can record `BLOCKED`, `ENFORCED` and `VERIFIED` from the observed error status. The repeated-probe threshold records throttling and a proposed 429 before independent evidence of a client-visible rejection. A 404 or tracker threshold alone establishes no WAF block. |
| [Portal authentication and port reporting, lines 619–633 and 724–739](<C:/secure-portal/security_agent/detector.py:619>) | Local lockout bookkeeping and monitored port aggregation can also set enforcement or verification fields. These fields do not establish independent verification. |

The review was of local source. It did not determine which paths the deployed Portal took. For this demonstration, treat Portal mitigation labels as reported claims. Use the actual HTTP status for availability and the Phase 16 assessment for authorization. Keep E5 live outcome UNVERIFIED.
