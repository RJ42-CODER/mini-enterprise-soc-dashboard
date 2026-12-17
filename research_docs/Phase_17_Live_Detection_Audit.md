# Phase 17 — End-to-end live detection audit

12 December 2026 · Read-only source review · Approval pending

## 1. Current status and evidence boundary

**The Windows Portal has all four content rules and the SOC accepts their wire signatures. The first missing live observation is unknown.** Start with one inert marker on GET / and find its Portal event before investigating the UI. An HTTP 200 is compatible with a detection in MONITOR.

Reviewed the local avishkar-research working tree including pending changes and C:\secure-portal. No guest session, deployed source, operational database or live traffic was inspected. No requests, tests, service changes or deployments performed. The only deliverable is this report. The team reports live single and threshold failures, historical directory alerts, and 302 research, 171 SOC and 133 Portal tests passing. PROJECT_STATE.md records 302 offline checks including mocked probes. [Phase 15](Phase_15_Operational_Evidence.md) and [Phase 16](Phase_16_Governed_Response.md) distinguish operator observations from isolated results. None establishes fresh delivery of the four signatures.

Portal tests/test_waf.py covers query/form SQL, MONITOR SQL, other content rules, rejection, delivery mocks, limits and 404s. tests/test_defensive_controls.py checks local mitigation records, progressive state, resets, policy and aggregate scan evidence. test_soc_backend.py test_22 starts at ingestion. Its receipt, legacy authentication and governed throttle tests use isolated storage. research_engine/lab_demo.py extracts signature literals for disposable fixtures and flags shared signatures. Its optional availability observations do not produce deployed attack records. Keep these evidence classes separate.

## 2. Detection matrix

Source anchors are Portal app.py:193–214, 282–320, 413–496, security_agent/waf.py:336–754, detector.py:185–813 and SOC soc_backend.py:711–935, 2430–2839. IDs are local ATT&CK labels, not proof of technique execution. Severity is the normal producer value unless noted. A proposal in the last column means an operational alert and incident are supported **if accepted and stored**. No proposal implies execution.

|Input and detector|Wire → stored signature|Severity / method|ID|Incident proposal or visibility|
|---|---|---|---|---|
|Ordinary GET, no rule match|None expected|—|—|Availability only, anomaly possible|
|Root form rejection below threshold, Phase 15|LOGIN_FAILED event with AUTH_FAILURE signature|Low sliding_window, unknown class|—|LOG_MONITOR|
|Third failure in decay window, count, threshold and window supplied|AUTH_BRUTE_FORCE event with BRUTE_FORCE_AUTH|High sliding_window|T1110|AUTH_THROTTLE 600 s|
|Existing lockout, POST /|BRUTE_FORCE_AUTH|High rule|T1110 if retained|Same throttle, check pattern evidence separately|
|SQL regex on normalized text or recognized SQL scanner agent|SQL_INJECTION|Critical rule|T1190|APP_REJECT|
|Command interpreter or command pattern regex|COMMAND_INJECTION|Critical rule|T1059|APP_REJECT|
|Traversal or sensitive filename regex|PATH_TRAVERSAL|High rule|T1083|APP_REJECT|
|Script, DOM or markup regex|COMMAND_INJECTION with metadata.attack_type CROSS_SITE_SCRIPTING|High rule|T1059 inherited, misleading|APP_REJECT, no separate XSS series|
|Scanner agent, suspicious path/extension, associated 404, distinct 404 burst or active throttle|DIR_FUZZ|High rule|T1083|BLOCK_IP 900 s|
|Disallowed method, excessive body including Flask 413, fixed request limit|DIR_FUZZ compatibility|Medium, medium, low respectively, rule|T1083 inherited|Same block, label alone cannot establish discovery|
|SOC receives raw HTTP_404 or equivalent with top-level path|DIR_FUZZ on explicit hit or distinct threshold|Rule, default medium or high for selected paths|T1083|Same block, benign or insufficient probes can yield no alert|
|Clean WAF path, rate window or burst|HTTP_RATE_ANOMALY|Medium/high sliding_window|None inherent|LOG_MONITOR, anomaly|
|Feature inference after earlier checks|ML_HTTP_ANOMALY|Low/medium heuristic_feature_inference|None inherent|LOG_MONITOR, inspect stored class|
|Separate network_sniffer.py distinct destination ports per source, legacy connection helper|PORT_SCAN|High configurable aggregate or low single, rule fallback|T1046|BLOCK_IP 1800 s, single record insufficient to establish scan|
|Dynamic honeypot nonce match, separate direct POST|CANARY_TRIGGERED|SOC default medium despite high comment, rule|T1083|BLOCK_IP 3600 s, possible Slack notification, exclude from demo|
|Local SafeDefensivePolicy match|Dynamic attack type or DIR_FUZZ fallback|High rule|Depends on mapping|Registry dependent, possible rejection|
|Successful login, heartbeat or health aliases|AUTH_SUCCESS logged locally, HEARTBEAT sent by helper|Info locally, client can coerce to low|—|SOC acknowledges without alert|
|Other submitted anomaly, score, SSRF/tamper label or explicit unknown|Supplied label|Default medium statistical_anomaly or low heuristic|Optional anomaly ID|Fallback triage, acceptance does not establish a Portal detector|
|Unmapped input evaluated by optional SOC model|Predicted category if in distribution, eligible class and confidence ≥0.70|ml_model, default medium or high above 0.8 anomaly score|Model supplied|Policy by category, otherwise unsupported input rejected|

Separate SOC self-protection log (auth decorator and dashboard access) records IP_RESTRICTED high, UNAUTHORIZED_ACCESS low, INVALID_TOKEN or FAILED_LOGIN medium, RATE_LIMIT_EXCEEDED medium and unsupported MALFORMED_PAYLOAD low. These are local access/validation rules with deduplicated counts, no automatic Portal incident or ATT&CK mapping. A helper module such as ssrf_validator.py or the generic DetectionPipeline.evaluate_all interface does not establish a wired Flask rule.

## 3. Trace and fault isolation

1. Kali 192.168.10.10 reaches the approved HTTP front door 192.168.30.10 via CN-Router. Check the actual Nginx status and upstream before attributing a miss to Flask. Redirects, static handling, errors or dropped query arguments can terminate this path. config.get_client_ip trusts forwarding only from configured peers and prefers leftmost forwarded IP then real IP. Check against the original client and proxy configuration. A loopback or shared proxy identity changes correlation and counters.
2. Flask passes request.path, UTF-8 query bytes decoded with invalid bytes ignored, headers, length and a reconstruction of request.form.items() for POST/PUT/PATCH. Only the first repeated form value survives. Parse exceptions yield empty text. JSON, files and raw bodies are absent. WAF unquotes twice, removes NULs and lowercases combined path, query and form. Query plus signs remain literal while form parsing already decoded them. User-Agent has special checks. Do not assume every header is inspected.
3. Local defense policy precedes WAF. Active directory throttle, method, size, rate and login lockout can take precedence over SQL, command, traversal, XSS and subsequent recon checks. First match wins. No count threshold for the four regex families. Missing/invalid WAF_MODE defaults to BLOCK. MONITOR still maintains state and downstream login or 404 handlers can emit another event. Defaults are 120 requests/minute, 1 MiB, GET/POST/HEAD, lockout 3 with 60 s initial duration and 300 s failure decay. Directory tracker defaults to 5 distinct paths/60 s, 10 s cooldown and 60 s initial throttle. Escalation precedes cooldown suppression. Separate SOC raw probes default to 3/60 s. Rate anomaly defaults to 15/10 s or 8/2 s with 30 s cooldown. Process-local counters may split across workers.
4. EventLogger writes logs/security.log before synchronous AlertClient Bearer POST to SOC_EVENTS_ENDPOINT or SOC_URL plus /api/events (5 s timeout). Network/5xx failures can spool to logs/event_spool.jsonl. Most 4xx do not retry. Local event return does not prove delivery. Check 401 token, 403 agent allowlist, 404 route, 429 rate and 400/422 schema separately. Agent peer is CN-Server, distinct from payload source. HTTP provides no encryption.
5. SOC checks role, JSON object, IP, signature aliases, ID type, severity and timestamp/message types. IDs are bounded to 64 characters. Existing IDs return 202 DEDUPLICATED without a fresh alert. Heartbeats, benign paths and below-threshold probes can also return 202. SQLite stores metadata_json, destination, reported observation and ingestion times, classification and measurements. WAF method/path/status are nested but ingestion reads those dedicated fields at top level. Missing columns in the UI can coexist with valid metadata. Rule status is not measured HTTP status.
6. Latest non-CLOSED incident with same source and stored signature is reused, retaining peak severity. Otherwise a new incident opens. SUCCESS receipt requires matching event ID and source with null error_reason. Verify both rows. A probe metric alone is insufficient. Check timestamps, dashboard limits and filters before declaring loss.
7. Phase 16 uses up to 32 incident alerts. soc_backend.py:2258–2340 and research_engine/research_pipeline.py bind matching receipts to OPERATIONAL_RECORD. A missing receipt can leave E1–E4 NOT_EVALUATED. Receipt establishes local acceptance only. No registered sensor integrity, time-bound owner, trusted approval or independent E5 follows.

**Confirmed release difference.** Windows detector.py:610–655 labels both cases BRUTE_FORCE_AUTH with count and burst flag but no threshold/window. The [Phase 15 patch](phase15-cn-server-auth-telemetry.patch) adds those fields and separates signatures. Current SOC downgrades incomplete Portal bursts to passive observations. Do not overwrite the guest with this Windows file. The fixed alert threshold of three is distinct from configurable lockout. This difference does not explain the four regex misses by itself.

**Unconfirmed live causes, in diagnostic order.** Missing Nginx hit → routing/front door. Hit without a Portal event → upstream, worker version, representation or earlier rule. Local event without receipt → endpoint/authentication, buffering, validation or persistence. Stored event without matching view → wrong database/release, filters, old incident or shared signature. No single cause can be assigned from the supplied history.

## 4. Operator diagnostics before any demonstration

Commands are for the approved operator, not executed during this review. Use the existing consoles. Do not start guests or services. Compare hashes after accounting for line endings. A running process may predate files on disk. Confirm the supervisor's working directory and approved non-secret runtime settings separately. Never dump environment, configuration, headers, full logs or process arguments.

**Windows PowerShell, SOC root**

~~~powershell
git status -sb
git rev-parse HEAD
Get-FileHash soc_backend.py,static/dashboard_component.js,static/decision_journey.js,research_engine/research_pipeline.py | Format-List Path,Hash
Push-Location C:\secure-portal
Get-FileHash app.py,security_agent/waf.py,security_agent/detector.py,security_agent/config.py,security_agent/event_logger.py,security_agent/alert_client.py | Format-List Path,Hash
Pop-Location
~~~

**All Linux consoles** — record clock skew and expected interface addresses.

~~~bash
date -u
ip -br -4 address
~~~

**CN-Router** — observe interface counts before and after. Shared counts cannot attribute a request. Leave forwarding and firewall untouched.

~~~bash
ip -4 route get 192.168.30.10
ip -4 route get 192.168.10.10
ip -s link
~~~

**CN-Server**

~~~bash
cd /home/siddhi/secure-portal-phase15 || exit 1
sha256sum app.py security_agent/{waf,detector,config,event_logger,alert_client}.py
grep -nE 'alert_threshold|measurement_window_seconds|signature="AUTH_FAILURE"' security_agent/detector.py
systemctl is-active nginx
ss -ltn | grep -E ':(80|5000) '
ps -eo pid,comm,lstart | grep -Ei 'nginx|gunicorn|python|uwsgi'
pgrep -fc '[n]etwork_sniffer[.]py' || true
stat -c '%n %s %y' logs/security.log logs/event_spool.jsonl
sudo awk '$1=="192.168.10.10" {print $4,$6,$9}' /var/log/nginx/access.log | tail -15
~~~

The awk projection assumes standard combined format. An absent spool may be normal. Confirm Nginx passes arguments, form content and trusted client identity using the approved deployment record. Check MONITOR, actual worker count, no active local defenses for Kali, threshold settings, CN_SERVER_IP and internal endpoint against the running release. Disk defaults or process names cannot certify runtime mode. If uncertain stop before requests.

**Secure-Dashboard**

~~~bash
cd /home/socadmin/resilient-soc-phase16 || exit 1
sha256sum soc_backend.py static/dashboard_component.js static/decision_journey.js research_engine/research_pipeline.py
ss -ltn | grep ':8443 '
pgrep -fc '[a]gent_remediator[.]py' || true
systemctl list-units --type=service --state=running --no-legend | awk 'tolower($1) ~ /remediat|soc|gunicorn/ {print $1,$3}'
curl -q --noproxy '*' -fsS --max-time 5 http://192.168.57.20:8443/api/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print({k:d.get(k) for k in ("status","soar_mode","soar_dry_run","live_dispatch_enabled")})'
~~~

Require ok, DRY-RUN, true, false respectively. Confirm enforcement disabled and remediator stopped in the supervisor inventory too. Name matches are only hints. No analyst or agent token needed for health.

**CN-Server, approved reachability check** — status only. This checks transport, not agent authorization.

~~~bash
curl -q --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}\n' http://192.168.30.20:8443/api/health
~~~

**Kali**

~~~bash
ip -4 route get 192.168.30.10
~~~

Expect source 192.168.10.10 via 192.168.10.1. Stop on unexpected routes, mode, peer, outgoing notification risk or shared test identity. No alternate hosts or direct backend tests.

## 5. Bounded live procedure after approval

These are future live HTTP observations, not mocked fixtures or synthetic SOC submissions. Use Bash on Kali, one line at a time. Ensure a quiet baseline beyond all configured windows and any existing throttle. Use a dedicated session with no real credentials. Do not follow redirects. Stop on unexpected status, unrelated activity or missing correlation. Do not increase volume. Before each case record UTC and the latest alert ID, then follow section 6. Keep at least 31 seconds between independent content cases at defaults.

~~~bash
base=http://192.168.30.10
observe() {
  date -u
  curl -q --noproxy '*' --max-time 12 -sS -o /dev/null -w 'HTTP %{http_code} peer %{remote_ip} elapsed %{time_total}\n' "$@"
}
observe "$base/"
~~~

Expect 200 and ordinarily no security alert. For authentication use the existing Portal UI from Kali at the same root. Submit once with the reserved nonexistent name **phase17-no-account** and an empty password field if permitted, otherwise arbitrary non-secret filler. The reviewed form requires input. Confirm the invalid-login response and one passive alert. For a reproducible command-line alternative use the following **instead of** that UI submission. The dummy value is fixed test text. Never use a real account or vary guesses.

~~~bash
observe --data 'username=phase17-no-account&password=fixture' "$base/"
~~~

Count the first submission toward the team-approved three-failure fixture. Only if the isolated source is clear, the Phase 15 threshold and 300 s window are confirmed and local state effects approved, repeat that same form submission manually twice within the window, checking after each. Stop at three total or earlier on any lockout or unexpected result. Expect two passive observations then the supported burst. No fourth attempt, resets or policy actions. If local state must remain unchanged use the historical incident and label it historical.

**Four independent GET cases** use the existing regex vocabulary as inert labels in an unused query field. The login GET handler does not evaluate this field. No SQL statement, command, file request or executable markup is supplied. Confirm the guest handler matches before use.

~~~bash
# SQL comment marker
observe -G --data-urlencode 'audit=/*phase17*/' "$base/"
# Interpreter name as text
observe -G --data-urlencode 'audit=phase17-powershell-label' "$base/"
# Filename token in a label, no filesystem operation
observe -G --data-urlencode 'audit=phase17-win.ini-label' "$base/"
# DOM property name as plain text
observe -G --data-urlencode 'audit=phase17-document.location-label' "$base/"
~~~

Expect 200 for each and the matrix signature, not proof of vulnerability. Distinguish XSS by subtype and reason. If a marker misses, pause and locate the first absent observation. Do not switch to executable payloads.

**Directory case last.** Only after confirming the default five-path tracker, reserve these nonexistent routes with the operator. Enter one at a time within 60 seconds, about 4 seconds apart. Expect Flask 404s and a fifth-path event. Stop on any other response or early detection. Do not discover real routes.

~~~bash
observe "$base/phase17-absent-a"
observe "$base/phase17-absent-b"
observe "$base/phase17-absent-c"
observe "$base/phase17-absent-d"
observe "$base/phase17-absent-e"
~~~

Allow the progressive throttle to expire naturally before a final benign GET. A proxy-generated 404 does not exercise Flask. For port scans, separate sensor deployment and visibility are unproven. Defaults are five distinct ports in 60 s and 30 s cooldown. Inspect only pre-existing authorized sensor observations or the isolated aggregate fixture in test_defensive_controls.py. No active scan. Mark live coverage unverified unless a fresh independently observed aggregate exists.

## 6. Prove visibility per case

**CN-Server**, after each observation, repeat the Nginx projection and extract only selected fields from the local log. Check time and signature even if the source is wrong. Keep other clients off camera.

~~~bash
tail -n 60 logs/security.log | python3 -c '
import json,sys
for line in sys.stdin:
    try:
        e=json.loads(line)["event"]
        print(*(e.get(k) for k in ("timestamp","event_id","source_ip","destination_ip","destination_port","signature","severity")), e.get("metadata",{}).get("attack_type"))
    except (ValueError,KeyError,TypeError,AttributeError):
        print("unreadable event")'
stat -c '%s %y' logs/event_spool.jsonl
~~~

**Secure-Dashboard**, only for an operator with approved read access. Confirm the actual SOC_DB_PATH through the operator record. Use the default below only if confirmed. No writes, initialization, migrations or direct event submissions. Before the run capture the maximum alert row ID. Repeat after each case using the same shell and compare the exact Portal event ID.

~~~bash
db=/home/socadmin/resilient-soc-phase16/soc_telemetry.db
sqlite3 -readonly "$db" 'SELECT max(id) FROM alerts;'
read -r -p 'Portal event ID: ' eid
python3 -B - "$db" "$eid" <<'PY'
import sqlite3,sys,pathlib
uri=pathlib.Path(sys.argv[1]).resolve(strict=True).as_uri()+"?mode=ro"
with sqlite3.connect(uri,uri=True) as con:
    con.row_factory=sqlite3.Row
    for row in con.execute("""
      SELECT a.id,a.event_id,a.ingested_at,a.reported_observation_time,
        a.source_ip,a.destination_ip,a.destination_port,a.signature,
        a.severity,a.classification_type,a.detection_method,a.mitre_id,
        a.observed_value,a.threshold_value,a.measurement_window_seconds,
        CASE WHEN json_valid(a.metadata_json) THEN
          json_extract(a.metadata_json,'$.attack_type') END AS subtype,
        a.incident_id,i.status AS incident_status,
        EXISTS(SELECT 1 FROM ingestion_telemetry t
          WHERE t.event_id=a.event_id AND t.source_ip=a.source_ip
          AND t.status='SUCCESS' AND t.error_reason IS NULL) AS receipt
      FROM alerts a LEFT JOIN incidents i ON i.incident_id=a.incident_id
      WHERE a.event_id=?""",(sys.argv[2],)):
        print(dict(row))
    print(dict(con.execute("SELECT status,count(*) FROM ingestion_telemetry WHERE event_id=? GROUP BY status",(sys.argv[2],))))
PY
~~~

If access, schema, JSON support or tooling is unavailable, use the authorized UI and mark unseen fields unverified. Never infer a fresh alert from a historical ID. A new row above baseline, matching time, source, signature, receipt=1 and linked incident establish the recorded chain. Portal destination should be 192.168.30.10 with configured application port (possibly 5000), distinct from observed HTTP 80 and telemetry 8443. Record discrepancies as observed.

**Windows analyst UI** at http://192.168.57.20:8443 — authenticate privately. Use Operational mode, manual refresh, clear search, class, severity and status filters, and widen both time ranges. Alerts and incidents each request up to 100 rows. Locate the event, open the linked investigation, check recorded evidence and Decision Journey. A reused incident may have an older creation time. Do not click Apply, Verify, Release or change status.

For **every** case record UTC, HTTP result, Portal ID, SOC row ID, endpoints, signature/subtype, class, severity, method, technique, receipt, incident ID, selected evidence IDs, E1–E5 statuses/reasons, proposal fields and eligibility. Use “not observed” for missing evidence. Availability alone has no journey. Port history is historical. No fresh IDs or authorizations were observed in this audit.

|Phase 16 preview for a receipt-bound case|Expected interpretation, verify on screen|
|---|---|
|Single failure or fallback LOG_MONITOR|One source, no duration. Phase 15 passive baseline LOW → UNATTRIBUTABLE → DEFER → DEFERRED → UNVERIFIED. Passive investigation only.|
|Supported burst AUTH_THROTTLE|One source at portal-authentication for 600 s, rate and enforcement point absent. Phase 16 isolated result LOW → UNATTRIBUTABLE → DISPROPORTIONATE → DENIED → UNVERIFIED.|
|SQL, command, traversal, XSS APP_REJECT|One source/service scope, service, duration and enforcement point unset. Expect incomplete proposal and no authorization. Check actual E3/E4 reasons, no measured live verdict.|
|Directory or aggregate port BLOCK_IP|Single source, 900 or 1800 s respectively, no enforcement point. Expect deferral with insufficient trust for an otherwise valid proposal. Protected or mismatched target can change outcome.|

E1 assesses reliability, E2 attribution, E3 proportionality, E4 authorization and E5 independent verification. Alert severity does not set E1. Distinguish engine verdict, preview eligibility, historical request and execution. Verify no dispatch. A post-test GET measures availability only.

## 7. Reporting findings and proposed fixes

All findings below concern the inspected source. Guest parity remains open.

|Finding|Evidence and recommended correction|
|---|---|
|Confirmed contradictory MONITOR reporting|waf.py:614–632 and detector.py:275–324 can combine BLOCKED action, MONITORED outcome, hypothetical 400 and local VERIFIED despite no rejection. Auth and 404 paths can also claim enforcement. Separate proposed, attempted, actual response and measured outcome. Capture final status after response. Never promote local claims to E5.|
|Confirmed XSS conflation|waf.py:687–702 and SOC registry reuse command identity, policy and T1059. Preserve original wire signature, add explicit subtype classification and independent correlation key with reviewed mapping. Do not relabel ambiguous history.|
|Confirmed heartbeat timestamp behavior|ingest returns before SUCCESS metric. get_telemetry_status reads latest SUCCESS, including some non-alert probes. Separate authenticated liveness, accepted observation and last stored security alert clocks. A stationary alert clock alone is not an outage.|
|Confirmed stale-counter path, live mismatch unverified|static/dashboard_component.js:1168–1182, 2405–2409, 2488, 2611–2631 refreshes different views independently. Loaded incident count, all response rows and active controls have different meanings. Label scopes and refresh common totals together, indicate stale/failed fetches.|
|Confirmed same-IP history leakage|soc_backend.py:list_incidents unions incident and IP actions. get_incident_details uses incident_id OR target_ip. Unrelated actions can become latest. Use incident ID for status, show IP history separately with original incident and time.|
|Confirmed representation gaps|Preserve repeated form fields and document supported media. Promote safe typed metadata consistently, retaining observed versus predicted status. Synchronize the Phase 15 auth contract before release. Avoid raw body or credential logging.|

## 8. Regression plan, pending approval

Use disposable storage, fixed UTC, fictional addresses, mocked transport and no guest secrets. Run the four inert labels and negative controls through Flask then the actual serialized event into isolated SOC. Assert outcome, subtype, reason codes, receipt, incident linkage and exact proposal. Cover plus versus encoded spaces, repeated keys, empty/JSON bodies, malformed encoding, simultaneous matches, proxy trust, MONITOR versus isolated BLOCK, status after handler and 404 ordering. Check threshold minus one, exact threshold, window expiry, repeated versus distinct paths, cooldown boundary and split workers. Exercise legacy versus patched auth, missing measurement, duplicate ID and concurrent retries, invalid role, spool replay, failed transaction and missing receipt. Verify separate clocks, same-IP unrelated actions, mixed XSS/command history, UI tabs/filters, stale responses, E4 denial and E5 UNVERIFIED.

Future isolated Windows PowerShell candidate only, with existing dependencies and test configuration. Record actual outcomes and environment limitations in PROJECT_STATE.md during approved testing. No rerun in this report-only phase.

~~~powershell
python -m unittest discover -s research_tests -v
python -m research_tests.run_isolated_soc
~~~

From the separate isolated Portal candidate run focused then full tests.

~~~powershell
python -m pytest -q tests/test_waf.py tests/test_defensive_controls.py
python -m pytest -q
~~~

## 9. Release and rollback proposal

No release required to collect evidence. After separate approval, retain guest manifests, prior binaries/assets, managed configuration references and a consistent database backup. Rehearse restore offline. Build candidates against actual guest revisions. Deploy backward-compatible SOC ingestion and UI together before any producer change. Preserve historical rows and use additive schema changes only if necessary. Validate health, safety flags, source identity, receipt, isolation and passive journey at each stage. Stop on mode drift, missing data, unexpected actions or availability regression. Roll back producer first then matched SOC assets through the existing supervisor. Preserve new evidence. Restore database only under a separately approved recovery plan if incompatible, reconciling post-backup events. Recheck baseline. No firewall, remediator, ARDB-v1 or published result changes.

## 10. Recording sequence

1. Open with the research question and isolated topology. Show UTC, MONITOR evidence, DRY-RUN and dispatch disabled. Keep authentication, tokens, configuration and unrelated records off camera.
2. Show the clean baseline and one successful Kali GET. Explain that availability and security observations are separate.
3. Record an approved single failure and its exact event, then the bounded threshold case if permitted. Compare passive versus burst evidence.
4. Capture one inert GET at a time, then its local ID, matching receipt and fresh dashboard row. Show the XSS subtype alongside the shared command label. Say “signature match” and avoid claiming compromise.
5. Show the directory case last. Label earlier alerts historical and omit unsupported live port claims. Label any offline insert as a separate synthetic segment.
6. Open one linked incident, read each stage and the exact proposal. Show why authorization is withheld and E5 remains unverified. Do not present same-IP historical actions as current.
7. After natural expiry repeat the availability check. Close with what was observed, what remains unverified and why this demonstration alone cannot establish reduced disruption or research novelty. Redact private identifiers before publication and retain the original evidence privately.

## Phase 17 candidate update (13 December 2026)

The preceding audit describes the original sources. Offline implementation is now approved. The [SOC patch](phase17-soc.patch) and [Portal patch](phase17-portal.patch) target the Windows working copies. Neither application nor deployed guest was changed.

The baseline comparison found no changed SQL, command or traversal signature literals in the SOC backend diff against cc700e8. The candidate accepts legacy command events with an explicit XSS subtype and new XSS events as CROSS_SITE_SCRIPTING. New XSS incidents use passive LOG_MONITOR review without a technique ID. Historical rows remain unchanged. The dashboard adds a filter, signature badge, event ID and ingestion time. For content signatures only, missing method and path can come from nested metadata. Top-level values take precedence. Rule status is never promoted to measured HTTP status.

The Portal candidate decodes form-style query spaces before percent decoding, includes repeated form values, and inspects raw UTF-8 JSON text only with a positive declared size within the WAF limit. This does not guarantee coverage of escaped JSON values. It removes body metadata and leaves authentication code intact.

Run `python research_tests/run_phase17_candidate.py` with the existing application dependencies. It applies both patches to disposable copies, checks JS syntax and exercises the [bridge tests](../research_tests/phase17_bridge.py), SOC and Portal suites in separate processes. The Portal suite gets a synthetic configuration file. The bridge uses Flask clients and mocked outbound POST, checking content matches, a clean control, repeated fields, privacy, legacy classification, precedence, duplicate telemetry, linked incidents and alert API rows. The SOC records DEDUPLICATED internally while returning accepted. The original audit's wording about the response should be read accordingly.

The isolated results do not locate a deployed fault. No browser rendering, proxy attribution, VM transport, running release, sensor availability or E5 verification was established. Preserve guest authentication fixes. Compare revisions and trace a fresh authorized observation before considering a SOC-first rollout. No changes to polling, retry policy, counters, permissions or response execution are justified by these results alone.
