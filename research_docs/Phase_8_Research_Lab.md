# Phase 8 Research Lab

The Research Lab is a separate, loopback-only dashboard for replay and investigation. The existing Flask SOC, its routes, and its operational datastore are outside the Lab process. The Lab imports the existing flow heuristic, CICIDS2017 adapter, ARDB fixture builder, E1–E5 pipeline and AICI report generator. It uses standard-library HTTP, HTML, CSS and JavaScript.

## Launch and demonstrate

From the repository root with the approved local datasets present, run:

```powershell
python -B -m research_engine.research_dashboard --port 8765
```

1. Open `http://127.0.0.1:8765/` and enter the one-run token printed in the local terminal. Keep the terminal off the presentation screen.
2. Select **Presentation Mode**, then **Start 30-record synthetic demonstration**. The view shows Slot C2 and reveals a case after its ten records replay. At five records per second the replay takes about six seconds.
3. Present the first case's E4 dry-run authorization and `VERIFIED_SAFE_SUCCESS`. The second shows E4 `DENIED` and E5 `PENDING`. The third shows dry-run authorization and `VERIFIED_HARMFUL`. These are synthetic findings computed from the pinned presentation input.
4. Select **Exit presentation**, then choose a case on **Overview**. Use **E1–E5 Decisions** for timestamps, reason codes and prerequisites and **Report** to export anonymized JSON. Use **Topology** to show the configured segments with live status unknown.
5. For a public-data demonstration, go to **Replay Lab**, select a CICIDS2017 file, preview it, and start replay. Inspect an `ANOMALOUS_FLOW_RATE` alert. The E5 state is `PENDING` and the source clock is shown without an inferred timezone.
6. Select **Disconnect** and stop the local process with Ctrl+C when finished.

The nine views are Overview, Replay Lab, Incident Investigation, IP Intelligence, E1–E5 Decisions, Investigation Report, Research Analytics, Topology and Presentation Mode. One browser workspace displays one active replay. **Research Analytics** separates measured counters from the explicitly selected ground-truth aggregate view and marks comparative results pending. Severity remains unknown where the source or heuristic provides no supported severity.

## Input and state boundaries

| Item | Behavior |
| --- | --- |
| ARDB presentation | Fixed name, pinned SHA-256, 30 rows, synthetic experimental context supplied by the existing builder |
| Local CICIDS2017 | Server-selected file under the configured labelled-flow directory, up to 240 physical rows per selection, public provenance, independent flow volume heuristic |
| CSV upload | Uses the Phase 7 labelled-flow schema, with feature-level duplicate detection. Source labels and raw flow IDs stay out of dashboard events |
| JSON upload | Array of up to 240 flow objects. Required fields are `source_ip`, `target_ip`, `packet_count`, `flow_duration_ms`. An optional `timestamp` needs an explicit UTC offset |
| JSONL upload | One such flow object per line, maximum 240 lines and 16 KiB per line |
| Upload trust | 2 MiB request cap and server-chosen temporary file names. Uploaded claims about provenance, detection or identity have no authority. Accepted upload records appear as `UNVERIFIED_UPLOAD` raw flows |
| Replay | Eight in-memory sessions at most. Each session uses an unguessable capability ID in addition to the process bearer token. Expiry occurs at 30 minutes idle when the store is next accessed. Replay supports 1, 2, 5, 10 and 20 events per second. Reset keeps the validated dataset and clears the cursor |
| Feed and report | The feed sends at most 40 replayed records per refresh. Preview shows three rows. Anonymized JSON projects fixed fields with decision statuses and reason codes and omits IPs, event IDs, free text and identity fields |

The server binds to `127.0.0.1`, checks Host and Origin, requires a per-run bearer credential for API calls, and does not accept an operational SOC credential. Browser-supplied material is rendered as text. Export uses JSON, so spreadsheet formulas are outside the export format. Session and upload state never enters the operational database. Live-lab ingestion, response dispatch, enforcement and rollback have no Lab routes. Local CICIDS selection assumes the administrator controls its dataset directory. CSV and ARDB temporary staging copies are removed when their read completes.

## Routes and verification

`GET /` serves the dashboard. `GET /api/datasets` lists registered local datasets. `POST /api/sessions` selects a dataset, and `POST /api/uploads` stages and validates a raw file body. `GET` and `DELETE /api/sessions/{session}` read state or release it. `POST /api/sessions/{session}/control` changes replay state. `GET /api/sessions/{session}/event/{id}` and `/report/{id}` return details or the anonymized projection. `GET /api/evaluation-labels` retrieves only the committed audit's aggregate label counts.

Run the complete research and bounded actual-data smoke checks with:

```powershell
python -B -m unittest discover -s research_tests -v
python -B -m research_tests.run_replay_dataset_smoke
```

On Windows with Python 3.13.15, 292 research tests passed, including 10 new Replay Lab tests. The unchanged operational SOC suite passed 162 tests in an isolated source-only copy with temporary databases and external network and subprocess calls blocked. Temporary loopback integration of the actual ARDB subset replayed all 30 records with zero rejected. The actual CICIDS Friday DDoS file head replayed all 240 selected records with zero rejected, generated 125 independent volume-heuristic alerts, and returned 240 E5 `PENDING` assessments. The bounded sample does not support detection-accuracy estimates. The ARDB findings do not measure live availability.

An isolated headless Chrome run exercised login, all three computed presentation cards, incident selection, and all five decision stages. The decision view fit a 390-pixel mobile viewport without horizontal page overflow. The temporary browser and server were stopped after the check.

The milestone rerun passed 293 research and 162 isolated operational tests. Review reproduced early case-report access through the API and added a regression for access before a case finishes replaying. Case reports now require all case records to have replayed, and the AICI binding uses the selected evidence ID. Dataset selection rechecks directory containment and requests with multiple bearer headers are rejected. Multi-user authentication, persistent analyst review, a live-lab data connector, and comparative scoring remain pending. Existing conservative mixed IPv4/IPv4-mapped IPv6 evidence handling is unchanged.
