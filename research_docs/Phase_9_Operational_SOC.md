# Phase 9 operational SOC and two-mode interface

The project remains **Attack-Resilient Automated Defence: Preventing Unintended Network Disruption in Enterprise Security Systems**. Presentation is 8 December 2026, slot C2. Phase 8 independent validation and the selective local commit preceded these working-tree changes.

## Configuration audit

| Item | Previous source or display | Phase 9 reference or correction |
| --- | --- | --- |
| Secure-Dashboard | `192.168.31.73` in the example environment and README | `192.168.30.20`, SOC HTTP port `8443` |
| CN-Server | `192.168.31.91` in the example environment and README | `192.168.30.10`, Nginx port `80`, portal backend loopback port `5000` |
| Alert and response display | Static `LIVE MONITOR` and green `Operational` indicator. Missing action host displayed an assumed CN-Server address | API response and recorded telemetry receipt shown separately. Unverified sensors, portal, router and action host are named explicitly |
| Listener | The overview and settings suggested `127.0.0.1:8443` even when the backend listener was configurable | Configured listener port displayed dynamically. The isolated runner binds to loopback |
| Analyst sign-in | The dashboard HTML embedded the configured token and JavaScript copied it to persistent browser storage | Manual analyst sign-in with the existing bearer-token endpoints. Session storage only, with the previous persistent copy removed on page load |
| Firewall and service artifacts | `nftables.conf` still contains the legacy `.31.73` source and a `.31.204` comment. The CN-Server rollback header names `.31.91`. The remediator unit depends on a VM-specific shared folder and interpreter | Recorded as deployment follow-up. The approved SOC address is `.30.20` and the Portal address is `.30.10`. Existing firewall files and unit were preserved |
| Response policy | Example already specifies `SOAR_DRY_RUN=true` and `SOAR_ENFORCEMENT_MODE=false` | Retained. Dashboard shows the SOAR mode reported by backend configuration. No host enforcement was measured |

The approved segment reference is Guest `192.168.10.0/24` via `.10.1` with Kali `.10.10`, Employee `192.168.20.0/24` via `.20.1` and reserved, and Server `192.168.30.0/24` via `.30.1`. NAT disabled, default-deny router forwarding and WAF MONITOR are supplied reference settings. Sensor heartbeats, portals, routing policies, active service installations and firewall state require separately authorized runtime validation. No operational `.env`, VM, live database or firewall policy was changed during this phase.

## Operational investigation and data separation

The Overview **Operational context** panel consumes `GET /api/soc/context`, which reads stored alert counts, severity, incident states and the last successful telemetry receipt through a read-only SQLite connection. A responding SOC API and a recorded receipt are separate observations. Missing receipt and unverified sensor status are displayed explicitly.

`GET /api/soc/context/investigation` accepts one source IP or event ID. It projects an evidence-linked AICI report from up to 100 recent address records and incident snapshots, with at most 30 incident audit notes. A requested event can be included in addition to the recent window. First/last seen and frequency therefore describe the returned history. Trigger details, thresholds, event IDs, related incident IDs and notes remain available where stored. The existing alert and incident views and response workflows remain available separately. The contextual report renders database strings as text and sends a no-store response.

The advisory invokes E1–E5 with a passive `LOG_MONITOR` proposal and an empty trusted context. Stored operational history has no independently bound research provenance. The advisory therefore returns `TRUSTED_PROVENANCE_BINDING_REQUIRED` and cannot grant live enforcement. No historical records are signed or promoted, and the report path has no response-action writes.

Mode navigation opens a separate origin in a new tab with `noopener noreferrer`. The optional local Research Lab uses port `8765`, process-local replay state and its own one-run bearer token. The Operational SOC uses port `8443`, its existing analyst bearer validation and a separate datastore. The reverse link is hidden during Slot C2 presentation. The two local navigation links are intended for a preview running on the analyst's machine. A remote deployment needs a separately configured navigation strategy.

## Isolated launch and verification

Run the following in separate local terminals from the repository root:

```powershell
python -B -m research_tests.run_isolated_soc --preview
python -B -m research_engine.research_dashboard --port 8765
```

Open `http://127.0.0.1:8443/` for Operational SOC and `http://127.0.0.1:8765/` for Research and Simulation. Use each console's own one-run token. The preview stages a source-only copy and an empty temporary operational database. It blocks outbound connections and subprocesses. Counters begin at zero until the isolated SOC receives records. Stop both with Ctrl+C. For Slot C2, keep the token console off-screen and select the existing 30-record Presentation Mode button.

Phase 8 milestone `780a6154c037fac715e78770f9f517c842fc85d5` passed 293 research tests and the 162-test isolated operational baseline. Its actual-data smoke again replayed 30 ARDB and 240 CICIDS records without rejection. Phase 9 passed 293 research tests and 165 isolated operational tests on Windows with Python 3.13.15, adding tests for analyst access, credential-free shell rendering, operational counts, and absence of advisory action writes. Production configuration migration, verified health inputs, multi-user Research Lab storage, and comparative evaluation remain pending.
