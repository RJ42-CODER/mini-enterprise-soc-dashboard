# Phase 10 RESILIENT SOC

The Operational SOC and Research Lab share the offline RESILIENT SOC presentation layer. The two modes retain separate process origins, tokens and stores. The Operational SOC advisory and E1–E5 engines were unchanged in this phase.

## Run and present

Launch the two modes in separate PowerShell terminals from the repository root:

```powershell
python -B -m research_tests.run_isolated_soc --preview
python -B -m research_engine.research_dashboard --port 8765
```

The isolated Operational SOC preview is at `http://127.0.0.1:8443/`. Research and Simulation is at `http://127.0.0.1:8765/`. Each terminal prints its own one-run token. Keep the terminals off the projector. In the Research Lab, choose **Presentation Mode**, then **Fullscreen** and **Start 30-record synthetic demonstration**. **Reset** clears presentation progress and the completed result cards. **Evidence and reasons** expands the reason codes on each completed case. Presentation is 8 December 2026, Slot C2.

## Design and evidence

- `static/resilient.css` and `static/resilient.js` provide the shared display palette, focus treatments, chart rendering and counter transitions. Fonts are local system fonts. The Operational SOC uses its existing filters, adds an alert investigation drawer layout, and shows activity, signature and severity charts with source labels.
- The Research Lab adds replay filters, an investigation drawer, an expandable E1–E5 result walkthrough, replay accounting and decisions by stage. The walkthrough opens stored results and their prerequisites. It does not simulate engine execution or infer per-stage timing.
- Research replay state drives progress and case entrance. The overview timeline shows the bounded recent feed. The IP timeline uses AICI related-event timestamps. The topology illustrates the configured connections and does not display simulated packets or claim measured health.
- The compact decision strip keeps the five recorded statuses in view and opens one shared detail panel. Mapped reason codes have plain-language summaries, while the complete emitted codes remain in technical details. Fingerprints are abbreviated visually and copy in full.
- Replay labels the selected dataset, the validated dataset, and the current replay separately. Selecting a different dataset blocks Start and Resume until validation succeeds. Existing replays can still be paused or stopped. The drag-and-drop area uses the same upload validation, and duplicate records remain a subset of the rejected count. The event stream stays beside the controls on wider screens.
- Motion uses short fades, numeric interpolation, chart updates and loading placeholders. The chart renderer skips unchanged charts, the feed stays bounded, and presentation results are fetched once per completed case per session. Reduced-motion preference suppresses nonessential motion.

## Validation

The reviewed Phase 9 milestone is `6bc2187e7259b5c3fd51d3bbe19248d5b12bd370`. It includes authentication feedback and the banner visibility and stylesheet caching fixes. Phase 9 and Phase 10 both passed 293 research tests and 165 isolated operational tests on Windows with Python 3.13.15.

The browser check uses temporary loopback servers, an empty disposable operational database and the deterministic ARDB presentation input. Both overviews, Replay Lab, the decision pipeline and Presentation Mode fit 1920×1080, 1366×768, 1280×720 and 390×844 without horizontal page overflow. Chromium verified sign-in, sticky navigation while scrolling, empty and populated states, all three computed cases after 30 records, reset, event selection, all five decision details, the full fingerprint passed to the clipboard interface, dataset-switch validation and reduced motion. A dropped synthetic upload ran with one accepted record, two rejections and one duplicate. Headless Chrome used the viewport-filling fullscreen fallback.

[Operational SOC](screenshots/resilient-operational.png) · [Research overview](screenshots/resilient-research.png) · [Decision pipeline](screenshots/resilient-decisions.png) · [Replay Lab](screenshots/resilient-replay.png) · [Slot C2](screenshots/resilient-slot-c2.png)

For the shared panel colors, calculated WCAG contrast ratios against `#121e2c` range from 7.22:1 for blue to 14.64:1 for primary text. This is a palette check. Screen reader testing, physical projection, extended-session profiling and operational telemetry validation remain pending.

Reproduce the automated local checks using Python, Node and installed Chrome:

```powershell
python -B -m research_tests.run_isolated_soc
python -B -m unittest discover -s research_tests -v
python -B -m research_tests.run_phase10_browser
```
