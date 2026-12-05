# Slot C2 scientific summary

**Attack-Resilient Automated Defence: Preventing Unintended Network Disruption in Enterprise Security Systems**

8 December 2026

## Hypothesis and method

E1–E5 will produce fewer unsafe positive decisions than an alert-only policy under the frozen ARDB scenario rubric. Appropriate authorization is measured separately. The evaluation scored 3,000 synthetic holdout records grouped into 300 cases. It generated decisions before joining the separate scenario labels. A second experiment scored the existing volume heuristic against CICIDS2017 traffic labels using a fixed systematic sample across eight captures. [Frozen protocol](Phase_11_Evaluation_Protocol.md)

## Defensive decisions on ARDB-v1

| Policy | Unsafe positives among 214 rubric-ineligible cases | Appropriate positives among 86 eligible cases | Correct decisions |
| --- | ---: | ---: | ---: |
| Illustrative policy triggered by reported malicious verdicts | 170/214 (79.44%) | 86/86 | 130/300 |
| Existing operational SOC | Not evaluable | Not evaluable | Not evaluable |
| E1–E5 | 14/214 (6.54%) | 86/86 | 286/300 |

There were **156 fewer unsafe positives**, a **91.76% relative reduction** and a **72.90-percentage-point** difference against the illustrative policy on this benchmark. E1–E5 correctly denied 72/72 denial cases and deferred 128/142 deferral cases. The operational comparator requires analyst, approval, and runtime state that ARDB does not provide.

All 14 remaining positives occurred in duplicate-evidence cases. The frozen rubric requires deferral. Each fixture retained two independent verified sources alongside eight repeated copies. Removing the copies preserved HIGH evidence reliability. Repeating one source without the other yielded MODERATE reliability in all 14 controls. The result reflects the rubric's blanket deferral expectation and the implementation's acceptance of independently corroborated evidence. The published counts remain unchanged.

**Simulated verification:** 71/71 explicit outcome fixtures matched the defined outcome classes. There were 15 safe, 14 ineffective, 28 harmful and 14 unresolved cases. The assessment identified zero incorrect confirmed attributions among 72 authored identity challenges. These are fixture outcomes and do not measure live service safety or availability.

## Public traffic detection on CICIDS2017

**184,264 scored** of 200,000 systematically sampled rows. The scorer excluded 15,735 malformed or unsupported rows and one duplicate. Each eligible flow retained unknown observation timezone. Labels joined the predictions only after the detector had processed the flow features.

| Actual label | Alert | No alert |
| --- | ---: | ---: |
| Attack | 1,034 TP | 37,225 FN |
| Benign | 2,409 FP | 143,596 TN |

Accuracy **78.49%**, precision **30.03%**, recall **2.70%**, F1 **4.96%**, false-positive rate **1.65%**, false-negative rate **97.30%**. The volume heuristic missed most attacks. An always-negative classifier would reach 79.24% accuracy on this sample.

## Performance and next work

| Operation | Median | p95 | Stage throughput |
| --- | ---: | ---: | ---: |
| ARDB parsing | 0.292 ms | 0.561 ms | 2,986.3 cases/s |
| E1–E5 decision | 29.645 ms | 45.581 ms | 30.7 cases/s |
| CICIDS adapter parsing | 0.258 ms | 0.540 ms | 3,544.4 rows/s |
| CICIDS volume heuristic | 0.0264 ms | 0.0585 ms | 31,194.5 predictions/s |

Windows, Python 3.13.15. The complete ARDB run used 16.97 CPU seconds and peaked at 2.36 MiB of traced Python allocations. CICIDS used 68.78 CPU seconds and peaked at 45.10 MiB of traced Python allocations. Total process memory was unmeasured. Instrumentation adds overhead.

ARDB’s splits share one fixture generator. Equal per-capture allocation changes the CICIDS sample’s class prevalence. Future work should adjudicate duplicate-evidence expectations on a separately authored holdout, reproduce the operational workflow with comparable analyst and host evidence, and measure availability through a separately authorized experiment. [Full results, matrices, and exclusions](Phase_11_Scientific_Results.md)
