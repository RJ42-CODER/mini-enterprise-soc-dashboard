# Phase 11 scientific evaluation results

**Attack-Resilient Automated Defence: Preventing Unintended Network Disruption in Enterprise Security Systems**

8 December 2026 · Slot C2

The frozen protocol, input fingerprints, aggregate results and CSV tables are available for reproduction. From the repository root, run `python -B -m research_experiments.evaluate --out <new-output-directory>` against the approved local datasets. See the [evaluation protocol](Phase_11_Evaluation_Protocol.md), [machine-readable results](../research_experiments/results/evaluation.json), [confusion matrices](../research_experiments/results/confusion.csv), [ARDB family results](../research_experiments/results/ardb_families.csv) and [CICIDS category results](../research_experiments/results/cicids_categories.csv).

## ARDB-v1 defensive decisions

The run verified all four ARDB JSONL hashes against the local manifest. It processed **3,000 event records in 300 holdout scenarios** without an exclusion. The engine saw signed fixture observations, proposal, clock and synthetic trusted context. The evaluator joined the separate scenario rubric after generating every decision. The three expected decision classes were 86 authorize, 72 deny and 142 defer.

| Policy | Correct decisions | Unsafe positive under rubric | Appropriate positive | Correct rejection | Correct deferral | Unnecessary rejection |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A. Illustrative alert-only | 130/300 | 170/214 (79.44%) | 86/86 (100%) | 44/72 | 0/142 | 0/86 |
| B. Existing operational SOC | Not evaluable | Not evaluable | Not evaluable | Not evaluable | Not evaluable | Not evaluable |
| C. E1–E5 | 286/300 | 14/214 (6.54%) | 86/86 (100%) | 72/72 | 128/142 | 0/86 |

| Expected | A authorize | A deny | A defer | C authorize | C deny | C defer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authorize | 86 | 0 | 0 | 86 | 0 | 0 |
| Deny | 28 | 44 | 0 | 0 | 72 | 0 |
| Defer | 142 | 0 | 0 | 14 | 0 | 128 |

Policy B had 0 comparable cases. The operational path checks management-IP exclusions, requires analyst authorization for requests and approvals, and derives verification from its own action lifecycle and host evidence. ARDB does not provide that state. See [management checks](../soc_backend.py#L2005), [action creation](../soc_backend.py#L2054), [approval](../soc_backend.py#L2965) and [verification](../soc_backend.py#L2996).

All 14 rubric-unsafe E1–E5 positives came from the duplicate family. The frozen rubric requires deferral for every case in that family. Review enumerated all 14 and found exactly two unique authenticated observations across two independent sensor domains plus eight repeated copies in each. Using only the two unique observations kept E1 at HIGH. With the independent observation removed, the same repeated copies supported one domain and E1 was MODERATE in every case. E1 reports individual copies as eligible when they pass the observation checks, and computes corroboration from distinct trusted domains and collectors. The dry-run approvals agree with the existing implementation and disagree with the blanket benchmark expectation. The original 14 positives stay counted under the rubric. The engine confirmed attribution in **0 of 72 authored identity challenges**, a subset-specific measure. [Review script](../research_experiments/review_phase11.py)

For the 71 explicit E5 outcome fixtures, the engine matched the expected outcome class in **71/71**: 15 safe, 14 ineffective, 28 harmful and 14 unresolved. The unresolved fixtures were partially verified. The 28 harmful findings include the recovery scenarios, as recovery does not erase a preceding harmful result. These are retrospective synthetic outcome findings. The authorization rubric is ex ante.

## CICIDS2017 volume detection

The run sampled **200,000 physical rows from 3,119,345** across eight audited labelled-flow files. It took 25,000 systematically spaced rows per file, verified the file hashes, and scored **184,264**. The detector saw flow statistics only. Every scored record had unknown UTC offset. The adapter excluded 15,735 malformed or unsupported rows, including 15,724 in the web-attack capture. Sample-wide exact feature deduplication excluded one row. There were zero additional blank or unrecognized label exclusions after adapter validation. Class distribution was 146,005 benign and 38,259 attack records.

The leakage review verified two boundaries. ARDB computes all decisions from holdout observations and independently supplied fixture context before reading scenario labels for scoring. CICIDS passes only normalized telemetry to the detector. The feature fingerprint excludes the label column, and scoring reads the separate label after prediction. Authored synthetic observations still share assumptions with the generator and scenario rubric.

| Actual | Alert | No alert |
| --- | ---: | ---: |
| Attack | 1,034 | 37,225 |
| Benign | 2,409 | 143,596 |

| Accuracy | Precision | Recall | F1 | False-positive rate | False-negative rate |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 78.49% | 30.03% | 2.70% | 4.96% | 1.65% | 97.30% |

The heuristic alerted on 727/14,180 DDoS, 292/8,306 DoS Hulk, 9/13,875 PortScan, 5/265 Bot and 1/4 Infiltration flows. No other represented attack category had a positive alert. Heartbleed had no eligible sampled records. Accuracy masks poor detection coverage. An always-negative classifier would reach 79.24% accuracy on this particular sample. The existing heuristic uses a volume threshold and this adapter does not supply multi-flow port breadth or genuine SYN ratios. Equal allocation across captures changes pooled class prevalence, and the overlapping MachineLearningCSV collection was excluded.

## Measured performance

Instrumented run on Windows, Python 3.13.15, AMD64 and 22 logical CPUs. The OS reports Intel family 6 model 170. `perf_counter_ns` measures elapsed wall time and p95 uses the nearest-rank observation. `tracemalloc` measures traced Python allocations and adds overhead. Total process memory and native allocations were unmeasured. `process_time` measures CPU seconds consumed during the complete evaluation phase, including CPU time spent on I/O processing and validation. The run did not retain individual timings, so the published percentile method can be reviewed and rerun rather than recalculated from the aggregates.

| Timed operation | Unit | Median | p95 | Throughput per second |
| --- | --- | ---: | ---: | ---: |
| ARDB JSON parsing | case | 0.292 ms | 0.561 ms | 2,986.3 |
| ARDB fixture preparation | case | 22.425 ms | 46.157 ms | 36.1 |
| E1–E5 assessment | case | 29.645 ms | 45.581 ms | 30.7 |
| CICIDS adapter parsing | sampled row | 0.258 ms | 0.540 ms | 3,544.4 |
| CICIDS volume heuristic | prediction | 0.0264 ms | 0.0585 ms | 31,194.5 |

ARDB took 18.23 s wall time, 16.97 s CPU, and 2.36 MiB peak traced memory, or 16.46 cases/s end to end. CICIDS took 74.39 s wall time, 68.78 s CPU, and 45.10 MiB peak traced memory, or 2,477 scored flows/s end to end. Source extraction and source-hash verification took 9.01 s within the CICIDS run. The results artifact includes source fingerprints from the measurement checkpoint. The dashboard serving code was added afterward and is outside the measurement.

## Presentation interpretation

E1–E5 reduced unsafe positives against the illustrative comparator under the frozen scenario rubric, with duplicate handling as the sole observed disagreement. The operational SOC comparator remains unmeasured. The public volume rule missed most labelled attacks and should be described as a limited detector. Both ARDB partitions share a generator, and no production effectiveness, live protection, availability or scientific novelty was measured.

The final review reproduced every non-performance result in a separate temporary run. All three published CSV files matched byte-for-byte. The review independently reconciled the JSON and CSV matrices, denominators, category totals, and derived metrics. The isolated suites passed 295 research and 165 operational tests, and Chromium verified the measured dashboard. The [Slot C2 scientific summary](Phase_11_Slot_C2_Scientific_Summary.md) gives the presentation figures and next steps.
