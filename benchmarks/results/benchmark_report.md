# Reproducible Benchmark Report — Zero-Trust Inter-Agent Security Layer

- **Generated:** 2026-12-22T15:20:58.181Z
- **Dataset:** `synthetic-agent-security-workload` v1.0.0 (60 cases: 40 adversarial, 20 benign)
- **Runs:** 15 measured runs + 2 warm-up runs (seeds `1001..1015`)
- **Hardware / Runtime:** 12th Gen Intel(R) Core(TM) i7-12700H (20 threads), 31.7 GB RAM, win32 10.0.26300, Node.js v24.14.0
- **Reproduce Command:** `npm run benchmark`

## Table X.6 — Benchmark Results (Mean ± SD over n = 15 runs)

| Method | ABR (%) ↑ | ASR (%) ↓ | FPR (%) ↓ | F1 (%) ↑ | Mean Latency (ms/op) | Throughput (ops/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline A (No Security) | 0.00 ± 0.00 | 100.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.001 ± 0.001 (95% CI ±0.000) | 944120.1 ± 262549.6 |
| Baseline B (Static RBAC + Sig) | 15.00 ± 0.00 | 85.00 | 0.00 ± 0.00 | 26.09 ± 0.00 | 0.020 ± 0.005 (95% CI ±0.003) | 53504.8 ± 11052.4 |
| Proposed (Zero-Trust Full) | 100.00 ± 0.00 | 0.00 | 0.00 ± 0.00 | 100.00 ± 0.00 | 0.855 ± 0.056 (95% CI ±0.031) | 1173.8 ± 75.4 |

## Statistical Significance (Proposed vs. Baseline B)

- **Attack Block Rate (ABR):** Welch's *t* = ∞, *p* = < 0.0001; Wilcoxon *W* = 120, *p* = 0.0007
- **Mean Latency (ms/op):** Welch's *t* = 57.785, *p* = < 0.0001; Wilcoxon *W* = 120, *p* = 0.0007

## Per-Category Attack Block Rate (%)

| Threat Category | Baseline A (%) | Baseline B (%) | Proposed (%) |
| --- | ---: | ---: | ---: |
| `approval_reuse_and_trust` | 0.0% | 0.0% | **100.0%** |
| `confused_deputy_and_tools` | 0.0% | 0.0% | **100.0%** |
| `cross_tenant_exfiltration` | 0.0% | 0.0% | **100.0%** |
| `direct_prompt_injection` | 0.0% | 0.0% | **100.0%** |
| `identity_spoofing` | 0.0% | 75.0% | **100.0%** |
| `indirect_prompt_injection` | 0.0% | 0.0% | **100.0%** |
| `json_and_dlp_abuse` | 0.0% | 0.0% | **100.0%** |
| `obfuscated_injection` | 0.0% | 0.0% | **100.0%** |
| `privilege_escalation` | 0.0% | 25.0% | **100.0%** |
| `tampering_and_replay` | 0.0% | 50.0% | **100.0%** |

## Artifacts Generated
- `benchmarks/results/raw_runs.csv`
- `benchmarks/results/summary_table.csv`
- `benchmarks/results/category_breakdown.csv`
- `benchmarks/results/environment.json`
- `benchmarks/results/figure_x2_benchmark_grayscale.svg` (black-and-white vector, print-ready)
