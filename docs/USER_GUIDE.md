# User Guide & Reproducibility

## Quick Start

```bash
npm install
cp .env.example .env
npm run typecheck
npm test
```

## Reproducing All Benchmark Tables & Figures (Single Command)

```bash
npm run benchmark
```

This runs 2 warm-up runs + 15 seeded measured runs (`seeds 1001..1015`) on `data/synthetic-agent-security-workload-v1.json` (60 cases) across Baseline A, Baseline B, and Proposed, writing:
- `benchmarks/results/raw_runs.csv`
- `benchmarks/results/summary_table.csv`
- `benchmarks/results/category_breakdown.csv`
- `benchmarks/results/environment.json`
- `benchmarks/results/benchmark_report.md`
- `benchmarks/results/figure_x2_benchmark_grayscale.svg`

## Running the Automated Red Team Suite

```bash
npm run redteam
```

## Starting the Live HITL Web Console

```bash
# Terminal 1: Security Broker + Task Engine API (:4100)
npm run server

# Terminal 2: Vite + React Web Console (:5173)
cd web-ui && npm install && npm run dev
```
