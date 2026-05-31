# network-traffic-analyzer

A small CLI tool and library for analyzing whitespace-delimited network traffic
logs. It parses log lines into structured records, computes traffic statistics
(totals, per-hour aggregation, top talkers, inbound/outbound split), flags
anomalous hours using a z-score test, and can export a CSV summary and an
hourly traffic heatmap PDF.

## Requirements

This project targets **Python 3.12**. Create the virtual environment with
`python3.12` explicitly — newer interpreters may not yet have prebuilt wheels
for matplotlib.

```bash
# Create an isolated env with Python 3.12 and activate the project's tooling.
python3.12 -m venv .venv

# matplotlib is the only runtime dependency (used only for the PDF heatmap).
.venv/bin/pip install -r requirements.txt

# Dev extras (pytest) for running the test suite.
.venv/bin/pip install -r requirements-dev.txt

# Optional: install the package so the `netanalyzer` console script is on PATH.
.venv/bin/pip install -e .
```

## Log format

Each non-blank, non-comment line is seven whitespace-separated fields:

```
timestamp            src_ip       dst_ip        protocol port bytes direction
2024-03-01T08:14:32  192.168.1.10 192.168.1.55  TCP      443  1532  inbound
```

- `timestamp` — ISO 8601 (`datetime.fromisoformat`).
- `direction` — `inbound` or `outbound` (anything else is a format error).
- Lines that are blank or start with `#` are skipped.

## Usage

```bash
# Print a summary to stdout (no files written).
.venv/bin/python -m netanalyzer sample_data/sample_traffic.log

# Also write a CSV summary and an hourly heatmap PDF.
.venv/bin/python -m netanalyzer sample_data/sample_traffic.log \
    --csv summary.csv --pdf heatmap.pdf

# Tighten or loosen the anomaly sensitivity (default z-score threshold is 2.5).
.venv/bin/python -m netanalyzer sample_data/sample_traffic.log --threshold 3.0
```

Example output against the bundled sample data:

```
Network Traffic Summary
========================================
Records parsed : 106
Total traffic  : 6.7 MB
  inbound      : 4.5 MB
  outbound     : 2.2 MB

Top source IPs
  192.168.1.10       2.5 MB
  ...

Anomalies (z-score > 2.5)
  2024-03-02T09        3.7 MB  z=3.81
  2024-03-01T14        2.7 MB  z=2.75
```

## Sample data

`sample_data/sample_traffic.log` is a deterministic ~100-line log spanning two
days, with two injected bandwidth spikes so the anomaly detector has something
to find. Regenerate it (seeded, reproducible) with:

```bash
.venv/bin/python scripts/generate_sample.py
```

## Module overview

| Module                  | Responsibility                                                                 |
| ----------------------- | ------------------------------------------------------------------------------ |
| `netanalyzer/parser.py` | `TrafficRecord` dataclass and `parse_line` / `parse_lines` / `parse_file`.     |
| `netanalyzer/analysis.py` | Pure-stdlib stats: totals, bytes-per-hour, top talkers, direction split, z-score anomaly detection. No third-party deps. |
| `netanalyzer/report.py` | CSV summary (stdlib `csv`) and an hourly heatmap PDF (matplotlib, imported lazily). |
| `netanalyzer/cli.py`    | `argparse` entry point — prints the summary and writes requested exports.       |

The analysis layer is intentionally dependency-free so its tests run anywhere
without matplotlib installed.

## Anomaly detection

`analysis.detect_anomalies` aggregates traffic into hour buckets, computes the
population mean and standard deviation of the per-hour byte totals, and flags
any hour whose total exceeds `mean + threshold * stdev` (i.e. a one-sided
z-score above `threshold`, default `2.5`). A flat or single-bucket series
yields no anomalies.

## Tests

```bash
.venv/bin/python -m pytest
```

Tests cover the parser (valid line, malformed lines, comment/blank skipping)
and the analysis functions (per-hour aggregation, top talkers, and catching an
injected spike). They use only the standard library and this package.

## License

MIT — see [LICENSE](LICENSE).
