"""Command-line entry point for the network traffic analyzer."""
from __future__ import annotations

import argparse
import sys

from . import analysis, report
from .parser import LogFormatError, parse_file


def _format_bytes(n: int) -> str:
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} TB"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netanalyzer",
        description="Analyze network traffic logs: totals, top talkers, anomalies.",
    )
    parser.add_argument("logfile", help="path to a whitespace-delimited traffic log")
    parser.add_argument("--csv", metavar="OUT", help="write a CSV summary to this path")
    parser.add_argument("--pdf", metavar="OUT", help="write an hourly heatmap PDF to this path")
    parser.add_argument(
        "--threshold",
        type=float,
        default=2.5,
        help="z-score threshold for anomaly detection (default: 2.5)",
    )
    return parser


def _print_summary(records: list, threshold: float) -> None:
    split = analysis.direction_split(records)
    print("Network Traffic Summary")
    print("=" * 40)
    print(f"Records parsed : {len(records)}")
    print(f"Total traffic  : {_format_bytes(analysis.total_bytes(records))}")
    print(f"  inbound      : {_format_bytes(split['inbound'])}")
    print(f"  outbound     : {_format_bytes(split['outbound'])}")

    print("\nTop source IPs")
    for ip, value in analysis.top_talkers(records, by="src"):
        print(f"  {ip:<18} {_format_bytes(value)}")

    print("\nTop destination IPs")
    for ip, value in analysis.top_talkers(records, by="dst"):
        print(f"  {ip:<18} {_format_bytes(value)}")

    anomalies = analysis.detect_anomalies(records, threshold=threshold)
    print(f"\nAnomalies (z-score > {threshold})")
    if not anomalies:
        print("  none detected")
    else:
        for a in anomalies:
            print(f"  {a.hour}  {_format_bytes(a.bytes):>12}  z={a.z_score:.2f}")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        records = parse_file(args.logfile)
    except FileNotFoundError:
        print(f"error: file not found: {args.logfile}", file=sys.stderr)
        return 1
    except LogFormatError as exc:
        print(f"error: malformed log: {exc}", file=sys.stderr)
        return 1

    if not records:
        print("error: no records parsed from log", file=sys.stderr)
        return 1

    _print_summary(records, args.threshold)

    if args.csv:
        report.write_csv_summary(records, args.csv, threshold=args.threshold)
        print(f"\nWrote CSV summary -> {args.csv}")
    if args.pdf:
        report.write_heatmap_pdf(records, args.pdf)
        print(f"Wrote heatmap PDF -> {args.pdf}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
