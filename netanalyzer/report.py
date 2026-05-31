"""Export analysis results to CSV (stdlib) and an hourly heatmap PDF (matplotlib)."""
from __future__ import annotations

import csv
from datetime import datetime

from . import analysis
from .parser import TrafficRecord


def write_csv_summary(records: list[TrafficRecord], path: str, *, threshold: float = 2.5) -> None:
    """Write a multi-section CSV: totals, direction split, top talkers, anomalies."""
    hourly = analysis.bytes_per_hour(records)
    anomalies = {a.hour: a for a in analysis.detect_anomalies(records, threshold=threshold)}
    split = analysis.direction_split(records)

    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)

        writer.writerow(["metric", "value"])
        writer.writerow(["total_bytes", analysis.total_bytes(records)])
        writer.writerow(["record_count", len(records)])
        writer.writerow(["inbound_bytes", split["inbound"]])
        writer.writerow(["outbound_bytes", split["outbound"]])
        writer.writerow([])

        writer.writerow(["top_talker_src_ip", "bytes"])
        for ip, value in analysis.top_talkers(records, by="src"):
            writer.writerow([ip, value])
        writer.writerow([])

        writer.writerow(["top_talker_dst_ip", "bytes"])
        for ip, value in analysis.top_talkers(records, by="dst"):
            writer.writerow([ip, value])
        writer.writerow([])

        writer.writerow(["hour", "bytes", "z_score", "anomaly"])
        for hour, value in hourly.items():
            anom = anomalies.get(hour)
            writer.writerow(
                [hour, value, f"{anom.z_score:.3f}" if anom else "", "yes" if anom else ""]
            )


def write_heatmap_pdf(records: list[TrafficRecord], path: str) -> None:
    """Render a day-by-hour traffic heatmap to ``path`` as PDF.

    matplotlib is imported lazily so the rest of the package (and its tests)
    do not require it.
    """
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    hourly = analysis.bytes_per_hour(records)
    if not hourly:
        raise ValueError("no records to plot")

    days = sorted({key[:10] for key in hourly})
    day_index = {day: i for i, day in enumerate(days)}
    grid = [[0 for _ in range(24)] for _ in days]
    for key, value in hourly.items():
        day = key[:10]
        hour = int(key[11:13])
        grid[day_index[day]][hour] = value

    fig, ax = plt.subplots(figsize=(12, max(2, len(days) * 0.8)))
    image = ax.imshow(grid, aspect="auto", cmap="viridis")
    ax.set_xticks(range(24))
    ax.set_xticklabels([f"{h:02d}" for h in range(24)])
    ax.set_yticks(range(len(days)))
    ax.set_yticklabels(days)
    ax.set_xlabel("Hour of day")
    ax.set_ylabel("Date")
    ax.set_title("Hourly network traffic (bytes)")
    fig.colorbar(image, ax=ax, label="bytes")
    fig.tight_layout()
    fig.savefig(path, format="pdf")
    plt.close(fig)
