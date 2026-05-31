"""Dependency-free analysis over parsed traffic records (pure stdlib)."""
from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass

from .parser import TrafficRecord


def total_bytes(records: list[TrafficRecord]) -> int:
    return sum(r.bytes for r in records)


def bytes_per_hour(records: list[TrafficRecord]) -> dict[str, int]:
    """Aggregate total bytes keyed by ISO hour bucket (``YYYY-MM-DDTHH``)."""
    totals: dict[str, int] = defaultdict(int)
    for r in records:
        key = r.timestamp.strftime("%Y-%m-%dT%H")
        totals[key] += r.bytes
    return dict(sorted(totals.items()))


def top_talkers(
    records: list[TrafficRecord], *, by: str = "src", limit: int = 5
) -> list[tuple[str, int]]:
    """Return ``(ip, total_bytes)`` pairs sorted descending by traffic volume.

    ``by`` selects the aggregation key: ``"src"`` or ``"dst"``.
    """
    if by not in ("src", "dst"):
        raise ValueError(f"`by` must be 'src' or 'dst', got {by!r}")
    totals: Counter[str] = Counter()
    for r in records:
        ip = r.src_ip if by == "src" else r.dst_ip
        totals[ip] += r.bytes
    return totals.most_common(limit)


def direction_split(records: list[TrafficRecord]) -> dict[str, int]:
    """Total bytes split into ``inbound`` and ``outbound``."""
    split = {"inbound": 0, "outbound": 0}
    for r in records:
        split[r.direction] += r.bytes
    return split


@dataclass(frozen=True)
class HourlyAnomaly:
    hour: str
    bytes: int
    z_score: float


def detect_anomalies(
    records: list[TrafficRecord], *, threshold: float = 2.5
) -> list[HourlyAnomaly]:
    """Flag hour buckets whose byte total exceeds ``mean + threshold * stdev``.

    Needs at least two distinct hour buckets to compute a population stdev;
    a zero-variance series yields no anomalies.
    """
    hourly = bytes_per_hour(records)
    if len(hourly) < 2:
        return []
    values = list(hourly.values())
    mean = statistics.fmean(values)
    stdev = statistics.pstdev(values)
    if stdev == 0:
        return []
    anomalies: list[HourlyAnomaly] = []
    for hour, value in hourly.items():
        z = (value - mean) / stdev
        if z > threshold:
            anomalies.append(HourlyAnomaly(hour=hour, bytes=value, z_score=z))
    return sorted(anomalies, key=lambda a: a.z_score, reverse=True)
