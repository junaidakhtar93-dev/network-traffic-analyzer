from __future__ import annotations

from datetime import datetime

from netanalyzer import analysis
from netanalyzer.parser import TrafficRecord


def _rec(hour: int, src: str, dst: str, size: int, direction: str = "inbound") -> TrafficRecord:
    return TrafficRecord(
        timestamp=datetime(2024, 3, 1, hour, 0, 0),
        src_ip=src,
        dst_ip=dst,
        protocol="TCP",
        port=443,
        bytes=size,
        direction=direction,
    )


def test_total_bytes() -> None:
    records = [_rec(8, "a", "x", 100), _rec(8, "b", "y", 250)]
    assert analysis.total_bytes(records) == 350


def test_bytes_per_hour_aggregates_and_sorts() -> None:
    records = [
        _rec(9, "a", "x", 100),
        _rec(8, "b", "y", 200),
        _rec(8, "c", "z", 50),
    ]
    hourly = analysis.bytes_per_hour(records)
    assert hourly == {"2024-03-01T08": 250, "2024-03-01T09": 100}
    assert list(hourly.keys()) == sorted(hourly.keys())


def test_top_talkers_by_src_and_dst() -> None:
    records = [
        _rec(8, "a", "x", 100),
        _rec(8, "a", "y", 400),
        _rec(8, "b", "x", 50),
    ]
    assert analysis.top_talkers(records, by="src", limit=2) == [("a", 500), ("b", 50)]
    assert analysis.top_talkers(records, by="dst", limit=2) == [("y", 400), ("x", 150)]


def test_direction_split() -> None:
    records = [
        _rec(8, "a", "x", 100, "inbound"),
        _rec(8, "b", "y", 300, "outbound"),
    ]
    assert analysis.direction_split(records) == {"inbound": 100, "outbound": 300}


def test_detect_anomalies_catches_injected_spike() -> None:
    records = [_rec(hour, "a", "x", 1000) for hour in range(8, 20)]
    records.append(_rec(20, "a", "x", 5_000_000))
    anomalies = analysis.detect_anomalies(records, threshold=2.5)
    assert len(anomalies) == 1
    assert anomalies[0].hour == "2024-03-01T20"
    assert anomalies[0].bytes == 5_000_000
    assert anomalies[0].z_score > 2.5


def test_detect_anomalies_flat_series_is_quiet() -> None:
    records = [_rec(hour, "a", "x", 1000) for hour in range(8, 16)]
    assert analysis.detect_anomalies(records) == []
