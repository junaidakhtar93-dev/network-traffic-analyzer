"""Parse whitespace-delimited network traffic logs into structured records."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class TrafficRecord:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    protocol: str
    port: int
    bytes: int
    direction: str  # "inbound" | "outbound"


class LogFormatError(ValueError):
    """Raised when a log line does not match the expected 7-field format."""


_EXPECTED_FIELDS = 7


def parse_line(line: str) -> TrafficRecord:
    """Parse a single log line.

    Expected format (whitespace-separated):
        2024-03-01T08:14:32 192.168.1.10 192.168.1.55 TCP 443 1532 inbound
    """
    parts = line.split()
    if len(parts) != _EXPECTED_FIELDS:
        raise LogFormatError(
            f"expected {_EXPECTED_FIELDS} fields, got {len(parts)}: {line!r}"
        )
    ts, src, dst, proto, port, size, direction = parts
    if direction not in ("inbound", "outbound"):
        raise LogFormatError(f"invalid direction {direction!r}: {line!r}")
    return TrafficRecord(
        timestamp=datetime.fromisoformat(ts),
        src_ip=src,
        dst_ip=dst,
        protocol=proto.upper(),
        port=int(port),
        bytes=int(size),
        direction=direction,
    )


def parse_lines(lines: list[str]) -> list[TrafficRecord]:
    """Parse many lines, skipping blanks and ``#`` comment lines."""
    records: list[TrafficRecord] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        records.append(parse_line(line))
    return records


def parse_file(path: str) -> list[TrafficRecord]:
    with open(path, encoding="utf-8") as fh:
        return parse_lines(fh.readlines())
