from __future__ import annotations

from datetime import datetime

import pytest

from netanalyzer.parser import LogFormatError, parse_line, parse_lines


def test_parse_valid_line() -> None:
    rec = parse_line("2024-03-01T08:14:32 192.168.1.10 192.168.1.55 tcp 443 1532 inbound")
    assert rec.timestamp == datetime(2024, 3, 1, 8, 14, 32)
    assert rec.src_ip == "192.168.1.10"
    assert rec.dst_ip == "192.168.1.55"
    assert rec.protocol == "TCP"
    assert rec.port == 443
    assert rec.bytes == 1532
    assert rec.direction == "inbound"


def test_bad_field_count_raises() -> None:
    with pytest.raises(LogFormatError):
        parse_line("2024-03-01T08:14:32 192.168.1.10 TCP 443 inbound")


def test_invalid_direction_raises() -> None:
    with pytest.raises(LogFormatError):
        parse_line("2024-03-01T08:14:32 192.168.1.10 192.168.1.55 TCP 443 1532 sideways")


def test_parse_lines_skips_blanks_and_comments() -> None:
    lines = [
        "# a comment",
        "",
        "   ",
        "2024-03-01T08:14:32 192.168.1.10 192.168.1.55 TCP 443 1532 inbound",
        "  # indented comment ignored after strip",
    ]
    records = parse_lines(lines)
    assert len(records) == 1
    assert records[0].bytes == 1532
