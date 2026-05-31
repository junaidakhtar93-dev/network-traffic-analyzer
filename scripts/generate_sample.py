"""Generate a deterministic ~100-line sample traffic log with bandwidth spikes."""
from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

SRC_IPS = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.20", "10.0.0.5"]
DST_IPS = ["192.168.1.55", "10.0.0.8", "8.8.8.8", "203.0.113.7", "192.168.1.100"]
PROTOCOLS = [("TCP", [443, 80, 22]), ("UDP", [53, 123]), ("ICMP", [0])]

# (day offset, hour) buckets that should carry an anomalous burst of traffic.
SPIKE_HOURS = {(0, 14), (1, 9)}


def _emit_line(rng: random.Random, ts: datetime, spike: bool) -> str:
    src = rng.choice(SRC_IPS)
    dst = rng.choice(DST_IPS)
    proto, ports = rng.choice(PROTOCOLS)
    port = rng.choice(ports)
    direction = rng.choice(["inbound", "outbound"])
    if spike:
        size = rng.randint(400_000, 900_000)
    else:
        size = rng.randint(200, 6_000)
    return f"{ts.strftime('%Y-%m-%dT%H:%M:%S')} {src} {dst} {proto} {port} {size} {direction}"


def generate(path: Path, *, seed: int = 1337) -> None:
    rng = random.Random(seed)
    start = datetime(2024, 3, 1, 8, 0, 0)
    lines: list[str] = [
        "# network-traffic-analyzer sample log",
        "# format: timestamp src_ip dst_ip protocol port bytes direction",
        "",
    ]
    for day in range(2):
        for hour_step in range(12):
            hour = 8 + hour_step
            if hour > 19:
                continue
            count = rng.randint(3, 6)
            spike = (day, hour) in SPIKE_HOURS
            for _ in range(count):
                minute = rng.randint(0, 59)
                second = rng.randint(0, 59)
                ts = start + timedelta(days=day, hours=hour - 8, minutes=minute, seconds=second)
                lines.append(_emit_line(rng, ts, spike))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    target = Path(__file__).resolve().parents[1] / "sample_data" / "sample_traffic.log"
    target.parent.mkdir(parents=True, exist_ok=True)
    generate(target)
    line_count = sum(1 for line in target.read_text().splitlines() if line and not line.startswith("#"))
    print(f"wrote {line_count} records to {target}")
