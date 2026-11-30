"""Gera dados 100% sintéticos para testar as detecções.

Uso: python tools/gen_sample_data.py

Cria sample-data/auth_events.csv e sample-data/app_access.csv. A semente é fixa,
então a saída é sempre a mesma.
"""
import csv
import os
import random
from datetime import datetime, timedelta, timezone

START = datetime(2026, 1, 5, 0, 0, tzinfo=timezone.utc)
USERS = ["u%02d" % i for i in range(1, 9)]
OUT = os.path.join(os.path.dirname(__file__), "..", "sample-data")


def _ts(minutes):
    return (START + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_auth(rng):
    rows = []
    for h in range(24):
        for u in USERS:
            for _ in range(rng.randint(1, 2)):
                ok = rng.random() > 0.05
                rows.append((_ts(h * 60 + rng.randint(0, 59)), u, "192.0.2.%d" % rng.randint(10, 60), "BR",
                             "success" if ok else "failure", "host-01"))
    for i in range(40):
        rows.append((_ts(3 * 60 + i // 4), "admin", "198.51.100.7", "RO", "failure", "host-01"))
    for i in range(30):
        rows.append((_ts(14 * 60 + i * 2), "u03", "192.0.2.33", "BR", "success", "host-01"))
    rows.append((_ts(10 * 60), "u05", "192.0.2.41", "BR", "success", "host-02"))
    rows.append((_ts(10 * 60 + 20), "u05", "203.0.113.9", "US", "success", "host-02"))
    return sorted(rows)


def build_app(rng):
    rows = []
    for m in range(8 * 60, 10 * 60):
        for service in ("svc-a", "svc-b"):
            spike = service == "svc-b" and 8 * 60 + 30 <= m < 8 * 60 + 45
            for _ in range(10):
                bad = rng.random() < (0.5 if spike else 0.01)
                rows.append((_ts(m), service, 500 if bad else 200, "host-01"))
    return rows


def write(name, header, rows):
    with open(os.path.join(OUT, name), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


if __name__ == "__main__":
    rng = random.Random(7)
    write("auth_events.csv", ["_time", "user", "src_ip", "country", "action", "host"], build_auth(rng))
    write("app_access.csv", ["_time", "service", "status", "host"], build_app(rng))
