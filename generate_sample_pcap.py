"""Generate synthetic DNS PCAPs for two simulated devices.

Device 1 (192.168.1.10) -> sample_normal.pcap
Device 2 (192.168.1.20) -> sample_suspicious.pcap (tunneling/exfiltration-like DNS)
"""

from __future__ import annotations

import os
import random
import string
import time

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.utils import wrpcap

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
NORMAL_PCAP = os.path.join(PROJECT_DIR, "sample_normal.pcap")
SUSPICIOUS_PCAP = os.path.join(PROJECT_DIR, "sample_suspicious.pcap")

RESOLVER = "8.8.8.8"
DEVICE_NORMAL = "192.168.1.10"
DEVICE_SUSPICIOUS = "192.168.1.20"

NORMAL_NAMES = [
    "google.com",
    "www.google.com",
    "example.com",
    "www.example.com",
    "github.com",
    "wikipedia.org",
    "microsoft.com",
    "cloudflare.com",
    "openai.com",
    "python.org",
]


def _dns_query(src: str, qname: str, sport: int, dns_id: int, ts: float):
    pkt = (
        IP(src=src, dst=RESOLVER)
        / UDP(sport=sport, dport=53)
        / DNS(id=dns_id, rd=1, qr=0, qd=DNSQR(qname=qname, qtype="A"))
    )
    pkt.time = ts
    return pkt


def _dns_response(src_client: str, qname: str, answer_ip: str, sport: int, dns_id: int, ts: float):
    pkt = (
        IP(src=RESOLVER, dst=src_client)
        / UDP(sport=53, dport=sport)
        / DNS(
            id=dns_id,
            qr=1,
            aa=0,
            rd=1,
            ra=1,
            qd=DNSQR(qname=qname, qtype="A"),
            an=DNSRR(rrname=qname, type="A", ttl=64, rdata=answer_ip),
        )
    )
    pkt.time = ts
    return pkt


def _rand_label(length: int) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(random.choices(alphabet, k=length))


def generate_normal(path: str = NORMAL_PCAP, seed: int = 10) -> str:
    """Benign recursive DNS from device 1."""
    random.seed(seed)
    packets = []
    ts = time.time()
    dns_id = 1000
    for i, name in enumerate(NORMAL_NAMES):
        sport = 40000 + i
        packets.append(_dns_query(DEVICE_NORMAL, name, sport, dns_id, ts))
        packets.append(
            _dns_response(DEVICE_NORMAL, name, f"142.250.190.{(i % 50) + 1}", sport, dns_id, ts + 0.01)
        )
        ts += 0.25
        dns_id += 1
    # Repeat a few popular names (normal browser behaviour)
    for i, name in enumerate(["google.com", "example.com", "google.com"]):
        sport = 41000 + i
        packets.append(_dns_query(DEVICE_NORMAL, name, sport, dns_id, ts))
        packets.append(_dns_response(DEVICE_NORMAL, name, "142.250.190.14", sport, dns_id, ts + 0.01))
        ts += 0.4
        dns_id += 1
    wrpcap(path, packets)
    return path


def generate_suspicious(path: str = SUSPICIOUS_PCAP, seed: int = 20) -> str:
    """High-entropy long labels + repeats from device 2 (DNS tunneling / exfil pattern)."""
    random.seed(seed)
    packets = []
    ts = time.time()
    dns_id = 2000
    sport = 50000

    # Many unique high-entropy subdomains (classic tunneling beacon)
    for i in range(18):
        qname = f"{_rand_label(48)}.{_rand_label(32)}.tunnel-exfil.test"
        packets.append(_dns_query(DEVICE_SUSPICIOUS, qname, sport, dns_id, ts))
        sport += 1
        ts += 0.05
        dns_id += 1

    # Repeated queries of the same oversized name (frequency anomaly)
    repeated = f"{_rand_label(60)}.data.exfil-c2.test"
    for _ in range(12):
        packets.append(_dns_query(DEVICE_SUSPICIOUS, repeated, sport, dns_id, ts))
        sport += 1
        ts += 0.03
        dns_id += 1

    wrpcap(path, packets)
    return path


def generate_all() -> tuple[str, str]:
    normal = generate_normal()
    suspicious = generate_suspicious()
    return normal, suspicious


if __name__ == "__main__":
    n, s = generate_all()
    print(f"Wrote {n}")
    print(f"Wrote {s}")
    print("Device 1 (normal):      192.168.1.10")
    print("Device 2 (suspicious):  192.168.1.20")
