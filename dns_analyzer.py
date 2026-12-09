"""PCAP DNS threat detection: Scapy parsing, risk scoring, SQLite evidence, efficiency."""

from __future__ import annotations

import hashlib
import math
import os
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import psutil
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP
from scapy.utils import rdpcap

from database import init_db, insert_evidence_many

# Weighted contributions (sum of typical max ≈ 100)
W_LENGTH = 25.0
W_ENTROPY = 25.0
W_FREQUENCY = 20.0
W_UNIQUE_RATIO = 20.0
W_LABELS = 10.0


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _qname_from_packet(pkt) -> str | None:
    if not pkt.haslayer(DNS) or not pkt.haslayer(DNSQR):
        return None
    dns = pkt[DNS]
    # qr == 0 is a query; still extract qname from responses if present
    try:
        raw = pkt[DNSQR].qname
    except Exception:
        return None
    if raw is None:
        return None
    if isinstance(raw, bytes):
        name = raw.decode("utf-8", errors="replace")
    else:
        name = str(raw)
    name = name.rstrip(".")
    return name or None


def _classify(score: float) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def _score_query(
    domain: str,
    query_len: int,
    entropy: float,
    frequency: int,
    unique_ratio: float,
    label_count: int,
) -> tuple[float, str]:
    factors: list[str] = []
    score = 0.0

    # Length: benign FQDNs rarely exceed ~40–50 chars; tunnels are much longer
    length_component = min(1.0, max(0.0, (query_len - 20) / 80.0)) * W_LENGTH
    score += length_component
    if query_len >= 50:
        factors.append(f"long query ({query_len} chars)")

    # Entropy of the left-most label (DGA / encoded payload)
    labels = [p for p in domain.split(".") if p]
    head = labels[0] if labels else domain
    head_entropy = shannon_entropy(head)
    entropy_component = min(1.0, max(0.0, (max(entropy, head_entropy) - 2.5) / 2.5)) * W_ENTROPY
    score += entropy_component
    if max(entropy, head_entropy) >= 3.5:
        factors.append(f"high Shannon entropy ({max(entropy, head_entropy):.2f} bits/char)")

    freq_component = min(1.0, max(0.0, (frequency - 2) / 8.0)) * W_FREQUENCY
    score += freq_component
    if frequency >= 5:
        factors.append(f"repeated queries (freq={frequency})")

    uniq_component = min(1.0, max(0.0, (unique_ratio - 0.4) / 0.6)) * W_UNIQUE_RATIO
    score += uniq_component
    if unique_ratio >= 0.7:
        factors.append(f"high unique-subdomain ratio ({unique_ratio:.2f})")

    label_component = min(1.0, max(0.0, (label_count - 3) / 4.0)) * W_LABELS
    score += label_component
    if label_count >= 4:
        factors.append(f"deep subdomain chain ({label_count} labels)")

    score = max(0.0, min(100.0, round(score, 2)))
    if not factors:
        factors.append("no strong tunneling/DGA indicators; traffic resembles ordinary DNS")
    explanation = (
        f"Risk {score:.1f}/100. Contributing factors: " + "; ".join(factors) + "."
    )
    return score, explanation


def analyze_pcap(pcap_path: str, store: bool = True) -> dict[str, Any]:
    """Parse a PCAP, score DNS queries, optionally persist evidence, return GUI payload."""
    if not os.path.isfile(pcap_path):
        raise FileNotFoundError(pcap_path)

    init_db()
    proc = psutil.Process(os.getpid())
    mem_before = proc.memory_info().rss
    t0 = time.perf_counter()

    packets = rdpcap(pcap_path)
    pcap_hash = sha256_file(pcap_path)

    extracted: list[dict[str, Any]] = []
    domain_counts: Counter[str] = Counter()
    domains_by_ip: dict[str, set[str]] = defaultdict(set)

    for pkt in packets:
        qname = _qname_from_packet(pkt)
        if not qname:
            continue
        if pkt.haslayer(DNS) and int(pkt[DNS].qr) != 0:
            continue  # score queries only
        src = pkt[IP].src if pkt.haslayer(IP) else "unknown"
        ts = float(getattr(pkt, "time", time.time()))
        extracted.append(
            {
                "timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
                "source_ip": src,
                "domain": qname,
                "query_length": len(qname),
                "entropy": round(shannon_entropy(qname), 4),
                "label_count": len([p for p in qname.split(".") if p]),
            }
        )
        domain_counts[qname] += 1
        domains_by_ip[src].add(qname)

    records: list[dict[str, Any]] = []
    for item in extracted:
        src = item["source_ip"]
        unique_ratio = (
            len(domains_by_ip[src]) / max(1, sum(1 for r in extracted if r["source_ip"] == src))
        )
        score, explanation = _score_query(
            domain=item["domain"],
            query_len=item["query_length"],
            entropy=item["entropy"],
            frequency=domain_counts[item["domain"]],
            unique_ratio=unique_ratio,
            label_count=item["label_count"],
        )
        records.append(
            {
                **item,
                "score": score,
                "risk_level": _classify(score),
                "explanation": explanation,
                "pcap_hash": pcap_hash,
                "unique_subdomain_ratio": round(unique_ratio, 4),
                "query_frequency": domain_counts[item["domain"]],
            }
        )

    elapsed = time.perf_counter() - t0
    mem_after = proc.memory_info().rss
    packet_count = len(packets)
    throughput = packet_count / elapsed if elapsed > 0 else 0.0
    mem_mb = max(0.0, (mem_after - mem_before) / (1024 * 1024))
    rss_mb = mem_after / (1024 * 1024)

    if store and records:
        insert_evidence_many(
            [
                (
                    r["timestamp"],
                    r["source_ip"],
                    r["domain"],
                    r["score"],
                    r["risk_level"],
                    r["explanation"],
                    r["pcap_hash"],
                )
                for r in records
            ]
        )

    fig = build_risk_chart(records)
    efficiency = {
        "processing_time_s": round(elapsed, 4),
        "packets_analyzed": packet_count,
        "dns_queries": len(records),
        "packets_per_second": round(throughput, 2),
        "memory_delta_mb": round(mem_mb, 3),
        "rss_mb": round(rss_mb, 3),
    }
    return {
        "records": records,
        "efficiency": efficiency,
        "pcap_hash": pcap_hash,
        "figure": fig,
        "pcap_path": pcap_path,
    }


def build_risk_chart(records: list[dict[str, Any]]):
    order = ["Low", "Medium", "High", "Critical"]
    counts = Counter(r.get("risk_level", "Low") for r in records)
    fig, ax = plt.subplots(figsize=(7, 3.8))
    values = [counts.get(level, 0) for level in order]
    colors = ["#2ecc71", "#f1c40f", "#e67e22", "#e74c3c"]
    ax.bar(order, values, color=colors)
    ax.set_title("DNS query risk levels")
    ax.set_ylabel("Query count")
    ax.set_xlabel("Risk level")
    for i, v in enumerate(values):
        ax.text(i, v + 0.05, str(v), ha="center", va="bottom")
    fig.tight_layout()
    return fig


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(__file__), "sample_normal.pcap"
    )
    result = analyze_pcap(target, store=True)
    summary = {
        "pcap": result["pcap_path"],
        "hash": result["pcap_hash"],
        "efficiency": result["efficiency"],
        "n_records": len(result["records"]),
        "levels": dict(Counter(r["risk_level"] for r in result["records"])),
        "sample": result["records"][:3],
    }
    print(json.dumps(summary, indent=2, default=str))
    plt.close(result["figure"])
