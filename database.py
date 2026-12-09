"""SQLite evidence store for DNS PCAP forensics."""

from __future__ import annotations

import os
import sqlite3
from typing import Any

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "forensics.db")


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    path = db_path or DB_PATH
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | None = None) -> str:
    """Create the evidence table if it does not exist. Returns the DB path."""
    path = db_path or DB_PATH
    conn = get_connection(path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                domain TEXT,
                score REAL,
                risk_level TEXT,
                explanation TEXT,
                pcap_hash TEXT
            )
            """
        )
        conn.commit()
    finally:
        conn.close()
    return path


def insert_evidence(
    timestamp: str,
    source_ip: str,
    domain: str,
    score: float,
    risk_level: str,
    explanation: str,
    pcap_hash: str,
    db_path: str | None = None,
) -> int:
    """Insert one forensic record. Returns the new row id."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(
            """
            INSERT INTO evidence (
                timestamp, source_ip, domain, score, risk_level, explanation, pcap_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, source_ip, domain, float(score), risk_level, explanation, pcap_hash),
        )
        conn.commit()
        return int(cursor.lastrowid)
    finally:
        conn.close()


def insert_evidence_many(rows: list[tuple[Any, ...]], db_path: str | None = None) -> int:
    """Bulk-insert evidence tuples matching insert_evidence column order."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.executemany(
            """
            INSERT INTO evidence (
                timestamp, source_ip, domain, score, risk_level, explanation, pcap_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
        return conn.total_changes
    finally:
        conn.close()


def fetch_evidence(db_path: str | None = None) -> list[dict[str, Any]]:
    """Return all evidence rows as dictionaries (empty list if none)."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp, source_ip, domain, score, risk_level, explanation, pcap_hash
            FROM evidence
            ORDER BY id DESC
            """
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def clear_evidence(db_path: str | None = None) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM evidence")
        conn.commit()
    finally:
        conn.close()
