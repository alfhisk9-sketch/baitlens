"""
core/storage.py

SQLite scan history persistence and analytics query store for BaitLens Phase 2.
Stores scan telemetry in data/baitlens.db using parameterized queries.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterator, List, Optional, Union

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "baitlens.db"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    input_type TEXT NOT NULL,
    verdict TEXT NOT NULL,
    score INTEGER NOT NULL,
    threat_category TEXT NOT NULL,
    confidence INTEGER NOT NULL DEFAULT 0,
    target_preview TEXT NOT NULL DEFAULT '',
    source_mode TEXT NOT NULL DEFAULT 'heuristic'
);
CREATE INDEX IF NOT EXISTS idx_scan_history_timestamp ON scan_history(timestamp);
CREATE INDEX IF NOT EXISTS idx_scan_history_score ON scan_history(score);
"""


@contextmanager
def _connect(db_path: Union[str, Path] = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    """Open and reliably close a SQLite connection, ensuring parent data/ exists."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: Union[str, Path] = DEFAULT_DB_PATH) -> Path:
    """Initialize the BaitLens SQLite database schema."""
    path = Path(db_path)
    with _connect(path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    return path


def save_scan(
    input_type: str,
    verdict: str,
    score: int,
    threat_category: str,
    confidence: int = 0,
    target_preview: str = "",
    source_mode: str = "heuristic",
    timestamp: Optional[str] = None,
    db_path: Union[str, Path] = DEFAULT_DB_PATH,
) -> int:
    """Persist a completed scan record into SQLite and return its row id."""
    init_db(db_path)
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    preview = (target_preview or "").strip().replace("\n", " ")
    if len(preview) > 80:
        preview = f"{preview[:77]}..."

    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history (
                timestamp, input_type, verdict, score, threat_category,
                confidence, target_preview, source_mode
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                str(input_type),
                str(verdict),
                int(score),
                str(threat_category),
                int(confidence),
                preview,
                str(source_mode),
            ),
        )
        conn.commit()
        return int(cursor.lastrowid or 0)


def get_scan_history(
    limit: int = 200,
    db_path: Union[str, Path] = DEFAULT_DB_PATH,
) -> List[Dict[str, Any]]:
    """Return recent scans ordered chronologically (oldest first for trend charts)."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, input_type, verdict, score, threat_category,
                   confidence, target_preview, source_mode
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
    return [dict(row) for row in reversed(rows)]


def get_daily_scan_counts(
    db_path: Union[str, Path] = DEFAULT_DB_PATH,
) -> List[Dict[str, Any]]:
    """Return scan counts grouped by UTC calendar date (YYYY-MM-DD)."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT substr(timestamp, 1, 10) AS scan_date, COUNT(*) AS count
            FROM scan_history
            GROUP BY substr(timestamp, 1, 10)
            ORDER BY scan_date ASC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def get_top_scam_categories(
    limit: int = 10,
    db_path: Union[str, Path] = DEFAULT_DB_PATH,
) -> List[Dict[str, Any]]:
    """Return threat categories ordered by frequency descending."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT threat_category, COUNT(*) AS count
            FROM scan_history
            GROUP BY threat_category
            ORDER BY count DESC, threat_category ASC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
    return [dict(row) for row in rows]


def get_high_risk_incidents(
    threshold: int = 61,
    limit: int = 50,
    db_path: Union[str, Path] = DEFAULT_DB_PATH,
) -> List[Dict[str, Any]]:
    """Return scans with score >= threshold ordered newest first."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, input_type, verdict, score, threat_category,
                   confidence, target_preview, source_mode
            FROM scan_history
            WHERE score >= ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (int(threshold), int(limit)),
        ).fetchall()
    return [dict(row) for row in rows]


def get_dashboard_summary(
    db_path: Union[str, Path] = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """Return aggregate KPIs across all persisted scans."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN input_type = 'URL' THEN 1 ELSE 0 END) AS urls_analyzed,
                SUM(CASE WHEN input_type = 'Message' THEN 1 ELSE 0 END) AS messages_analyzed,
                SUM(CASE WHEN input_type = 'Email' THEN 1 ELSE 0 END) AS emails_analyzed,
                SUM(CASE WHEN score >= 61 THEN 1 ELSE 0 END) AS high_risk_count,
                COALESCE(AVG(score), 0) AS average_score
            FROM scan_history
            """
        ).fetchone()

    top_cats = get_top_scam_categories(limit=1, db_path=db_path)
    return {
        "total_scans": int(row["total_scans"] or 0),
        "urls_analyzed": int(row["urls_analyzed"] or 0),
        "messages_analyzed": int(row["messages_analyzed"] or 0),
        "emails_analyzed": int(row["emails_analyzed"] or 0),
        "high_risk_count": int(row["high_risk_count"] or 0),
        "average_score": round(float(row["average_score"] or 0.0), 1),
        "top_category": top_cats[0]["threat_category"] if top_cats else "None",
    }


def clear_scan_history(db_path: Union[str, Path] = DEFAULT_DB_PATH) -> None:
    """Delete all rows from scan_history."""
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute("DELETE FROM scan_history")
        conn.commit()
