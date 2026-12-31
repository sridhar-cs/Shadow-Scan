"""
SQLite Database for SHADOWSCAN Analysis History.
Stores structured analysis results and metadata without retaining raw uploaded file payloads.
"""
import sqlite3
import json
import os
from typing import List, Optional, Dict, Any

DB_PATH = os.path.join(os.path.dirname(__file__), "shadowscan.db")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_conn()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS analyses (
            analysis_id TEXT PRIMARY KEY,
            file_name TEXT NOT NULL,
            file_type TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            sha256_hash TEXT NOT NULL,
            analysis_date TEXT NOT NULL,
            overall_risk TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            detection_count INTEGER NOT NULL,
            status TEXT NOT NULL,
            result_json TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def save_analysis(result: Dict[str, Any]) -> None:
    conn = get_conn()
    conn.execute(
        """
        INSERT OR REPLACE INTO analyses (
            analysis_id, file_name, file_type, file_size, sha256_hash,
            analysis_date, overall_risk, risk_score, detection_count, status, result_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result["analysis_id"],
            result["file_name"],
            result["file_type"],
            result["file_size"],
            result["sha256_hash"],
            result["analysis_date"],
            result["overall_risk"],
            result["risk_score"],
            len(result.get("findings", [])),
            result.get("status", "Completed"),
            json.dumps(result),
        ),
    )
    conn.commit()
    conn.close()


def list_analyses(limit: int = 100) -> List[Dict[str, Any]]:
    conn = get_conn()
    rows = conn.execute(
        """
        SELECT analysis_id, file_name, file_type, file_size, sha256_hash,
               analysis_date, overall_risk, risk_score, detection_count, status
        FROM analyses
        ORDER BY analysis_date DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_analysis(analysis_id: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    row = conn.execute(
        "SELECT result_json FROM analyses WHERE analysis_id = ?", (analysis_id,)
    ).fetchone()
    conn.close()
    if not row:
        return None
    return json.loads(row["result_json"])


def delete_analysis(analysis_id: str) -> bool:
    conn = get_conn()
    cur = conn.execute("DELETE FROM analyses WHERE analysis_id = ?", (analysis_id,))
    conn.commit()
    deleted = cur.rowcount > 0
    conn.close()
    return deleted


def clear_all_analyses() -> None:
    conn = get_conn()
    conn.execute("DELETE FROM analyses")
    conn.commit()
    conn.close()
