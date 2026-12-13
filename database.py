"""
database.py - SQLite Database Management for FraudGuard
Handles persistence of analysis history, statistics, and parameterized querying.
"""

import os
import sqlite3
import json
from datetime import datetime
from typing import Dict, Any, List, Optional

DEFAULT_LOCAL_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "fraudguard.db")
VERCEL_DB_PATH = "/tmp/detector.db"


def get_db_path() -> str:
    """Returns /tmp/detector.db when running on Vercel, otherwise the local data/ DB path."""
    if os.environ.get("VERCEL"):
        return VERCEL_DB_PATH
    return DEFAULT_LOCAL_DB_PATH


DB_PATH = get_db_path()


def get_connection():
    """Returns a SQLite connection with dict-like row access."""
    db_path = get_db_path() if DB_PATH in (DEFAULT_LOCAL_DB_PATH, VERCEL_DB_PATH) else DB_PATH
    parent_dir = os.path.dirname(os.path.abspath(db_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initializes the database schema if tables do not exist."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                input_type TEXT NOT NULL,
                content TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                classification TEXT NOT NULL,
                indicators_json TEXT,
                recommendations_json TEXT,
                details_json TEXT
            );
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_analyses_timestamp ON analyses(timestamp DESC);
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_analyses_class ON analyses(classification);
        """)
        conn.commit()


def save_analysis(data: Dict[str, Any]) -> int:
    """
    Saves an analysis result to the database using parameterized queries.
    Returns the newly created analysis ID.
    """
    init_db()
    
    input_type = data.get("input_type", "General Text")
    content = data.get("content") or data.get("submitted_url") or ""
    risk_score = int(data.get("risk_score", 0))
    classification = data.get("classification", "Safe / Low Risk")
    
    indicators_json = json.dumps(data.get("indicators", []))
    recommendations_json = json.dumps(data.get("recommendations", []))
    details_json = json.dumps(data.get("details", {}))

    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO analyses (
                input_type, content, risk_score, classification,
                indicators_json, recommendations_json, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
        """, (
            input_type,
            content,
            risk_score,
            classification,
            indicators_json,
            recommendations_json,
            details_json
        ))
        conn.commit()
        return cursor.lastrowid


def _format_row(row: sqlite3.Row) -> Dict[str, Any]:
    """Converts a SQLite row into a clean dictionary with parsed JSON fields."""
    d = dict(row)
    try:
        d["indicators"] = json.loads(d["indicators_json"]) if d["indicators_json"] else []
    except Exception:
        d["indicators"] = []

    try:
        d["recommendations"] = json.loads(d["recommendations_json"]) if d["recommendations_json"] else []
    except Exception:
        d["recommendations"] = []

    try:
        d["details"] = json.loads(d["details_json"]) if d["details_json"] else {}
    except Exception:
        d["details"] = {}

    # Format timestamp nicely
    ts = d.get("timestamp")
    if ts:
        try:
            # Handle standard SQLite format 'YYYY-MM-DD HH:MM:SS'
            dt = datetime.strptime(ts.split(".")[0], "%Y-%m-%d %H:%M:%S")
            d["formatted_time"] = dt.strftime("%b %d, %Y • %I:%M %p")
        except Exception:
            d["formatted_time"] = ts
    else:
        d["formatted_time"] = "Just now"

    # Color class for UI
    score = d.get("risk_score", 0)
    if score >= 60:
        d["color"] = "risk-high"
        d["badge_text"] = "High Risk"
    elif score >= 30:
        d["color"] = "risk-suspicious"
        d["badge_text"] = "Suspicious"
    else:
        d["color"] = "risk-safe"
        d["badge_text"] = "Safe / Low Risk"

    return d


def get_analysis_by_id(analysis_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves a single analysis by its primary key ID."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM analyses WHERE id = ?;", (analysis_id,))
        row = cursor.fetchone()
        if row:
            return _format_row(row)
    return None


def get_history(limit: int = 50, classification_filter: Optional[str] = None, search_query: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves filtered analysis history ordered by most recent."""
    init_db()
    query = "SELECT * FROM analyses WHERE 1=1"
    params: List[Any] = []

    if classification_filter and classification_filter != "all":
        # Handle variations like 'safe', 'suspicious', 'high'
        if classification_filter.lower() in ("safe", "low", "safe / low risk"):
            query += " AND classification LIKE '%Safe%'"
        elif classification_filter.lower() in ("suspicious", "medium"):
            query += " AND classification LIKE '%Suspicious%'"
        elif classification_filter.lower() in ("high", "high risk"):
            query += " AND classification LIKE '%High%'"

    if search_query and search_query.strip():
        query += " AND content LIKE ?"
        params.append(f"%{search_query.strip()}%")

    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [_format_row(r) for r in rows]


def get_dashboard_summary() -> Dict[str, Any]:
    """Returns quick card statistics for the main dashboard."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM analyses;")
        total = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM analyses WHERE classification LIKE '%Safe%';")
        safe_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM analyses WHERE classification LIKE '%Suspicious%';")
        suspicious_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM analyses WHERE classification LIKE '%High%';")
        high_risk_count = cursor.fetchone()[0]

        return {
            "total": total,
            "safe": safe_count,
            "suspicious": suspicious_count,
            "high_risk": high_risk_count
        }


def get_full_statistics() -> Dict[str, Any]:
    """Returns detailed statistics and aggregates for the Statistics page."""
    init_db()
    summary = get_dashboard_summary()
    
    with get_connection() as conn:
        cursor = conn.cursor()

        # Average risk score
        cursor.execute("SELECT AVG(risk_score) FROM analyses;")
        avg_score_row = cursor.fetchone()[0]
        avg_score = round(avg_score_row, 1) if avg_score_row is not None else 0.0

        # Distribution by input type
        cursor.execute("SELECT input_type, COUNT(*) FROM analyses GROUP BY input_type;")
        type_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # Recent 10 analyses for trends
        cursor.execute("SELECT id, risk_score, timestamp, classification FROM analyses ORDER BY id DESC LIMIT 10;")
        recent_trend = [dict(r) for r in cursor.fetchall()]
        recent_trend.reverse()  # chronological order

        return {
            "total": summary["total"],
            "safe": summary["safe"],
            "suspicious": summary["suspicious"],
            "high_risk": summary["high_risk"],
            "avg_risk_score": avg_score,
            "by_type": type_counts,
            "recent_trend": recent_trend,
            "has_data": summary["total"] > 0
        }


def clear_history() -> bool:
    """Deletes all records from the analyses table."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM analyses;")
        cursor.execute("DELETE FROM sqlite_sequence WHERE name='analyses';")
        conn.commit()
        cursor.execute("VACUUM;")
        return True
