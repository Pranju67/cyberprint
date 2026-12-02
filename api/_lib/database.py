import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any


def resolve_db_path() -> str:
    if os.getenv("VERCEL") or os.getenv("VERCEL_ENV") or os.getenv("AWS_LAMBDA_FUNCTION_NAME"):
        return "/tmp/cyberint.db"
    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    data_dir = os.path.join(base_dir, "data")
    try:
        os.makedirs(data_dir, exist_ok=True)
        test_file = os.path.join(data_dir, ".write_test")
        with open(test_file, "w", encoding="utf-8") as fh:
            fh.write("")
        os.remove(test_file)
        return os.path.join(data_dir, "cyberint.db")
    except OSError:
        return "/tmp/cyberint.db"


DB_PATH = resolve_db_path()


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_connection()
    try:
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(investigations)").fetchall()
        }
        # Migrate cleanly if legacy risk_level schema exists without cyberint_summary
        if cols and "cyberint_summary" not in cols:
            conn.execute("DROP TABLE IF EXISTS investigations")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                ip_version TEXT,
                country TEXT,
                continent TEXT,
                as_label TEXT,
                network TEXT,
                owner TEXT,
                detection_ratio TEXT,
                detection_percent REAL,
                total_scans INTEGER NOT NULL DEFAULT 0,
                malicious INTEGER NOT NULL DEFAULT 0,
                suspicious INTEGER NOT NULL DEFAULT 0,
                harmless INTEGER NOT NULL DEFAULT 0,
                undetected INTEGER NOT NULL DEFAULT 0,
                community_reputation INTEGER NOT NULL DEFAULT 0,
                total_harmless_votes INTEGER NOT NULL DEFAULT 0,
                total_malicious_votes INTEGER NOT NULL DEFAULT 0,
                cyberint_summary TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_inv_created_at ON investigations(created_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_inv_summary ON investigations(cyberint_summary)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_inv_ip ON investigations(ip)"
        )
        conn.commit()
    finally:
        conn.close()


def save_investigation(result: dict[str, Any]) -> int:
    init_db()
    created_at = result.get("investigated_at") or datetime.now(timezone.utc).isoformat()
    raw_json = json.dumps(result, ensure_ascii=False)

    conn = get_connection()
    try:
        cursor = conn.execute(
            """
            INSERT INTO investigations (
                ip, ip_version, country, continent, as_label, network, owner,
                detection_ratio, detection_percent, total_scans,
                malicious, suspicious, harmless, undetected,
                community_reputation, total_harmless_votes, total_malicious_votes,
                cyberint_summary, raw_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.get("ip", ""),
                result.get("ip_version"),
                result.get("country") or "Unknown",
                result.get("continent") or "Unknown",
                result.get("as_label") or "Unknown",
                result.get("network") or "Unknown",
                result.get("owner") or "Unknown",
                result.get("detection_ratio") or "0/0 (0.00%)",
                float(result.get("detection_percent") or 0.0),
                int(result.get("total_scans") or 0),
                int(result.get("malicious") or 0),
                int(result.get("suspicious") or 0),
                int(result.get("harmless") or 0),
                int(result.get("undetected") or 0),
                int(result.get("community_reputation") or 0),
                int(result.get("total_harmless_votes") or 0),
                int(result.get("total_malicious_votes") or 0),
                result.get("cyberint_summary", "UNKNOWN"),
                raw_json,
                created_at,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid or 0)
    finally:
        conn.close()


def _row_to_item(row: sqlite3.Row) -> dict[str, Any]:
    try:
        payload = json.loads(row["raw_json"])
    except (ValueError, TypeError):
        payload = {}
    payload["id"] = row["id"]
    payload["created_at"] = row["created_at"]
    return payload


def list_history(
    query: str = "",
    category: str = "ALL",
    sort_order: str = "desc",
    limit: int = 500,
) -> list[dict[str, Any]]:
    init_db()
    safe_limit = max(1, min(int(limit), 1000))
    sql = "SELECT id, raw_json, created_at FROM investigations WHERE 1=1"
    params: list[Any] = []

    cleaned_query = query.strip()
    if cleaned_query:
        like_pattern = f"%{cleaned_query}%"
        sql += " AND (ip LIKE ? OR as_label LIKE ? OR country LIKE ?)"
        params.extend([like_pattern, like_pattern, like_pattern])

    cleaned_cat = category.strip().upper()
    if cleaned_cat and cleaned_cat != "ALL":
        sql += " AND UPPER(cyberint_summary) = ?"
        params.append(cleaned_cat)

    direction = "ASC" if sort_order.lower() == "asc" else "DESC"
    sql += f" ORDER BY created_at {direction}, id {direction} LIMIT ?"
    params.append(safe_limit)

    conn = get_connection()
    try:
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_item(row) for row in rows]
    finally:
        conn.close()


def get_history_item(item_id: int) -> dict[str, Any] | None:
    init_db()
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, raw_json, created_at FROM investigations WHERE id = ?",
            (item_id,),
        ).fetchone()
        return _row_to_item(row) if row else None
    finally:
        conn.close()


def delete_history_item(item_id: int) -> bool:
    init_db()
    conn = get_connection()
    try:
        cursor = conn.execute("DELETE FROM investigations WHERE id = ?", (item_id,))
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def clear_history() -> int:
    init_db()
    conn = get_connection()
    try:
        cursor = conn.execute("DELETE FROM investigations")
        conn.commit()
        return int(cursor.rowcount)
    finally:
        conn.close()


def get_dashboard_summary() -> dict[str, Any]:
    init_db()
    conn = get_connection()
    try:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_ips,
                COALESCE(SUM(malicious), 0) AS total_malicious,
                COALESCE(SUM(suspicious), 0) AS total_suspicious,
                COALESCE(SUM(harmless), 0) AS total_harmless,
                COALESCE(SUM(undetected), 0) AS total_undetected
            FROM investigations
            """
        ).fetchone()

        total_ips = int(agg["total_ips"]) if agg else 0
        total_malicious = int(agg["total_malicious"]) if agg else 0
        total_suspicious = int(agg["total_suspicious"]) if agg else 0
        total_harmless = int(agg["total_harmless"]) if agg else 0
        total_undetected = int(agg["total_undetected"]) if agg else 0

        cat_rows = conn.execute(
            """
            SELECT UPPER(cyberint_summary) AS category, COUNT(*) AS cnt
            FROM investigations
            GROUP BY UPPER(cyberint_summary)
            """
        ).fetchall()
        category_counts = {
            "MALICIOUS": 0,
            "SUSPICIOUS": 0,
            "HARMLESS": 0,
            "UNDETECTED": 0,
            "UNKNOWN": 0,
        }
        for row in cat_rows:
            cat = row["category"] or "UNKNOWN"
            category_counts[cat] = category_counts.get(cat, 0) + int(row["cnt"])

        recent_rows = conn.execute(
            "SELECT id, raw_json, created_at FROM investigations ORDER BY id DESC LIMIT 8"
        ).fetchall()
        recent = [_row_to_item(r) for r in recent_rows]

        freq_rows = conn.execute(
            """
            SELECT
                ip,
                COUNT(*) AS investigation_count,
                MAX(created_at) AS last_investigated,
                (
                    SELECT cyberint_summary
                    FROM investigations AS sub
                    WHERE sub.ip = investigations.ip
                    ORDER BY sub.id DESC
                    LIMIT 1
                ) AS latest_summary
            FROM investigations
            GROUP BY ip
            ORDER BY investigation_count DESC, last_investigated DESC
            LIMIT 8
            """
        ).fetchall()
        most_frequent = [
            {
                "ip": r["ip"],
                "count": int(r["investigation_count"]),
                "last_investigated": r["last_investigated"],
                "latest_summary": r["latest_summary"] or "UNKNOWN",
            }
            for r in freq_rows
        ]

        return {
            "total_ips": total_ips,
            "totals": {
                "malicious": total_malicious,
                "suspicious": total_suspicious,
                "harmless": total_harmless,
                "undetected": total_undetected,
            },
            "category_counts": category_counts,
            "recent_investigations": recent,
            "most_frequent_ips": most_frequent,
        }
    finally:
        conn.close()
