"""Lightweight local monitoring dashboard for IPS LightGBM SQLite events."""
import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import sys
from urllib.parse import parse_qs, urlparse

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from ips_engine.event_store import LABELS
except ImportError:
    LABELS = {0: "Benign", 1: "DoS/DDoS", 2: "Brute Force-Web", 3: "SQL Injection"}

try:
    import psutil
    psutil.cpu_percent(interval=None)
except ImportError:
    psutil = None

CLASS_NAMES = [LABELS[i] for i in sorted(LABELS)]
ATTACK_LABELS = [label for class_id, label in sorted(LABELS.items()) if class_id != 0]
UI_PATH = Path(__file__).with_name("dashboard_ui.html")
STATIC_DIR = Path(__file__).with_name("static")
STATIC_MIME = {
    "style.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}


def get_cpu_usage_percent():
    """Return current system-wide CPU utilization percentage, or None if unavailable."""
    if psutil is None:
        return None
    try:
        return round(float(psutil.cpu_percent(interval=None)), 1)
    except Exception:
        return None


class DashboardDataService:
    """Read-only query service over the IPS monitoring SQLite database."""

    def __init__(self, database_path):
        self.database_path = Path(database_path)

    def _connect(self):
        if not self.database_path.exists():
            return None
        conn = sqlite3.connect(f"file:{self.database_path}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _build_filters(source_mode=None, run_id=None, label=None, only_attacks=False, ip_query=None):
        clauses = ["e.event_type = 'detection'"]
        params = []
        if source_mode in ("live", "offline_replay"):
            clauses.append("r.source_mode = ?")
            params.append(source_mode)
        if run_id:
            clauses.append("e.run_id = ?")
            params.append(run_id)
        if label and label in CLASS_NAMES:
            clauses.append("e.predicted_label = ?")
            params.append(label)
        if only_attacks:
            placeholders = ",".join("?" for _ in ATTACK_LABELS)
            clauses.append(f"e.predicted_label IN ({placeholders})")
            params.extend(ATTACK_LABELS)
        if ip_query:
            like = f"%{ip_query.strip()}%"
            clauses.append("(e.source_ip LIKE ? OR e.destination_ip LIKE ?)")
            params.extend([like, like])
        return " AND ".join(clauses), params

    def health(self):
        """Return database availability and latest recorded event metadata."""
        conn = self._connect()
        if conn is None:
            return {
                "database_exists": False,
                "database_path": str(self.database_path),
                "total_runs": 0,
                "total_detections": 0,
                "latest_timestamp": None,
            }
        try:
            total_runs = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            row = conn.execute(
                "SELECT COUNT(*) AS cnt, MAX(timestamp) AS latest "
                "FROM events WHERE event_type = 'detection'"
            ).fetchone()
            return {
                "database_exists": True,
                "database_path": str(self.database_path),
                "total_runs": total_runs,
                "total_detections": row["cnt"],
                "latest_timestamp": row["latest"],
            }
        finally:
            conn.close()

    def overview(self, source_mode=None, run_id=None):
        """Return per-class counts, run list, latency stats, and per-minute timeline."""
        counts = {name: 0 for name in CLASS_NAMES}
        conn = self._connect()
        if conn is None:
            return {
                "database_exists": False,
                "database_path": str(self.database_path),
                "total_detections": 0,
                "attack_count": 0,
                "anomaly_score_pct": None,
                "avg_inference_latency_ms": None,
                "cpu_usage_percent": get_cpu_usage_percent(),
                "class_counts": counts,
                "runs": [],
                "timeline": [],
            }
        try:
            runs = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT r.run_id, COALESCE(r.source_mode, 'unknown') AS source_mode,
                           r.model_sha256,
                           COUNT(CASE WHEN e.event_type='detection' THEN 1 END) AS detections,
                           SUM(CASE WHEN e.event_type='detection' AND e.predicted_class != 0 THEN 1 ELSE 0 END) AS attacks,
                           MIN(e.timestamp) AS started_at,
                           MAX(e.timestamp) AS last_event_at
                    FROM runs r
                    LEFT JOIN events e ON e.run_id = r.run_id
                    GROUP BY r.run_id, r.source_mode, r.model_sha256
                    ORDER BY MAX(e.timestamp) DESC
                    """
                )
            ]

            where_sql, params = self._build_filters(source_mode=source_mode, run_id=run_id)
            for row in conn.execute(
                f"""
                SELECT e.predicted_label, COUNT(*) AS cnt
                FROM events e
                JOIN runs r ON r.run_id = e.run_id
                WHERE {where_sql}
                GROUP BY e.predicted_label
                """,
                params,
            ):
                if row["predicted_label"] in counts:
                    counts[row["predicted_label"]] = row["cnt"]

            avg_row = conn.execute(
                f"""
                SELECT AVG(e.inference_latency_ms) AS avg_lat
                FROM events e
                JOIN runs r ON r.run_id = e.run_id
                WHERE {where_sql}
                """,
                params,
            ).fetchone()

            prob_rows = conn.execute(
                f"""
                SELECT e.probabilities_json
                FROM events e
                JOIN runs r ON r.run_id = e.run_id
                WHERE {where_sql} AND e.probabilities_json IS NOT NULL
                """,
                params,
            ).fetchall()
            anomaly_scores = []
            for prow in prob_rows:
                probs = json.loads(prow["probabilities_json"])
                benign_p = float(probs.get("Benign", 1.0))
                anomaly_scores.append(max(0.0, min(1.0, 1.0 - benign_p)) * 100.0)
            anomaly_score_pct = round(sum(anomaly_scores) / len(anomaly_scores), 2) if anomaly_scores else None

            timeline = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT substr(e.timestamp, 1, 16) AS bucket_utc,
                           COUNT(*) AS total,
                           SUM(CASE WHEN e.predicted_class != 0 THEN 1 ELSE 0 END) AS attacks,
                           SUM(CASE WHEN e.predicted_class = 0 THEN 1 ELSE 0 END) AS benign
                    FROM events e
                    JOIN runs r ON r.run_id = e.run_id
                    WHERE {where_sql}
                    GROUP BY bucket_utc
                    ORDER BY bucket_utc ASC
                    LIMIT 60
                    """,
                    params,
                )
            ]

            total_detections = sum(counts.values())
            attack_count = sum(counts[name] for name in ATTACK_LABELS)
            avg_lat = round(avg_row["avg_lat"], 3) if avg_row and avg_row["avg_lat"] is not None else None
            return {
                "database_exists": True,
                "database_path": str(self.database_path),
                "total_detections": total_detections,
                "attack_count": attack_count,
                "anomaly_score_pct": anomaly_score_pct,
                "avg_inference_latency_ms": avg_lat,
                "cpu_usage_percent": get_cpu_usage_percent(),
                "class_counts": counts,
                "runs": runs,
                "timeline": timeline,
            }
        finally:
            conn.close()

    def events(self, source_mode=None, run_id=None, label=None, only_attacks=False, ip_query=None, limit=100):
        """Return recent detection events ordered newest first."""
        conn = self._connect()
        if conn is None:
            return []
        safe_limit = max(1, min(int(limit), 500))
        where_sql, params = self._build_filters(
            source_mode=source_mode,
            run_id=run_id,
            label=label,
            only_attacks=only_attacks,
            ip_query=ip_query,
        )
        try:
            rows = conn.execute(
                f"""
                SELECT e.event_id, e.run_id, e.timestamp, e.recorded_action,
                       e.source_ip, e.source_port, e.destination_ip, e.destination_port,
                       e.predicted_class, e.predicted_label, e.confidence,
                       e.probabilities_json, e.packets, e.flow_duration_us,
                       e.inference_latency_ms, e.decision_elapsed_ms,
                       e.completion_reason, e.partial,
                       COALESCE(r.source_mode, 'unknown') AS source_mode,
                       r.model_sha256
                FROM events e
                JOIN runs r ON r.run_id = e.run_id
                WHERE {where_sql}
                ORDER BY e.timestamp DESC
                LIMIT ?
                """,
                (*params, safe_limit),
            )
            results = []
            for row in rows:
                item = dict(row)
                raw_probs = item.pop("probabilities_json", None)
                item["probabilities"] = json.loads(raw_probs) if raw_probs else {}
                results.append(item)
            return results
        finally:
            conn.close()

    def analytics(self, source_mode=None, run_id=None):
        """Return attack-focused aggregations: top source IPs and per-class stats."""
        conn = self._connect()
        if conn is None:
            return {
                "database_exists": False,
                "top_attack_ips": [],
                "top_all_ips": [],
                "class_breakdown": [],
            }
        try:
            where_sql, params = self._build_filters(source_mode=source_mode, run_id=run_id)
            atk_placeholders = ",".join("?" for _ in ATTACK_LABELS)
            top_attack_ips = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT e.source_ip,
                           COUNT(*) AS total_flows,
                           AVG(e.confidence) AS avg_confidence,
                           MAX(e.timestamp) AS last_seen,
                           GROUP_CONCAT(DISTINCT e.predicted_label) AS labels
                    FROM events e
                    JOIN runs r ON r.run_id = e.run_id
                    WHERE {where_sql} AND e.predicted_label IN ({atk_placeholders})
                    GROUP BY e.source_ip
                    ORDER BY total_flows DESC, last_seen DESC
                    LIMIT 10
                    """,
                    (*params, *ATTACK_LABELS),
                )
            ]

            top_all_ips = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT e.source_ip,
                           COUNT(*) AS total_flows,
                           SUM(CASE WHEN e.predicted_class != 0 THEN 1 ELSE 0 END) AS attack_flows,
                           MAX(e.timestamp) AS last_seen
                    FROM events e
                    JOIN runs r ON r.run_id = e.run_id
                    WHERE {where_sql}
                    GROUP BY e.source_ip
                    ORDER BY total_flows DESC
                    LIMIT 10
                    """,
                    params,
                )
            ]

            class_breakdown = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT e.predicted_label AS label,
                           COUNT(*) AS flows,
                           AVG(e.confidence) AS avg_confidence,
                           AVG(e.packets) AS avg_packets,
                           AVG(e.flow_duration_us) AS avg_duration_us
                    FROM events e
                    JOIN runs r ON r.run_id = e.run_id
                    WHERE {where_sql}
                    GROUP BY e.predicted_label
                    ORDER BY flows DESC
                    """,
                    params,
                )
            ]

            return {
                "database_exists": True,
                "top_attack_ips": top_attack_ips,
                "top_all_ips": top_all_ips,
                "class_breakdown": class_breakdown,
            }
        finally:
            conn.close()


def make_handler(service: DashboardDataService):
    """Create an HTTP request handler bound to a DashboardDataService instance."""

    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_bytes(self, body, content_type, status=HTTPStatus.OK):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, payload, status=HTTPStatus.OK):
            self._send_bytes(json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8", status=status)

        def _send_html(self, html_text, status=HTTPStatus.OK):
            self._send_bytes(html_text.encode("utf-8"), "text/html; charset=utf-8", status=status)

        def do_GET(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            first = lambda key: qs.get(key, [None])[0]

            if parsed.path == "/":
                if not UI_PATH.exists():
                    self._send_json({"error": "dashboard_ui_missing"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
                    return
                self._send_html(UI_PATH.read_text(encoding="utf-8"))
                return

            if parsed.path.startswith("/static/"):
                filename = parsed.path[len("/static/"):]
                mime = STATIC_MIME.get(filename)
                target = STATIC_DIR / filename if mime else None
                if not mime or target is None or not target.exists():
                    self._send_json({"error": "not_found"}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_bytes(target.read_bytes(), mime)
                return

            if parsed.path == "/api/health":
                self._send_json(service.health())
                return

            if parsed.path == "/api/overview":
                self._send_json(
                    service.overview(
                        source_mode=first("source_mode"),
                        run_id=first("run_id"),
                    )
                )
                return

            if parsed.path == "/api/analytics":
                self._send_json(
                    service.analytics(
                        source_mode=first("source_mode"),
                        run_id=first("run_id"),
                    )
                )
                return

            if parsed.path == "/api/events":
                only_attacks = first("only_attacks") in ("1", "true", "yes")
                limit_raw = first("limit") or "100"
                try:
                    limit = int(limit_raw)
                except ValueError:
                    limit = 100
                items = service.events(
                    source_mode=first("source_mode"),
                    run_id=first("run_id"),
                    label=first("label"),
                    only_attacks=only_attacks,
                    ip_query=first("ip"),
                    limit=limit,
                )
                self._send_json({"events": items, "count": len(items)})
                return

            self._send_json({"error": "not_found"}, status=HTTPStatus.NOT_FOUND)

    return DashboardHandler


def create_server(database_path, host="127.0.0.1", port=8050):
    """Instantiate a ThreadingHTTPServer for the monitoring dashboard."""
    service = DashboardDataService(database_path)
    return ThreadingHTTPServer((host, port), make_handler(service))


def main():
    parser = argparse.ArgumentParser(description="Run IPS LightGBM SQLite monitoring dashboard")
    parser.add_argument("--database", default="data/ips-monitoring.sqlite3", help="Path to ips-monitoring.sqlite3")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (use 0.0.0.0 for LAN/VM access)")
    parser.add_argument("--port", type=int, default=8050, help="HTTP port for dashboard")
    args = parser.parse_args()

    server = create_server(args.database, host=args.host, port=args.port)
    print(f"IPS LightGBM Monitor running at http://{args.host}:{args.port} (database: {args.database})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
