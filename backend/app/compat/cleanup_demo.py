"""
Narrowly scoped, reversible cleanup utility for previously seeded demo records.
Identifies only the exact synthetic seed records from app.compat.seed_demo, exports a
JSON backup before deleting, and supports --restore <backup_path> to revert cleanly.

Usage (from backend/):
  python -m app.compat.cleanup_demo --apply
  python -m app.compat.cleanup_demo --restore demo_cleanup_backup_XXXX.json
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

from app.compat.database_adapter import MetadataSessionLocal, init_metadata_db
from app.defense.models import BlockedIP
from app.security_events.models import Alert, SecurityEvent

SEEDED_EVENT_MARKERS = {
    ("185.220.101.5", "tor_exit_node_probe", "production_crm"),
    ("194.26.29.112", "darkweb_crawler_44", "production_crm"),
    ("45.154.255.89", "recon_script_v2", "production_crm"),
    ("103.145.12.33", "sqli_scanner", "production_crm"),
    ("172.16.88.4", "internal_pivot_actor", "production_crm"),
    ("89.248.165.71", "apt_shadow_infiltrator", "production_crm"),
    ("198.51.100.14", "catalog_explorer", "production_crm"),
    ("141.98.11.42", "shadow_exfiltrator", "production_crm"),
}

SEEDED_BLOCKED_IP = (
    "185.220.101.5",
    "Automated containment: Honeypot admin credentials dump",
)


def cleanup_seeded_demo_records(*, apply: bool = False, backup_path: str | None = None) -> dict:
    init_metadata_db()
    db = MetadataSessionLocal()
    try:
        candidates = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.database_name == "production_crm")
            .all()
        )
        matched_events = [
            e for e in candidates
            if (e.source_ip, e.username, e.database_name) in SEEDED_EVENT_MARKERS
        ]
        matched_event_ids = [e.id for e in matched_events]

        matched_alerts = (
            db.query(Alert).filter(Alert.event_id.in_(matched_event_ids)).all()
            if matched_event_ids
            else []
        )
        matched_blocks = (
            db.query(BlockedIP)
            .filter(
                BlockedIP.ip_address == SEEDED_BLOCKED_IP[0],
                BlockedIP.reason == SEEDED_BLOCKED_IP[1],
            )
            .all()
        )

        summary = {
            "matched_events": len(matched_events),
            "matched_alerts": len(matched_alerts),
            "matched_blocked_ips": len(matched_blocks),
            "applied": apply,
            "backup_file": None,
        }

        if not apply:
            return summary

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_path = Path(backup_path or f"demo_cleanup_backup_{timestamp}.json")
        payload = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "events": [e.to_dict() for e in matched_events],
            "alerts": [
                {
                    "id": a.id,
                    "tenant_id": a.tenant_id,
                    "event_id": a.event_id,
                    "severity": a.severity,
                    "status": a.status,
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                }
                for a in matched_alerts
            ],
            "blocked_ips": [b.to_dict() for b in matched_blocks],
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

        for alert in matched_alerts:
            db.delete(alert)
        for event in matched_events:
            db.delete(event)
        for block in matched_blocks:
            db.delete(block)
        db.commit()

        summary["backup_file"] = str(out_path)
        return summary
    finally:
        db.close()


def restore_seeded_demo_records(backup_file: str) -> dict:
    init_metadata_db()
    data = json.loads(Path(backup_file).read_text(encoding="utf-8"))
    db = MetadataSessionLocal()
    try:
        restored_events = 0
        for item in data.get("events", []):
            if not db.query(SecurityEvent).filter(SecurityEvent.id == item["id"]).first():
                db.add(
                    SecurityEvent(
                        id=item["id"],
                        tenant_id=item.get("tenant_id", 1),
                        target_id=item.get("target_id", 1),
                        engine=item["engine"],
                        database_name=item["database_name"],
                        username=item["username"],
                        source_ip=item["source_ip"],
                        query=item["query"],
                        schema_name=item.get("schema_name"),
                        table_name=item.get("table_name"),
                        event_type=item["event_type"],
                        severity=item["severity"],
                        detection_reason=item["detection_reason"],
                        status=item["status"],
                        timestamp=datetime.fromisoformat(item["timestamp"]),
                    )
                )
                restored_events += 1

        restored_alerts = 0
        for item in data.get("alerts", []):
            if not db.query(Alert).filter(Alert.id == item["id"]).first():
                db.add(
                    Alert(
                        id=item["id"],
                        tenant_id=item.get("tenant_id", 1),
                        event_id=item["event_id"],
                        severity=item["severity"],
                        status=item["status"],
                        created_at=datetime.fromisoformat(item["created_at"]),
                    )
                )
                restored_alerts += 1

        restored_blocks = 0
        for item in data.get("blocked_ips", []):
            if not db.query(BlockedIP).filter(
                BlockedIP.tenant_id == item.get("tenant_id", 1),
                BlockedIP.ip_address == item["ip_address"],
            ).first():
                db.add(
                    BlockedIP(
                        tenant_id=item.get("tenant_id", 1),
                        ip_address=item["ip_address"],
                        reason=item["reason"],
                        severity=item.get("severity", "CRITICAL"),
                        query_snippet=item.get("query_snippet"),
                        is_active=item.get("is_active", True),
                        blocked_at=datetime.fromisoformat(item["blocked_at"]),
                    )
                )
                restored_blocks += 1

        db.commit()
        return {
            "restored_events": restored_events,
            "restored_alerts": restored_alerts,
            "restored_blocks": restored_blocks,
        }
    finally:
        db.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Clean up or restore previously seeded demo records.")
    parser.add_argument("--apply", action="store_true", help="Delete matched demo records after writing backup")
    parser.add_argument("--backup-path", help="Custom backup JSON file path")
    parser.add_argument("--restore", help="Restore previously backed up demo records from JSON file")
    args = parser.parse_args(argv)

    if args.restore:
        print(json.dumps(restore_seeded_demo_records(args.restore), indent=2))
        return 0

    print(json.dumps(cleanup_seeded_demo_records(apply=args.apply, backup_path=args.backup_path), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
