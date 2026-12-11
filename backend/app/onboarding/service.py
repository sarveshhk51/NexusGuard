"""
Website onboarding, single-active-key issuance/rotation, two-step atomic deletion,
metadata-only schema snapshots, rate limiting, and audit logging.
"""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse
from sqlalchemy.orm import Session

from app.incidents.service import IncidentService
from app.onboarding.health import compute_connection_status, compute_site_health
from app.onboarding.models import (
    IngestionApiKey,
    MonitoredSite,
    SecurityAuditLog,
    SiteSchemaSnapshot,
)
from app.onboarding.verification import (
    ensure_safe_outbound_url,
    validate_and_normalize_site_url,
    verify_domain_challenge,
)
from app.security_events.models import Alert, EventStatusEnum, SecurityEvent, SeverityEnum

SUPPORTED_RUNTIMES = {
    "nodejs-express": "Node.js / Express",
    "python-fastapi": "Python / FastAPI",
    "nextjs": "Next.js App Router (Server)",
}


def _utc_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()

INGEST_RATE_LIMIT_PER_MIN = int(os.getenv("INGEST_RATE_LIMIT_PER_MIN", "120"))


class SlidingWindowRateLimiter:
    def __init__(self, limit: int = INGEST_RATE_LIMIT_PER_MIN, window_seconds: int = 60):
        self.limit = limit
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, bucket_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets[bucket_key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


ingest_rate_limiter = SlidingWindowRateLimiter()


def generate_ingestion_key() -> Tuple[str, str, str]:
    """
    Generate a 256-bit CSPRNG API key, its non-secret display prefix, and SHA-256 hash.
    Returns (plaintext_key, key_prefix, key_hash).
    """
    raw_secret = secrets.token_urlsafe(32)
    plaintext = f"ng_live_{raw_secret}"
    prefix = plaintext[:16]
    digest = hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
    return plaintext, prefix, digest


def hash_ingestion_key(plaintext_key: str) -> str:
    return hashlib.sha256((plaintext_key or "").encode("utf-8")).hexdigest()


def canonical_hmac_path(raw_path: str) -> str:
    """Canonicalize request path cleanly across root and Vercel/demo prefixes."""
    path = urlparse(raw_path or "/").path or "/"
    for prefix in ("/demo", "/employee", "/api/index"):
        if path == prefix:
            path = "/"
            break
        if path.startswith(prefix + "/"):
            path = path[len(prefix):]
            break
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return path


def sign_authorized_test_request(
    *,
    key_hash: str,
    timestamp: str,
    nonce: str,
    domain: str,
    method: str = "GET",
    path: str = "/",
    body: bytes = b"",
) -> str:
    """Sign server-to-server authorized requests using canonical HMAC-SHA256 v2."""
    norm_domain = (domain or "").strip().lower()
    norm_method = (method or "GET").strip().upper()
    norm_path = canonical_hmac_path(path)
    body_digest = hashlib.sha256(body or b"").hexdigest()
    message = (
        f"{timestamp}.{nonce}.{norm_domain}.{norm_method}.{norm_path}.{body_digest}"
    ).encode("utf-8")
    return hmac.new(key_hash.encode("utf-8"), message, hashlib.sha256).hexdigest()


def build_signed_request(
    *,
    key_hash: str,
    domain: str,
    method: str,
    url_or_path: str,
    payload: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, str], bytes]:
    """Return canonical v2 HMAC headers and deterministic JSON bytes for httpx."""
    ts = str(int(datetime.now(timezone.utc).timestamp()))
    nonce = secrets.token_urlsafe(16)
    body_bytes = (
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if payload is not None
        else b""
    )
    sig = sign_authorized_test_request(
        key_hash=key_hash,
        timestamp=ts,
        nonce=nonce,
        domain=domain,
        method=method,
        path=url_or_path,
        body=body_bytes,
    )
    headers = {
        "Content-Type": "application/json",
        "X-NexusGuard-Test-Timestamp": ts,
        "X-NexusGuard-Test-Nonce": nonce,
        "X-NexusGuard-Test-Signature": sig,
        "X-NexusGuard-Test-Sig-Version": "v2",
        "X-NexusGuard-Site-Domain": domain,
    }
    return headers, body_bytes


class OnboardingService:
    def __init__(self, db: Session):
        self.db = db

    def record_audit(
        self,
        *,
        tenant_id: int,
        user_id: Optional[int],
        site_id: Optional[int],
        action: str,
        detail: str,
    ) -> None:
        self.db.add(
            SecurityAuditLog(
                tenant_id=tenant_id,
                user_id=user_id,
                site_id=site_id,
                action=action,
                detail=detail,
            )
        )

    def list_sites(self, tenant_id: int) -> list[dict]:
        sites = (
            self.db.query(MonitoredSite)
            .filter(MonitoredSite.tenant_id == tenant_id)
            .order_by(MonitoredSite.created_at.desc())
            .all()
        )
        return [self.serialize_site(site) for site in sites]

    def get_site(self, site_id: int, tenant_id: int) -> Optional[MonitoredSite]:
        return (
            self.db.query(MonitoredSite)
            .filter(MonitoredSite.id == site_id, MonitoredSite.tenant_id == tenant_id)
            .first()
        )

    def get_active_key_for_user(self, user_id: int) -> Optional[IngestionApiKey]:
        return (
            self.db.query(IngestionApiKey)
            .filter(
                IngestionApiKey.user_id == user_id,
                IngestionApiKey.is_active == True,
                IngestionApiKey.revoked_at.is_(None),
            )
            .first()
        )

    def get_active_key_for_site(self, site_id: int, tenant_id: int) -> Optional[IngestionApiKey]:
        return (
            self.db.query(IngestionApiKey)
            .filter(
                IngestionApiKey.site_id == site_id,
                IngestionApiKey.tenant_id == tenant_id,
                IngestionApiKey.is_active == True,
                IngestionApiKey.revoked_at.is_(None),
            )
            .first()
        )

    def serialize_site(self, site: MonitoredSite) -> dict:
        computed_health = compute_site_health(site, self.db)
        if computed_health != site.health_status:
            site.health_status = computed_health
            self.db.commit()
            self.db.refresh(site)

        active_key = self.get_active_key_for_site(site.id, site.tenant_id)
        inc_svc = IncidentService(self.db)
        active_inc = inc_svc.get_active_incident(site.tenant_id, site.id)
        return {
            "id": site.id,
            "tenant_id": site.tenant_id,
            "name": site.name,
            "description": site.description,
            "url": site.url,
            "domain": site.domain,
            "runtime": site.runtime,
            "runtime_label": SUPPORTED_RUNTIMES.get(site.runtime, site.runtime),
            "verification_method": site.verification_method,
            "verification_token": site.verification_token if not site.domain_verified else None,
            "verification_token_expires_at": (
                _utc_iso(site.verification_token_expires_at) if not site.domain_verified else None
            ),
            "verification_record": (
                f"_nexusguard-challenge.{site.domain}"
                if site.verification_method == "dns_txt"
                else f"{site.url}/.well-known/nexusguard-verification.txt"
            ),
            "verification_value": f"nexusguard-verify={site.verification_token}"
            if not site.domain_verified
            else None,
            "domain_verified": site.domain_verified,
            "domain_verified_at": _utc_iso(site.domain_verified_at),
            "last_verification_error": site.last_verification_error,
            "onboarding_state": site.onboarding_state,
            "health_status": computed_health,
            "connection_status": compute_connection_status(site),
            "deployment_confirmed": site.deployment_confirmed,
            "incident_confirmed": site.incident_confirmed,
            "incident_note": site.incident_note,
            "active_incident": inc_svc.serialize_incident(active_inc),
            "last_heartbeat_at": _utc_iso(site.last_heartbeat_at),
            "last_event_at": _utc_iso(site.last_event_at),
            "last_error": site.last_error,
            "heartbeat_interval_seconds": site.heartbeat_interval_seconds,
            "schema_scan_authorized": bool(site.schema_scan_authorized),
            "schema_scan_authorized_at": _utc_iso(site.schema_scan_authorized_at),
            "schema_scan_interval_seconds": site.schema_scan_interval_seconds,
            "last_schema_scan_at": _utc_iso(site.last_schema_scan_at),
            "last_schema_fingerprint": site.last_schema_fingerprint,
            "last_schema_error": site.last_schema_error,
            "is_authorized_demo_lab": bool(site.is_authorized_demo_lab),
            "demo_test_base_url": site.demo_test_base_url,
            "active_key": (
                {
                    "id": active_key.id,
                    "key_prefix": active_key.key_prefix,
                    "created_at": _utc_iso(active_key.created_at),
                    "last_used_at": _utc_iso(active_key.last_used_at),
                }
                if active_key
                else None
            ),
            "created_at": _utc_iso(site.created_at),
        }

    def create_site(
        self,
        *,
        tenant_id: int,
        user_id: int,
        name: str,
        url: str,
        runtime: str,
        verification_method: str = "well_known",
        description: Optional[str] = None,
    ) -> MonitoredSite:
        if runtime not in SUPPORTED_RUNTIMES:
            raise ValueError("Unsupported integration runtime selected.")
        if verification_method not in ("well_known", "dns_txt"):
            raise ValueError("Verification method must be 'well_known' or 'dns_txt'.")

        normalized_url, domain, is_local = validate_and_normalize_site_url(url)
        clean_name = (name or "").strip() or domain
        clean_desc = (description or "").strip() or None

        existing = (
            self.db.query(MonitoredSite)
            .filter(MonitoredSite.tenant_id == tenant_id, MonitoredSite.domain == domain)
            .first()
        )
        if existing:
            raise ValueError(f"Domain '{domain}' is already registered in this workspace.")

        now = datetime.now(timezone.utc)
        site = MonitoredSite(
            tenant_id=tenant_id,
            created_by_user_id=user_id,
            name=clean_name,
            description=clean_desc,
            url=normalized_url,
            domain=domain,
            runtime=runtime,
            verification_method=verification_method,
            verification_token=secrets.token_urlsafe(24),
            verification_token_expires_at=None if is_local else now + timedelta(hours=24),
            domain_verified=is_local,
            domain_verified_at=now if is_local else None,
            onboarding_state="not_configured",
            health_status="Not connected",
            is_authorized_demo_lab=is_local,
            demo_test_base_url=normalized_url if is_local else None,
        )
        self.db.add(site)
        self.db.flush()

        self.record_audit(
            tenant_id=tenant_id,
            user_id=user_id,
            site_id=site.id,
            action="SITE_REGISTERED",
            detail=f"Registered domain={domain} runtime={runtime} method={verification_method}",
        )
        self.db.commit()
        self.db.refresh(site)
        return site

    def verify_site_domain(
        self,
        site: MonitoredSite,
        *,
        user_id: int,
        verifier_fn: Callable[[MonitoredSite], Tuple[bool, str]] = verify_domain_challenge,
    ) -> Tuple[bool, str]:
        now = datetime.now(timezone.utc)
        expires_at = site.verification_token_expires_at
        if expires_at is not None:
            exp_utc = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)
            if exp_utc < now:
                msg = "Verification token has expired. Regenerate a fresh verification token and update your target."
                site.last_verification_error = msg
                self.db.commit()
                self.db.refresh(site)
                return False, msg

        ok, message = verifier_fn(site)
        if ok:
            site.domain_verified = True
            site.domain_verified_at = now
            site.last_verification_error = None
            self.record_audit(
                tenant_id=site.tenant_id,
                user_id=user_id,
                site_id=site.id,
                action="DOMAIN_VERIFIED",
                detail=f"Verified domain={site.domain} via {site.verification_method}",
            )
        else:
            site.last_verification_error = message[:512]
        self.db.commit()
        self.db.refresh(site)
        return ok, message

    def regenerate_verification_token(self, site: MonitoredSite, *, user_id: int) -> MonitoredSite:
        now = datetime.now(timezone.utc)
        site.verification_token = secrets.token_urlsafe(24)
        site.verification_token_expires_at = now + timedelta(hours=24)
        site.domain_verified = False
        site.domain_verified_at = None
        site.last_verification_error = None
        self.record_audit(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            action="VERIFICATION_TOKEN_ROTATED",
            detail=f"Generated fresh verification token for domain={site.domain}",
        )
        self.db.commit()
        self.db.refresh(site)
        return site

    def issue_api_key(self, site: MonitoredSite, *, user_id: int) -> Tuple[IngestionApiKey, str]:
        existing_active = self.get_active_key_for_user(user_id)
        if existing_active:
            raise FileExistsError(
                "An active API key already exists for your account. Rotate the existing key to replace it."
            )

        plaintext, prefix, digest = generate_ingestion_key()
        key_rec = IngestionApiKey(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            key_prefix=prefix,
            key_hash=digest,
            is_active=True,
        )
        self.db.add(key_rec)
        if site.onboarding_state == "not_configured":
            site.onboarding_state = "key_created"

        self.record_audit(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            action="API_KEY_CREATED",
            detail=f"Issued API key prefix={prefix} for site={site.domain}",
        )
        self.db.commit()
        self.db.refresh(key_rec)
        self.db.refresh(site)
        return key_rec, plaintext

    def rotate_api_key(self, site: MonitoredSite, *, user_id: int) -> Tuple[IngestionApiKey, str]:
        now = datetime.now(timezone.utc)
        active_keys = (
            self.db.query(IngestionApiKey)
            .filter(
                IngestionApiKey.user_id == user_id,
                IngestionApiKey.is_active == True,
            )
            .all()
        )
        old_prefixes = [k.key_prefix for k in active_keys]
        for k in active_keys:
            k.is_active = False
            k.revoked_at = now
            k.revoked_reason = "rotated"
        self.db.flush()

        plaintext, prefix, digest = generate_ingestion_key()
        key_rec = IngestionApiKey(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            key_prefix=prefix,
            key_hash=digest,
            is_active=True,
        )
        self.db.add(key_rec)
        site.onboarding_state = "key_created"
        site.deployment_confirmed = False

        self.record_audit(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            action="API_KEY_ROTATED",
            detail=f"Rotated API key old_prefixes={old_prefixes} new_prefix={prefix} site={site.domain}",
        )
        self.db.commit()
        self.db.refresh(key_rec)
        self.db.refresh(site)
        return key_rec, plaintext

    def revoke_api_key(self, site: MonitoredSite, *, user_id: int) -> bool:
        now = datetime.now(timezone.utc)
        active_keys = (
            self.db.query(IngestionApiKey)
            .filter(
                IngestionApiKey.user_id == user_id,
                IngestionApiKey.site_id == site.id,
                IngestionApiKey.is_active == True,
            )
            .all()
        )
        if not active_keys:
            return False

        prefixes = []
        for k in active_keys:
            prefixes.append(k.key_prefix)
            k.is_active = False
            k.revoked_at = now
            k.revoked_reason = "revoked_by_user"

        site.onboarding_state = "not_configured"
        site.deployment_confirmed = False
        self.record_audit(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            action="API_KEY_REVOKED",
            detail=f"Revoked API key prefixes={prefixes} site={site.domain}",
        )
        self.db.commit()
        return True

    def delete_site_deployment(
        self,
        *,
        site_id: int,
        tenant_id: int,
        user_id: int,
        confirm_domain: str,
    ) -> dict:
        """
        Atomically and idempotently remove a site deployment, its credentials, schema snapshots,
        and site-associated telemetry while retaining only a minimal deletion audit record.
        """
        existing_any = self.db.query(MonitoredSite).filter(MonitoredSite.id == site_id).first()
        if existing_any and existing_any.tenant_id != tenant_id:
            raise PermissionError("Not authorized to delete this site deployment.")

        if not existing_any:
            prior_deletion = (
                self.db.query(SecurityAuditLog)
                .filter(
                    SecurityAuditLog.tenant_id == tenant_id,
                    SecurityAuditLog.site_id == site_id,
                    SecurityAuditLog.action == "SITE_DELETED",
                )
                .first()
            )
            if prior_deletion:
                return {"status": "already_deleted", "site_id": site_id}
            raise LookupError("Site not found.")

        if (confirm_domain or "").strip().lower() != existing_any.domain.lower():
            raise ValueError("Confirmation domain does not match the registered site domain.")

        deleted_domain = existing_any.domain

        try:
            event_ids = [
                row[0]
                for row in self.db.query(SecurityEvent.id)
                .filter(
                    SecurityEvent.tenant_id == tenant_id,
                    SecurityEvent.site_id == site_id,
                )
                .all()
            ]
            if event_ids:
                self.db.query(Alert).filter(
                    Alert.tenant_id == tenant_id,
                    Alert.event_id.in_(event_ids),
                ).delete(synchronize_session=False)
                self.db.query(SecurityEvent).filter(
                    SecurityEvent.tenant_id == tenant_id,
                    SecurityEvent.id.in_(event_ids),
                ).delete(synchronize_session=False)

            self.db.query(SiteSchemaSnapshot).filter(
                SiteSchemaSnapshot.tenant_id == tenant_id,
                SiteSchemaSnapshot.site_id == site_id,
            ).delete(synchronize_session=False)

            self.db.query(IngestionApiKey).filter(
                IngestionApiKey.tenant_id == tenant_id,
                IngestionApiKey.site_id == site_id,
            ).delete(synchronize_session=False)

            self.db.query(SecurityAuditLog).filter(
                SecurityAuditLog.tenant_id == tenant_id,
                SecurityAuditLog.site_id == site_id,
            ).delete(synchronize_session=False)

            self.db.delete(existing_any)
            self.db.flush()

            self.record_audit(
                tenant_id=tenant_id,
                user_id=user_id,
                site_id=site_id,
                action="SITE_DELETED",
                detail=f"Deleted integration domain={deleted_domain} by user_id={user_id}",
            )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

        return {"status": "deleted", "site_id": site_id, "domain": deleted_domain}

    def authorize_schema_scan(
        self,
        site: MonitoredSite,
        *,
        user_id: int,
        authorized: bool,
        scan_interval_seconds: Optional[int] = None,
    ) -> MonitoredSite:
        site.schema_scan_authorized = authorized
        if authorized:
            site.schema_scan_authorized_at = datetime.now(timezone.utc)
        if scan_interval_seconds is not None:
            site.schema_scan_interval_seconds = max(30, min(3600, int(scan_interval_seconds)))

        self.record_audit(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            action="SCHEMA_SCAN_AUTHORIZED" if authorized else "SCHEMA_SCAN_REVOKED",
            detail=f"site={site.domain} interval={site.schema_scan_interval_seconds}s",
        )
        self.db.commit()
        self.db.refresh(site)
        return site

    def set_demo_lab_mode(
        self,
        site: MonitoredSite,
        *,
        user_id: int,
        enabled: bool,
        demo_test_base_url: Optional[str] = None,
    ) -> MonitoredSite:
        if demo_test_base_url is not None:
            cleaned = demo_test_base_url.strip()
            if cleaned:
                safe_origin = ensure_safe_outbound_url(cleaned)
                path = (urlparse(cleaned).path or "").rstrip("/")
                site.demo_test_base_url = f"{safe_origin}{path}" if path else safe_origin
            else:
                site.demo_test_base_url = None
        site.is_authorized_demo_lab = enabled
        self.record_audit(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            action="DEMO_LAB_MODE_UPDATED",
            detail=f"site={site.domain} enabled={enabled}",
        )
        self.db.commit()
        self.db.refresh(site)
        return site

    def record_schema_snapshot(
        self,
        site: MonitoredSite,
        *,
        schema_kind: str = "real",
        engine: str,
        database_name: str,
        schema_fingerprint: str,
        schemas_payload: List[Dict[str, Any]],
        total_tables: int,
        total_relationships: int,
        scanned_at: datetime,
    ) -> Tuple[SiteSchemaSnapshot, bool]:
        """Persist a new schema snapshot only when metadata fingerprint changes for that schema_kind."""
        now = datetime.now(timezone.utc)
        site.last_schema_scan_at = now
        site.last_schema_error = None

        latest = (
            self.db.query(SiteSchemaSnapshot)
            .filter(
                SiteSchemaSnapshot.tenant_id == site.tenant_id,
                SiteSchemaSnapshot.site_id == site.id,
                SiteSchemaSnapshot.schema_kind == schema_kind,
            )
            .order_by(SiteSchemaSnapshot.scanned_at.desc(), SiteSchemaSnapshot.id.desc())
            .first()
        )
        if latest and latest.schema_fingerprint == schema_fingerprint:
            self.db.commit()
            return latest, False

        snapshot = SiteSchemaSnapshot(
            tenant_id=site.tenant_id,
            site_id=site.id,
            schema_kind=schema_kind,
            engine=engine,
            database_name=database_name,
            schema_fingerprint=schema_fingerprint,
            schemas_json=schemas_payload,
            total_tables=total_tables,
            total_relationships=total_relationships,
            scanned_at=scanned_at,
        )
        self.db.add(snapshot)
        if schema_kind == "real":
            site.last_schema_fingerprint = schema_fingerprint
        self.db.commit()
        self.db.refresh(snapshot)
        return snapshot, True

    def get_database_schema_view(self, site: MonitoredSite) -> Dict[str, Any]:
        latest_real = (
            self.db.query(SiteSchemaSnapshot)
            .filter(
                SiteSchemaSnapshot.tenant_id == site.tenant_id,
                SiteSchemaSnapshot.site_id == site.id,
                SiteSchemaSnapshot.schema_kind == "real",
            )
            .order_by(SiteSchemaSnapshot.scanned_at.desc(), SiteSchemaSnapshot.id.desc())
            .first()
        )
        latest_decoy = (
            self.db.query(SiteSchemaSnapshot)
            .filter(
                SiteSchemaSnapshot.tenant_id == site.tenant_id,
                SiteSchemaSnapshot.site_id == site.id,
                SiteSchemaSnapshot.schema_kind == "decoy",
            )
            .order_by(SiteSchemaSnapshot.scanned_at.desc(), SiteSchemaSnapshot.id.desc())
            .first()
        )

        active_events = (
            self.db.query(SecurityEvent)
            .filter(
                SecurityEvent.tenant_id == site.tenant_id,
                SecurityEvent.site_id == site.id,
                SecurityEvent.status.in_([EventStatusEnum.NEW.value, EventStatusEnum.INVESTIGATING.value]),
                SecurityEvent.severity.in_([SeverityEnum.CRITICAL.value, SeverityEnum.HIGH.value]),
            )
            .order_by(SecurityEvent.timestamp.desc())
            .all()
        )

        attack_targets = []
        for e in active_events:
            if not (e.table_name or e.schema_name):
                continue
            meta = e.metadata_json or {}
            inferred_kind = meta.get("schema_kind") or (
                "decoy"
                if e.event_type == "DECOY_ACCESS" or (e.schema_name or "").startswith("nexusguard_decoy")
                else "real"
            )
            attack_targets.append(
                {
                    "event_id": e.id,
                    "alert_id": e.alert_id,
                    "schema_name": e.schema_name or "main",
                    "table_name": e.table_name,
                    "schema_kind": inferred_kind,
                    "severity": e.severity,
                    "event_type": e.event_type,
                    "status": e.status,
                    "source_ip": e.source_ip,
                    "device_session_id": e.device_session_id or meta.get("device_session_id"),
                    "containment_status": e.containment_status,
                    "containment_verified": e.containment_verified,
                    "timestamp": _utc_iso(e.timestamp),
                    "detection_reason": e.detection_reason,
                    "is_authorized_test": bool(meta.get("is_authorized_test")),
                }
            )

        def _serialize_snap(snap: Optional[SiteSchemaSnapshot]) -> Optional[Dict[str, Any]]:
            if not snap:
                return None
            return {
                "id": snap.id,
                "schema_kind": snap.schema_kind,
                "engine": snap.engine,
                "database_name": snap.database_name,
                "schema_fingerprint": snap.schema_fingerprint,
                "schemas": snap.schemas_json,
                "total_tables": snap.total_tables,
                "total_relationships": snap.total_relationships,
                "scanned_at": _utc_iso(snap.scanned_at),
            }

        real_dto = _serialize_snap(latest_real)
        decoy_dto = _serialize_snap(latest_decoy)

        return {
            "site": self.serialize_site(site),
            "snapshot": real_dto,
            "real_snapshot": real_dto,
            "decoy_snapshot": decoy_dto,
            "active_attack_targets": attack_targets,
        }

    def reset_demo_attack_data(
        self,
        site: MonitoredSite,
        *,
        user_id: int,
        confirm_domain: str,
    ) -> Dict[str, Any]:
        """
        Reset ONLY explicitly identifiable test/attack-generated telemetry & test blocks
        for this authorized demo site. Preserves baseline schemas, API keys, credentials,
        and any ambiguous/non-test records (reporting counts cleanly).
        """
        if not site.is_authorized_demo_lab:
            raise PermissionError(
                "Attack-data reset is restricted to deployments explicitly marked as authorized demo/lab environments."
            )
        if confirm_domain.strip().lower() != site.domain.lower():
            raise ValueError("Target domain confirmation does not match the registered site domain.")

        from app.defense.models import BlockedIP
        from app.security_events.models import Alert

        site_events = (
            self.db.query(SecurityEvent)
            .filter(
                SecurityEvent.tenant_id == site.tenant_id,
                SecurityEvent.site_id == site.id,
            )
            .all()
        )
        deletable_event_ids: List[str] = []
        ambiguous_events = 0
        for ev in site_events:
            meta = ev.metadata_json or {}
            if meta.get("is_authorized_test") is True or meta.get("attack_generated") is True:
                deletable_event_ids.append(ev.id)
            else:
                ambiguous_events += 1

        deleted_alerts = 0
        deleted_events = 0
        if deletable_event_ids:
            deleted_alerts = (
                self.db.query(Alert)
                .filter(Alert.tenant_id == site.tenant_id, Alert.event_id.in_(deletable_event_ids))
                .delete(synchronize_session=False)
            )
            deleted_events = (
                self.db.query(SecurityEvent)
                .filter(SecurityEvent.tenant_id == site.tenant_id, SecurityEvent.id.in_(deletable_event_ids))
                .delete(synchronize_session=False)
            )

        site_blocks = (
            self.db.query(BlockedIP)
            .filter(
                BlockedIP.tenant_id == site.tenant_id,
                BlockedIP.site_id == site.id,
            )
            .all()
        )
        deletable_block_ids: List[int] = []
        ambiguous_blocks = 0
        for blk in site_blocks:
            if blk.is_attack_test_block:
                deletable_block_ids.append(blk.id)
            else:
                ambiguous_blocks += 1

        deleted_blocks = 0
        if deletable_block_ids:
            deleted_blocks = (
                self.db.query(BlockedIP)
                .filter(BlockedIP.id.in_(deletable_block_ids))
                .delete(synchronize_session=False)
            )

        site.incident_confirmed = False
        site.incident_note = None
        from app.incidents.models import SiteIncident
        if ambiguous_events == 0:
            open_inc = (
                self.db.query(SiteIncident)
                .filter(
                    SiteIncident.tenant_id == site.tenant_id,
                    SiteIncident.site_id == site.id,
                    SiteIncident.status != "Resolved",
                )
                .all()
            )
            for inc in open_inc:
                inc.status = "Resolved"
                inc.resolved_at = datetime.now(timezone.utc)
        site.health_status = compute_site_health(site, self.db)

        self.record_audit(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            action="DEMO_ATTACK_DATA_RESET",
            detail=(
                f"site={site.domain} deleted_events={deleted_events} deleted_alerts={deleted_alerts} "
                f"deleted_blocks={deleted_blocks} preserved_ambiguous_events={ambiguous_events} "
                f"preserved_ambiguous_blocks={ambiguous_blocks}"
            ),
        )
        self.db.commit()
        self.db.refresh(site)

        return {
            "deleted_events": deleted_events,
            "deleted_alerts": deleted_alerts,
            "deleted_test_blocks": deleted_blocks,
            "preserved_ambiguous_events": ambiguous_events,
            "preserved_ambiguous_blocks": ambiguous_blocks,
        }

    def confirm_deployment(self, site: MonitoredSite, *, user_id: int) -> MonitoredSite:
        active_key = self.get_active_key_for_site(site.id, site.tenant_id)
        if not active_key:
            raise ValueError("Create an API key before confirming deployment.")
        site.deployment_confirmed = True
        if site.onboarding_state in ("not_configured", "key_created", "connection_error"):
            site.onboarding_state = "awaiting_connection"
        self.record_audit(
            tenant_id=site.tenant_id,
            user_id=user_id,
            site_id=site.id,
            action="DEPLOYMENT_CONFIRMED",
            detail=f"Operator confirmed server deployment for {site.domain}",
        )
        self.db.commit()
        self.db.refresh(site)
        return site

    def verify_live_connection(self, site: MonitoredSite) -> Tuple[bool, str]:
        if not site.deployment_confirmed:
            return False, "Confirm that you deployed NEXUSGUARD_API_KEY on your server before verifying."

        active_key = self.get_active_key_for_site(site.id, site.tenant_id)
        if not active_key:
            site.onboarding_state = "connection_error"
            site.last_error = "No active API key is present for this site."
            self.db.commit()
            return False, site.last_error

        if site.last_heartbeat_at is not None or site.last_event_at is not None:
            health = compute_site_health(site, self.db)
            if health in ("Healthy", "Degraded", "Under attack", "Incident confirmed"):
                site.onboarding_state = "connected"
                site.health_status = health
                site.last_error = None
                self.db.commit()
                return True, f"Verified live telemetry from {site.domain} ({health})."

        site.onboarding_state = "connection_error"
        site.last_error = (
            "No authenticated heartbeat has reached NexusGuard yet. Ensure NEXUSGUARD_API_KEY is set on your server and restart the service."
        )
        self.db.commit()
        return False, site.last_error

    def verify_ingestion_credential(self, raw_key: str) -> Optional[Tuple[IngestionApiKey, MonitoredSite]]:
        if not raw_key or not raw_key.startswith("ng_live_"):
            return None

        candidate_hash = hash_ingestion_key(raw_key)
        key_rec = (
            self.db.query(IngestionApiKey)
            .filter(
                IngestionApiKey.key_hash == candidate_hash,
                IngestionApiKey.is_active == True,
                IngestionApiKey.revoked_at.is_(None),
            )
            .first()
        )
        if not key_rec or not hmac.compare_digest(key_rec.key_hash, candidate_hash):
            return None

        site = (
            self.db.query(MonitoredSite)
            .filter(
                MonitoredSite.id == key_rec.site_id,
                MonitoredSite.tenant_id == key_rec.tenant_id,
            )
            .first()
        )
        if not site:
            return None

        return key_rec, site
