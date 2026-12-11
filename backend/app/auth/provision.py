"""
Controlled CLI / startup provisioning utility for NexusGuard administrator and analyst accounts.
Usage (from backend/):
  python -m app.auth.provision --email admin@nexusguard.local --name "SOC Admin"
"""

import argparse
import getpass
import logging
import os
import sys

logger = logging.getLogger("nexusguard.auth.provision")

from app.auth.models import User
from app.auth.service import AuthService
from app.compat.database_adapter import (
    MetadataSessionLocal,
    dispose_metadata_engines,
    init_metadata_db,
)


def bootstrap_admin_from_env() -> None:
    """
    Controlled deployment-time provisioning hook:
    When NEXUSGUARD_BOOTSTRAP_ADMIN_EMAIL and NEXUSGUARD_BOOTSTRAP_ADMIN_PASSWORD are set,
    ensures that administrator account exists in PostgreSQL without overwriting unrelated users.
    Never exposes or hardcodes credentials.
    """
    email = os.getenv("NEXUSGUARD_BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
    password = os.getenv("NEXUSGUARD_BOOTSTRAP_ADMIN_PASSWORD", "")
    if not email or not password:
        return

    full_name = os.getenv("NEXUSGUARD_BOOTSTRAP_ADMIN_NAME", "SOC Administrator")
    tenant_slug = os.getenv("NEXUSGUARD_BOOTSTRAP_TENANT_SLUG", "default")
    tenant_name = os.getenv("NEXUSGUARD_BOOTSTRAP_TENANT_NAME", "NexusGuard Primary")
    sync_password = os.getenv("NEXUSGUARD_BOOTSTRAP_ADMIN_SYNC", "false").strip().lower() == "true"

    db = MetadataSessionLocal()
    try:
        existing = db.query(User).filter(User.email == email).first()
        if existing and not sync_password:
            return
        AuthService(db).provision_user(
            email=email,
            password=password,
            full_name=full_name,
            tenant_slug=tenant_slug,
            tenant_name=tenant_name,
            role="admin",
            update_password=sync_password,
        )
        logger.info("Verified bootstrap administrator account (%s).", email)
    except ValueError as exc:
        logger.warning("Skipping bootstrap administrator provisioning for %s: %s", email, exc)
    finally:
        db.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Provision a NexusGuard user account (admin-controlled; no public signup)."
    )
    parser.add_argument("--email", required=True, help="User email address")
    parser.add_argument("--name", default="SOC Administrator", help="Display name")
    parser.add_argument("--password", help="Password (prompted securely if omitted)")
    parser.add_argument("--tenant-slug", default="default", help="Tenant slug identifier")
    parser.add_argument("--tenant-name", default="NexusGuard Primary", help="Tenant display name")
    parser.add_argument("--role", default="admin", choices=["admin", "analyst", "viewer"], help="User role")
    parser.add_argument(
        "--update-password",
        action="store_true",
        help="Update password and metadata if the user already exists",
    )

    args = parser.parse_args(argv)
    password = args.password
    if not password:
        password = getpass.getpass("Password (min 10 chars): ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: Passwords do not match.", file=sys.stderr)
            return 1

    init_metadata_db()
    db = MetadataSessionLocal()
    try:
        user = AuthService(db).provision_user(
            email=args.email,
            password=password,
            full_name=args.name,
            tenant_slug=args.tenant_slug,
            tenant_name=args.tenant_name,
            role=args.role,
            update_password=args.update_password,
        )
        print(
            f"Provisioned user id={user.id} email={user.email} "
            f"role={user.role} tenant_id={user.tenant_id}"
        )
        return 0
    except Exception as exc:
        print(f"Error provisioning user: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()
        dispose_metadata_engines()


if __name__ == "__main__":
    raise SystemExit(main())
