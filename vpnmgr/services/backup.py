"""Backup and restore helpers for SQLite database and PKI/configs."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import tarfile

from vpnmgr.core.config import settings


def create_backup(output_dir: Path | None = None) -> Path:
    """Create a compressed tar.gz archive of the SQLite database and Easy-RSA PKI."""
    dest_dir = output_dir or settings.backup_dir
    dest_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    archive_path = dest_dir / f"vpnmgr-backup-{ts}.tar.gz"

    with tarfile.open(archive_path, "w:gz") as tar:
        if settings.db_path.exists():
            tar.add(settings.db_path, arcname="vpnmgr.db")
        if settings.ovpn_easyrsa_dir.exists():
            tar.add(settings.ovpn_easyrsa_dir / "pki", arcname="pki") if (
                settings.ovpn_easyrsa_dir / "pki"
            ).exists() else None
        if settings.xray_config_path.exists():
            tar.add(settings.xray_config_path, arcname="xray-config.json")

    return archive_path
