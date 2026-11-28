"""OpenVPN PKI, .ovpn profile generation, Management Interface, and auth/connect hooks."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import shutil

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vpnmgr.core.config import settings
from vpnmgr.core.models import (
    ConnectionLog,
    OvpnAuthMode,
    ProtocolType,
    UserProtocolConfig,
    VPNUser,
)
from vpnmgr.core.security import verify_password
from vpnmgr.services.user_service import count_active_connections, get_user_by_username


@dataclass
class OpenVPNSession:
    common_name: str
    real_address: str
    virtual_address: str
    bytes_received: int
    bytes_sent: int
    connected_since: str
    username: str
    client_id: str


def parse_management_status2(raw_output: str) -> list[OpenVPNSession]:
    """Parse OpenVPN Management Interface `status 2` output into active sessions."""
    sessions: list[OpenVPNSession] = []
    for line in raw_output.splitlines():
        if not line.startswith("CLIENT_LIST,"):
            continue
        parts = line.split(",")
        if len(parts) < 9:
            continue
        # status 2 format:
        # CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6,
        # Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,...
        common_name = parts[1].strip()
        real_addr = parts[2].strip()
        virtual_addr = parts[3].strip()
        try:
            bytes_rx = int(parts[5].strip())
        except ValueError:
            bytes_rx = 0
        try:
            bytes_tx = int(parts[6].strip())
        except ValueError:
            bytes_tx = 0
        connected_since = parts[7].strip()
        username = parts[9].strip() if len(parts) > 9 and parts[9].strip() != "UNDEF" else common_name
        client_id = parts[10].strip() if len(parts) > 10 else ""
        sessions.append(
            OpenVPNSession(
                common_name=common_name,
                real_address=real_addr,
                virtual_address=virtual_addr,
                bytes_received=bytes_rx,
                bytes_sent=bytes_tx,
                connected_since=connected_since,
                username=username,
                client_id=client_id,
            )
        )
    return sessions


class OpenVPNManagementClient:
    """Async TCP client for OpenVPN Management Interface (127.0.0.1:7505)."""

    def __init__(self, host: str | None = None, port: int | None = None) -> None:
        self.host = host or settings.ovpn_management_host
        self.port = port or settings.ovpn_management_port

    async def _send_command(self, command: str, end_marker: str = "END") -> str:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), timeout=3.0
        )
        try:
            # Read banner
            await asyncio.wait_for(reader.readline(), timeout=2.0)
            writer.write(f"{command}\n".encode("utf-8"))
            await writer.drain()
            lines: list[str] = []
            while True:
                line_bytes = await asyncio.wait_for(reader.readline(), timeout=3.0)
                if not line_bytes:
                    break
                line = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                lines.append(line)
                if line == end_marker or line.startswith("SUCCESS:") or line.startswith("ERROR:"):
                    break
            writer.write(b"quit\n")
            await writer.drain()
            return "\n".join(lines)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def get_active_sessions(self) -> list[OpenVPNSession]:
        try:
            raw = await self._send_command("status 2", end_marker="END")
            return parse_management_status2(raw)
        except Exception:
            return []

    async def kill_user(self, common_name_or_user: str) -> bool:
        try:
            sessions = await self.get_active_sessions()
            killed = False
            for s in sessions:
                if s.username == common_name_or_user or s.common_name == common_name_or_user:
                    if s.client_id:
                        await self._send_command(f"client-kill {s.client_id}")
                    else:
                        await self._send_command(f"kill {s.common_name}")
                    killed = True
            return killed
        except Exception:
            return False


async def ensure_easyrsa_client_cert(common_name: str) -> bool:
    """Generate a client certificate using Easy-RSA if not already present."""
    easyrsa_dir = settings.ovpn_easyrsa_dir
    easyrsa_bin = easyrsa_dir / "easyrsa"
    cert_path = easyrsa_dir / "pki" / "issued" / f"{common_name}.crt"
    if cert_path.exists():
        return True
    if not easyrsa_bin.exists():
        return False

    proc = await asyncio.create_subprocess_exec(
        str(easyrsa_bin),
        "--batch",
        "build-client-full",
        common_name,
        "nopass",
        cwd=str(easyrsa_dir),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, _ = await proc.communicate()
    return proc.returncode == 0


async def revoke_easyrsa_client_cert(common_name: str) -> bool:
    """Revoke a client certificate and regenerate CRL."""
    easyrsa_dir = settings.ovpn_easyrsa_dir
    easyrsa_bin = easyrsa_dir / "easyrsa"
    if not easyrsa_bin.exists():
        return False
    for cmd in (["revoke", common_name], ["gen-crl"]):
        proc = await asyncio.create_subprocess_exec(
            str(easyrsa_bin),
            "--batch",
            *cmd,
            cwd=str(easyrsa_dir),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await proc.communicate()
    crl_src = easyrsa_dir / "pki" / "crl.pem"
    crl_dst = settings.ovpn_config_dir / "crl.pem"
    if crl_src.exists() and crl_dst.parent.exists():
        shutil.copy2(crl_src, crl_dst)
    return True


def _read_pki_file(path: Path, fallback: str = "") -> str:
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    return fallback


def render_ovpn_profile(
    *,
    server_host: str,
    port: int,
    proto: str = "udp",
    auth_mode: OvpnAuthMode = OvpnAuthMode.PASS_ONLY,
    cert_cn: str | None = None,
    ca_pem: str | None = None,
    cert_pem: str | None = None,
    key_pem: str | None = None,
    tls_crypt_pem: str | None = None,
) -> str:
    """Render a complete, self-contained .ovpn client configuration."""
    pki_dir = settings.ovpn_easyrsa_dir / "pki"
    ca = ca_pem if ca_pem is not None else _read_pki_file(pki_dir / "ca.crt", "# CA_NOT_FOUND")
    tc = tls_crypt_pem if tls_crypt_pem is not None else _read_pki_file(settings.ovpn_config_dir / "tc.key")

    lines = [
        "client",
        "dev tun",
        f"proto {proto}",
        f"remote {server_host} {port}",
        "resolv-retry infinite",
        "nobind",
        "persist-key",
        "persist-tun",
        "remote-cert-tls server",
        "cipher AES-256-GCM",
        "auth SHA256",
        "verb 3",
    ]

    if auth_mode in (OvpnAuthMode.PASS_ONLY, OvpnAuthMode.CERT_AND_PASS):
        lines.append("auth-user-pass")
    if auth_mode == OvpnAuthMode.PASS_ONLY:
        lines.append("auth-nocache")
        lines.append("setenv CLIENT_CERT 0")

    lines.append(f"<ca>\n{ca}\n</ca>")

    if auth_mode in (OvpnAuthMode.CERT_ONLY, OvpnAuthMode.CERT_AND_PASS):
        cn = cert_cn or "shared-client"
        crt = cert_pem if cert_pem is not None else _read_pki_file(pki_dir / "issued" / f"{cn}.crt")
        key = key_pem if key_pem is not None else _read_pki_file(pki_dir / "private" / f"{cn}.key")
        if crt and key:
            lines.append(f"<cert>\n{crt}\n</cert>")
            lines.append(f"<key>\n{key}\n</key>")

    if tc:
        lines.append(f"<tls-crypt>\n{tc}\n</tls-crypt>")

    return "\n".join(lines) + "\n"


async def handle_auth_verify(
    session: AsyncSession, username: str, password: str
) -> tuple[bool, str]:
    """Validate OpenVPN username/password, status, quota, expiry, and max_connections."""
    user = await get_user_by_username(session, username)
    if user is None:
        return False, "user not found"

    ovpn_cfg = next((c for c in user.configs if c.protocol == ProtocolType.OPENVPN), None)
    if ovpn_cfg is None or not ovpn_cfg.enabled:
        return False, "openvpn disabled for user"

    if ovpn_cfg.ovpn_auth_mode != OvpnAuthMode.CERT_ONLY:
        if not verify_password(password, user.password_hash):
            return False, "invalid credentials"

    ok, reason = user.can_connect()
    if not ok:
        return False, reason

    if user.max_connections > 0:
        active = await count_active_connections(session, user.id)
        if active >= user.max_connections:
            return False, f"max concurrent connections ({user.max_connections}) reached"

    return True, "ok"


async def handle_client_connect(
    session: AsyncSession,
    *,
    username: str,
    client_ip: str,
    virtual_ip: str,
) -> ConnectionLog | None:
    """Record an OpenVPN connection start."""
    user = await get_user_by_username(session, username)
    if user is None:
        return None
    session_key = f"ovpn:{username}:{client_ip}"
    log = ConnectionLog(
        user_id=user.id,
        protocol=ProtocolType.OPENVPN,
        session_key=session_key,
        client_ip=client_ip,
        virtual_ip=virtual_ip,
        connected_at=datetime.now(timezone.utc),
    )
    session.add(log)
    await session.commit()
    await session.refresh(log)
    return log


async def handle_client_disconnect(
    session: AsyncSession,
    *,
    username: str,
    client_ip: str,
    bytes_received: int,
    bytes_sent: int,
    reason: str = "user",
) -> None:
    """Close an OpenVPN connection log and persist traffic usage."""
    user = await get_user_by_username(session, username)
    if user is None:
        return

    res = await session.execute(
        select(ConnectionLog)
        .where(
            ConnectionLog.user_id == user.id,
            ConnectionLog.protocol == ProtocolType.OPENVPN,
            ConnectionLog.client_ip == client_ip,
            ConnectionLog.disconnected_at.is_(None),
        )
        .order_by(ConnectionLog.connected_at.desc())
        .limit(1)
    )
    log = res.scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if log is not None:
        log.disconnected_at = now
        log.bytes_up = max(0, bytes_received)
        log.bytes_down = max(0, bytes_sent)
        log.disconnect_reason = reason

    total_delta = max(0, bytes_received) + max(0, bytes_sent)
    user.traffic_used_bytes += total_delta
    await session.commit()
