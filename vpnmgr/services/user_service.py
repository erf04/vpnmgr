"""User, protocol config, and connection history business logic."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Sequence

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vpnmgr.core.config import settings
from vpnmgr.core.models import (
    AccountType,
    ConnectionLog,
    OvpnAuthMode,
    ProtocolType,
    UserProtocolConfig,
    UserStatus,
    VPNUser,
)
from vpnmgr.core.security import generate_secret, generate_sub_token, hash_password


def parse_size_to_bytes(value: str | int | float) -> int:
    """Parse human size like '50G', '500M', '1.5T', or integer bytes into bytes."""
    if isinstance(value, (int, float)):
        return max(0, int(value))
    raw = value.strip().upper()
    if not raw or raw == "0":
        return 0
    units = {
        "B": 1,
        "K": 1024,
        "KB": 1024,
        "M": 1024**2,
        "MB": 1024**2,
        "G": 1024**3,
        "GB": 1024**3,
        "T": 1024**4,
        "TB": 1024**4,
    }
    for suffix, mult in sorted(units.items(), key=lambda x: -len(x[0])):
        if raw.endswith(suffix):
            num = float(raw[: -len(suffix)].strip())
            return max(0, int(num * mult))
    return max(0, int(float(raw)))


def format_bytes(num_bytes: int) -> str:
    """Format byte count into human-readable string."""
    if num_bytes <= 0:
        return "0 B"
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num_bytes} B"


async def allocate_ss_port(session: AsyncSession) -> int:
    """Find the lowest available Shadowsocks port in the configured range."""
    result = await session.execute(
        select(UserProtocolConfig.ss_port).where(UserProtocolConfig.ss_port.is_not(None))
    )
    used_ports = {row[0] for row in result.all() if row[0] is not None}
    for port in range(settings.ss_port_min, settings.ss_port_max + 1):
        if port not in used_ports:
            return port
    raise RuntimeError("No available Shadowsocks ports left in configured range")


async def create_vpn_user(
    session: AsyncSession,
    *,
    username: str,
    password: str | None = None,
    account_type: AccountType = AccountType.SINGLE,
    max_connections: int | None = None,
    traffic_limit_bytes: int = 0,
    days: int | None = None,
    expires_at: datetime | None = None,
    protocols: Sequence[ProtocolType] = (ProtocolType.OPENVPN, ProtocolType.SHADOWSOCKS, ProtocolType.VLESS),
    ovpn_auth_mode: OvpnAuthMode = OvpnAuthMode.CERT_AND_PASS,
    ss_method: str | None = None,
    note: str = "",
) -> tuple[VPNUser, str]:
    """Create a VPN user and requested protocol configs. Returns (user, raw_password)."""
    existing = await get_user_by_username(session, username)
    if existing is not None:
        raise ValueError(f"User '{username}' already exists")

    raw_password = password or generate_secret(14)
    if max_connections is None:
        max_connections = 1 if account_type == AccountType.SINGLE else 3

    if expires_at is None and days is not None and days > 0:
        expires_at = datetime.now(timezone.utc) + timedelta(days=days)

    user = VPNUser(
        username=username,
        password_hash=hash_password(raw_password),
        account_type=account_type,
        max_connections=max_connections,
        traffic_limit_bytes=max(0, traffic_limit_bytes),
        expires_at=expires_at,
        status=UserStatus.ACTIVE,
        sub_token=generate_sub_token(),
        note=note,
    )
    session.add(user)
    await session.flush()

    for proto in dict.fromkeys(protocols):
        if proto == ProtocolType.OPENVPN:
            cfg = UserProtocolConfig(
                user_id=user.id,
                protocol=ProtocolType.OPENVPN,
                enabled=True,
                ovpn_auth_mode=ovpn_auth_mode,
                ovpn_cert_cn=username if ovpn_auth_mode != OvpnAuthMode.PASS_ONLY else None,
            )
            session.add(cfg)
        elif proto == ProtocolType.SHADOWSOCKS:
            port = await allocate_ss_port(session)
            cfg = UserProtocolConfig(
                user_id=user.id,
                protocol=ProtocolType.SHADOWSOCKS,
                enabled=True,
                ss_port=port,
                ss_method=ss_method or settings.ss_default_method,
                ss_password=generate_secret(20),
            )
            session.add(cfg)
        elif proto == ProtocolType.VLESS:
            import uuid
            cfg = UserProtocolConfig(
                user_id=user.id,
                protocol=ProtocolType.VLESS,
                enabled=True,
                vless_uuid=str(uuid.uuid4()),
            )
            session.add(cfg)

    await session.commit()
    await session.refresh(user)
    return user, raw_password


async def get_user_by_username(session: AsyncSession, username: str) -> VPNUser | None:
    res = await session.execute(select(VPNUser).where(VPNUser.username == username))
    return res.scalar_one_or_none()


async def get_user_by_sub_token(session: AsyncSession, token: str) -> VPNUser | None:
    res = await session.execute(select(VPNUser).where(VPNUser.sub_token == token))
    return res.scalar_one_or_none()


async def list_users(
    session: AsyncSession,
    status: UserStatus | None = None,
    search: str | None = None,
) -> list[VPNUser]:
    stmt = select(VPNUser).order_by(VPNUser.created_at.desc())
    if status is not None:
        stmt = stmt.where(VPNUser.status == status)
    if search:
        stmt = stmt.where(VPNUser.username.ilike(f"%{search}%"))
    res = await session.execute(stmt)
    return list(res.scalars().all())


async def update_vpn_user(
    session: AsyncSession,
    user: VPNUser,
    *,
    password: str | None = None,
    account_type: AccountType | None = None,
    max_connections: int | None = None,
    traffic_limit_bytes: int | None = None,
    add_days: int | None = None,
    expires_at: datetime | None = None,
    clear_expiry: bool = False,
    reset_traffic: bool = False,
    status: UserStatus | None = None,
    note: str | None = None,
) -> VPNUser:
    if password is not None:
        user.password_hash = hash_password(password)
    if account_type is not None:
        user.account_type = account_type
    if max_connections is not None:
        user.max_connections = max_connections
    if traffic_limit_bytes is not None:
        user.traffic_limit_bytes = max(0, traffic_limit_bytes)
        user.quota_warned = False
    if reset_traffic:
        user.traffic_used_bytes = 0
        user.quota_warned = False
        if user.status == UserStatus.QUOTA_EXCEEDED:
            user.status = UserStatus.ACTIVE
    if clear_expiry:
        user.expires_at = None
        user.expiry_warned = False
        if user.status == UserStatus.EXPIRED:
            user.status = UserStatus.ACTIVE
    elif expires_at is not None:
        user.expires_at = expires_at
        user.expiry_warned = False
        if user.status == UserStatus.EXPIRED and not user.is_expired:
            user.status = UserStatus.ACTIVE
    elif add_days is not None and add_days != 0:
        base = user.expires_at or datetime.now(timezone.utc)
        if base.tzinfo is None:
            base = base.replace(tzinfo=timezone.utc)
        if base < datetime.now(timezone.utc):
            base = datetime.now(timezone.utc)
        user.expires_at = base + timedelta(days=add_days)
        user.expiry_warned = False
        if user.status == UserStatus.EXPIRED:
            user.status = UserStatus.ACTIVE

    if status is not None:
        user.status = status
    if note is not None:
        user.note = note

    await session.commit()
    await session.refresh(user)
    return user


async def delete_vpn_user(session: AsyncSession, user: VPNUser) -> None:
    await session.delete(user)
    await session.commit()


async def count_active_connections(session: AsyncSession, user_id: int) -> int:
    res = await session.execute(
        select(func.count(ConnectionLog.id)).where(
            ConnectionLog.user_id == user_id,
            ConnectionLog.disconnected_at.is_(None),
        )
    )
    return int(res.scalar_one() or 0)


async def get_online_connections(session: AsyncSession) -> list[ConnectionLog]:
    res = await session.execute(
        select(ConnectionLog)
        .where(ConnectionLog.disconnected_at.is_(None))
        .order_by(ConnectionLog.connected_at.desc())
    )
    return list(res.scalars().all())


async def get_connection_history(
    session: AsyncSession,
    *,
    user_id: int | None = None,
    protocol: ProtocolType | None = None,
    limit: int = 100,
) -> list[ConnectionLog]:
    stmt = select(ConnectionLog).order_by(ConnectionLog.connected_at.desc()).limit(limit)
    if user_id is not None:
        stmt = stmt.where(ConnectionLog.user_id == user_id)
    if protocol is not None:
        stmt = stmt.where(ConnectionLog.protocol == protocol)
    res = await session.execute(stmt)
    return list(res.scalars().all())
