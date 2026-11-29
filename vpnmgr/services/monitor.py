"""Background monitoring, quota/expiry enforcement, and server resource metrics."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import time
from typing import Callable, Awaitable

import psutil
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vpnmgr.core.config import settings
from vpnmgr.core.db import get_session
from vpnmgr.core.models import (
    ConnectionLog,
    ProtocolType,
    TrafficSnapshot,
    UserStatus,
    VPNUser,
)
from vpnmgr.services.openvpn import OpenVPNManagementClient
from vpnmgr.services.user_service import format_bytes
from vpnmgr.services.xray_ss import (
    get_active_ss_client_ips,
    query_and_reset_ss_stats,
    remove_ss_inbound_live,
)

logger = logging.getLogger("vpnmgr.monitor")

AlertCallback = Callable[[str], Awaitable[None]]


@dataclass
class ServerMetrics:
    cpu_percent: float
    ram_percent: float
    ram_used_mb: float
    ram_total_mb: float
    disk_percent: float
    net_rx_bps: float
    net_tx_bps: float
    uptime_seconds: int


class ServerMetricsCollector:
    """Computes live CPU, RAM, disk, and network throughput."""

    def __init__(self) -> None:
        self._last_net = psutil.net_io_counters()
        self._last_time = time.monotonic()

    def collect(self) -> ServerMetrics:
        now = time.monotonic()
        elapsed = max(0.1, now - self._last_time)
        net = psutil.net_io_counters()
        rx_bps = max(0.0, (net.bytes_recv - self._last_net.bytes_recv) / elapsed)
        tx_bps = max(0.0, (net.bytes_sent - self._last_net.bytes_sent) / elapsed)
        self._last_net = net
        self._last_time = now

        vm = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        uptime = max(0, int(time.time() - psutil.boot_time()))
        return ServerMetrics(
            cpu_percent=psutil.cpu_percent(interval=None),
            ram_percent=vm.percent,
            ram_used_mb=round(vm.used / (1024 * 1024), 1),
            ram_total_mb=round(vm.total / (1024 * 1024), 1),
            disk_percent=disk.percent,
            net_rx_bps=round(rx_bps, 1),
            net_tx_bps=round(tx_bps, 1),
            uptime_seconds=uptime,
        )


metrics_collector = ServerMetricsCollector()


async def enforce_user_limits(
    session: AsyncSession,
    *,
    ovpn_client: OpenVPNManagementClient | None = None,
    alert_cb: AlertCallback | None = None,
) -> list[str]:
    """Check all active users for expiry/quota, enforce disconnects, and emit warnings."""
    ovpn = ovpn_client or OpenVPNManagementClient()
    events: list[str] = []
    now = datetime.now(timezone.utc)

    res = await session.execute(select(VPNUser).where(VPNUser.status == UserStatus.ACTIVE))
    users = list(res.scalars().all())

    for user in users:
        if user.is_expired:
            user.status = UserStatus.EXPIRED
            await ovpn.kill_user(user.username)
            await remove_ss_inbound_live(user.username)
            msg = f"User '{user.username}' expired and was disconnected."
            events.append(msg)
            if alert_cb:
                await alert_cb(f"⏰ {msg}")
            continue

        if user.is_quota_exceeded:
            user.status = UserStatus.QUOTA_EXCEEDED
            await ovpn.kill_user(user.username)
            await remove_ss_inbound_live(user.username)
            msg = (
                f"User '{user.username}' exceeded traffic quota "
                f"({format_bytes(user.traffic_used_bytes)} / {format_bytes(user.traffic_limit_bytes)})."
            )
            events.append(msg)
            if alert_cb:
                await alert_cb(f"🚫 {msg}")
            continue

        # 80% quota warning
        if (
            user.traffic_limit_bytes > 0
            and not user.quota_warned
            and (user.traffic_used_bytes * 100 / user.traffic_limit_bytes) >= settings.quota_warning_percent
        ):
            user.quota_warned = True
            msg = (
                f"User '{user.username}' reached {settings.quota_warning_percent}% of quota "
                f"({format_bytes(user.traffic_used_bytes)} / {format_bytes(user.traffic_limit_bytes)})."
            )
            events.append(msg)
            if alert_cb:
                await alert_cb(f"⚠️ {msg}")

        # 24h expiry warning
        if user.expires_at is not None and not user.expiry_warned:
            exp = user.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp - now <= timedelta(hours=settings.expiry_warning_hours):
                user.expiry_warned = True
                msg = f"User '{user.username}' expires within {settings.expiry_warning_hours}h."
                events.append(msg)
                if alert_cb:
                    await alert_cb(f"⏳ {msg}")

    await session.commit()
    return events


async def sync_once(
    session: AsyncSession,
    *,
    ovpn_client: OpenVPNManagementClient | None = None,
    alert_cb: AlertCallback | None = None,
) -> None:
    """Single monitoring tick: sync Xray SS stats, SS active IPs, OpenVPN live bytes, and enforce limits."""
    # 1. Sync Shadowsocks traffic from Xray StatsService
    ss_stats = await query_and_reset_ss_stats()
    if ss_stats:
        res = await session.execute(select(VPNUser))
        user_map = {u.username: u for u in res.scalars().all()}
        now = datetime.now(timezone.utc)
        for uname, (up, down) in ss_stats.items():
            user = user_map.get(uname)
            if user is None or (up == 0 and down == 0):
                continue
            user.traffic_used_bytes += up + down
            session.add(
                TrafficSnapshot(
                    user_id=user.id,
                    protocol=ProtocolType.SHADOWSOCKS,
                    timestamp=now,
                    bytes_up=up,
                    bytes_down=down,
                )
            )
        await session.commit()

    # 2. Track active Shadowsocks client IPs and enforce max_connections
    res = await session.execute(select(VPNUser).where(VPNUser.status == UserStatus.ACTIVE))
    active_users = list(res.scalars().all())
    port_to_user: dict[int, str] = {}
    uname_to_user: dict[str, VPNUser] = {}
    for u in active_users:
        uname_to_user[u.username] = u
        for cfg in u.configs:
            if cfg.protocol == ProtocolType.SHADOWSOCKS and cfg.enabled and cfg.ss_port:
                port_to_user[cfg.ss_port] = u.username

    active_ips_by_user = await get_active_ss_client_ips(port_to_user)
    now = datetime.now(timezone.utc)

    # Close SS logs whose IP is no longer active
    open_ss_res = await session.execute(
        select(ConnectionLog).where(
            ConnectionLog.protocol == ProtocolType.SHADOWSOCKS,
            ConnectionLog.disconnected_at.is_(None),
        )
    )
    open_ss_logs = list(open_ss_res.scalars().all())
    open_keys = set()
    for log in open_ss_logs:
        uname = next((u.username for u in active_users if u.id == log.user_id), None)
        current_ips = active_ips_by_user.get(uname or "", set())
        if log.client_ip not in current_ips:
            log.disconnected_at = now
            log.disconnect_reason = "closed"
        else:
            open_keys.add((log.user_id, log.client_ip))

    # Open new SS logs & check max_connections
    for uname, ips in active_ips_by_user.items():
        user = uname_to_user.get(uname)
        if not user:
            continue
        for ip in ips:
            if (user.id, ip) not in open_keys:
                session.add(
                    ConnectionLog(
                        user_id=user.id,
                        protocol=ProtocolType.SHADOWSOCKS,
                        session_key=f"ss:{uname}:{ip}",
                        client_ip=ip,
                        connected_at=now,
                    )
                )
        if user.max_connections > 0 and len(ips) > user.max_connections:
            msg = (
                f"User '{uname}' exceeded Shadowsocks max_connections "
                f"({len(ips)}/{user.max_connections})."
            )
            logger.warning(msg)
            if alert_cb:
                await alert_cb(f"🚨 {msg}")

    await session.commit()

    # 3. Reconcile stale OpenVPN ConnectionLog rows with Management Interface
    ovpn = ovpn_client or OpenVPNManagementClient()
    ovpn_sessions = await ovpn.get_active_sessions()
    if ovpn_sessions is not None:
        live_ovpn_keys = {
            f"ovpn:{s.username}:{s.real_address.rsplit(':', 1)[0]}" for s in ovpn_sessions
        }
        open_ovpn_res = await session.execute(
            select(ConnectionLog).where(
                ConnectionLog.protocol == ProtocolType.OPENVPN,
                ConnectionLog.disconnected_at.is_(None),
            )
        )
        for log in open_ovpn_res.scalars().all():
            if log.session_key and log.session_key not in live_ovpn_keys:
                log.disconnected_at = now
                log.disconnect_reason = "stale"
        await session.commit()

    # 4. Enforce expiry and quota limits
    await enforce_user_limits(session, ovpn_client=ovpn, alert_cb=alert_cb)


async def monitor_loop(stop_event: asyncio.Event, alert_cb: AlertCallback | None = None) -> None:
    """Run periodic sync until stop_event is set."""
    ovpn = OpenVPNManagementClient()
    while not stop_event.is_set():
        try:
            async with get_session() as session:
                await sync_once(session, ovpn_client=ovpn, alert_cb=alert_cb)
        except Exception as exc:
            logger.exception("Monitor loop error: %s", exc)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=settings.monitor_interval_seconds)
        except asyncio.TimeoutError:
            pass
