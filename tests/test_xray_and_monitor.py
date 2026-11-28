"""Tests for Xray Shadowsocks config, stats parsing, QR/subscription, and monitor enforcement."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest

from vpnmgr.core.db import get_session, init_db, reset_engine
from vpnmgr.core.models import AccountType, ProtocolType, UserStatus
from vpnmgr.services.monitor import enforce_user_limits
from vpnmgr.services.subscription import (
    build_subscription_payload,
    generate_qr_ascii,
    generate_qr_png,
)
from vpnmgr.services.user_service import create_vpn_user
from vpnmgr.services.xray_ss import (
    build_ss_uri,
    build_xray_config,
    parse_ss_socket_ips,
    parse_xray_stats_output,
)


@pytest.fixture
async def db_setup(tmp_path):
    reset_engine()
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'test_monitor.db'}"
    await init_db(db_url)
    yield db_url
    reset_engine()


def test_ss_uri_and_stats_parsers():
    uri = build_ss_uri(
        host="1.2.3.4",
        port=20000,
        method="chacha20-ietf-poly1305",
        password="secret",
        tag="alice-SS",
    )
    assert uri.startswith("ss://")
    assert "@1.2.3.4:20000#alice-SS" in uri

    json_stats = '{"stat": [{"name": "inbound>>>ss-alice>>>traffic>>>uplink", "value": "1500"}, {"name": "inbound>>>ss-alice>>>traffic>>>downlink", "value": "3500"}]}'
    parsed = parse_xray_stats_output(json_stats)
    assert parsed == {"alice": (1500, 3500)}

    ss_output = (
        "tcp ESTAB 0 0 10.0.0.1:20000 198.51.100.10:44444\n"
        "tcp ESTAB 0 0 10.0.0.1:20000 198.51.100.11:55555\n"
    )
    ips = parse_ss_socket_ips(ss_output, {20000: "alice"})
    assert ips == {"alice": {"198.51.100.10", "198.51.100.11"}}


def test_qr_and_subscription(db_setup):
    png = generate_qr_png("ss://test@1.2.3.4:20000")
    assert png.startswith(b"\x89PNG")
    ascii_qr = generate_qr_ascii("ss://test@1.2.3.4:20000")
    assert len(ascii_qr) > 10


@pytest.mark.asyncio
async def test_xray_config_and_monitor_enforcement(db_setup):
    alerts: list[str] = []

    async def capture_alert(msg: str):
        alerts.append(msg)

    async with get_session(db_setup) as session:
        u1, _ = await create_vpn_user(
            session,
            username="team",
            account_type=AccountType.MULTI,
            max_connections=4,
            traffic_limit_bytes=1000,
            days=10,
            protocols=[ProtocolType.SHADOWSOCKS],
        )
        u2, _ = await create_vpn_user(
            session,
            username="olduser",
            account_type=AccountType.SINGLE,
            expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
            protocols=[ProtocolType.SHADOWSOCKS],
        )

        # Build Xray config only includes active non-expired users
        cfg = build_xray_config([u1, u2])
        tags = [ib["tag"] for ib in cfg["inbounds"]]
        assert "ss-team" in tags
        assert "ss-olduser" not in tags

        # Subscription payload
        sub = build_subscription_payload(u1, server_host="1.2.3.4")
        assert len(sub) > 10

        # Trigger 85% quota warning on u1 and expiry on u2
        u1.traffic_used_bytes = 850
        await session.commit()

        with patch("vpnmgr.services.monitor.remove_ss_inbound_live", new=AsyncMock(return_value=True)):
            events = await enforce_user_limits(session, alert_cb=capture_alert)

        await session.refresh(u1)
        await session.refresh(u2)
        assert u1.quota_warned is True
        assert u2.status == UserStatus.EXPIRED
        assert len(events) == 2
        assert len(alerts) == 2
