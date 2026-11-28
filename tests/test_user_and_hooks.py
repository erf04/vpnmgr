"""Tests for user service, OpenVPN hooks, management parser, and .ovpn rendering."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest

from vpnmgr.core.db import get_session, init_db, reset_engine
from vpnmgr.core.models import AccountType, OvpnAuthMode, ProtocolType, UserStatus
from vpnmgr.services.openvpn import (
    handle_auth_verify,
    handle_client_connect,
    handle_client_disconnect,
    parse_management_status2,
    render_ovpn_profile,
)
from vpnmgr.services.user_service import (
    create_vpn_user,
    format_bytes,
    get_connection_history,
    parse_size_to_bytes,
    update_vpn_user,
)


@pytest.fixture
async def db_setup(tmp_path):
    reset_engine()
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"
    await init_db(db_url)
    yield db_url
    reset_engine()


def test_size_parsing_and_formatting():
    assert parse_size_to_bytes("10G") == 10 * 1024**3
    assert parse_size_to_bytes("512M") == 512 * 1024**2
    assert parse_size_to_bytes("0") == 0
    assert format_bytes(1024**3) == "1.00 GB"


def test_parse_management_status2():
    sample = (
        "TITLE,OpenVPN 2.6\n"
        "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6,"
        "Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID\n"
        "CLIENT_LIST,alice,1.2.3.4:55123,10.8.0.2,,1024,2048,2026-11-28 10:00:00,1700000000,alice,42\n"
        "END\n"
    )
    sessions = parse_management_status2(sample)
    assert len(sessions) == 1
    assert sessions[0].username == "alice"
    assert sessions[0].real_address == "1.2.3.4:55123"
    assert sessions[0].bytes_received == 1024
    assert sessions[0].bytes_sent == 2048
    assert sessions[0].client_id == "42"


def test_render_ovpn_profile():
    ovpn = render_ovpn_profile(
        server_host="203.0.113.10",
        port=1194,
        proto="udp",
        auth_mode=OvpnAuthMode.CERT_AND_PASS,
        ca_pem="CA_DATA",
        cert_pem="CERT_DATA",
        key_pem="KEY_DATA",
        tls_crypt_pem="TC_DATA",
    )
    assert "remote 203.0.113.10 1194" in ovpn
    assert "auth-user-pass" in ovpn
    assert "<ca>\nCA_DATA\n</ca>" in ovpn
    assert "<cert>\nCERT_DATA\n</cert>" in ovpn
    assert "<tls-crypt>\nTC_DATA\n</tls-crypt>" in ovpn


@pytest.mark.asyncio
async def test_user_lifecycle_and_openvpn_hooks(db_setup):
    async with get_session(db_setup) as session:
        user, raw_pw = await create_vpn_user(
            session,
            username="alice",
            account_type=AccountType.SINGLE,
            traffic_limit_bytes=1000,
            days=10,
            protocols=[ProtocolType.OPENVPN, ProtocolType.SHADOWSOCKS],
        )
        assert user.max_connections == 1
        assert len(user.configs) == 2

        # Wrong password rejected
        ok, reason = await handle_auth_verify(session, "alice", "wrongpass")
        assert not ok
        assert "invalid" in reason

        # Correct password accepted
        ok, _ = await handle_auth_verify(session, "alice", raw_pw)
        assert ok

        # Connect 1st session -> max_connections (1) reached
        await handle_client_connect(
            session, username="alice", client_ip="198.51.100.5", virtual_ip="10.8.0.2"
        )
        ok, reason = await handle_auth_verify(session, "alice", raw_pw)
        assert not ok
        assert "max concurrent connections" in reason

        # Disconnect records traffic (600 + 500 = 1100 > 1000 quota)
        await handle_client_disconnect(
            session,
            username="alice",
            client_ip="198.51.100.5",
            bytes_received=600,
            bytes_sent=500,
        )
        await session.refresh(user)
        assert user.traffic_used_bytes == 1100
        assert user.is_quota_exceeded

        # Quota exceeded blocks next auth
        ok, reason = await handle_auth_verify(session, "alice", raw_pw)
        assert not ok
        assert "quota" in reason

        # Reset traffic & verify history
        await update_vpn_user(session, user, reset_traffic=True)
        ok, _ = await handle_auth_verify(session, "alice", raw_pw)
        assert ok

        history = await get_connection_history(session, user_id=user.id)
        assert len(history) == 1
        assert history[0].bytes_up == 600
        assert history[0].bytes_down == 500
