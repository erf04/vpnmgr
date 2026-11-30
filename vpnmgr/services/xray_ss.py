"""Xray-core Shadowsocks management: config generation, dynamic API, stats, and SS:// URI."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
import re
import tempfile
from typing import Any
from urllib.parse import quote

from vpnmgr.core.config import settings
from vpnmgr.core.models import ProtocolType, UserProtocolConfig, UserStatus, VPNUser


def build_ss_uri(
    *,
    host: str,
    port: int,
    method: str,
    password: str,
    tag: str,
) -> str:
    """Build a SIP002-compliant ss:// URI."""
    userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
    return f"ss://{userinfo}@{host}:{port}#{quote(tag)}"


def build_ss_inbound(username: str, cfg: UserProtocolConfig) -> dict[str, Any]:
    """Build a single Xray Shadowsocks inbound object."""
    return {
        "tag": f"ss-{username}",
        "listen": "0.0.0.0",
        "port": cfg.ss_port,
        "protocol": "shadowsocks",
        "settings": {
            "method": cfg.ss_method or settings.ss_default_method,
            "password": cfg.ss_password or "",
            "network": "tcp,udp",
        },
        "sniffing": {
            "enabled": True,
            "destOverride": ["http", "tls"],
        },
    }


def build_vless_uri(
    *,
    host: str,
    port: int,
    uuid_str: str,
    tag: str,
    sni: str | None = None,
    pbk: str | None = None,
    sid: str | None = None,
) -> str:
    """Build a standard VLESS+Reality URI."""
    public_key = pbk or settings.reality_public_key
    short_id = sid or settings.reality_short_ids.split(",")[0]
    server_name = sni or settings.reality_server_names.split(",")[0].strip()
    return (
        f"vless://{uuid_str}@{host}:{port}?"
        f"encryption=none&flow=xtls-rprx-vision&security=reality&sni={server_name}"
        f"&fp=chrome&pbk={public_key}&sid={short_id}&type=tcp#{quote(tag)}"
    )


def build_vless_inbound(vless_clients: list[dict[str, str]]) -> dict[str, Any]:
    """Build single VLESS Reality inbound for Xray-core."""
    server_names = [s.strip() for s in settings.reality_server_names.split(",") if s.strip()]
    short_ids = [s.strip() for s in settings.reality_short_ids.split(",") if s.strip()]
    return {
        "tag": "vless-in",
        "listen": "0.0.0.0",
        "port": settings.vless_port,
        "protocol": "vless",
        "settings": {
            "clients": vless_clients,
            "decryption": "none",
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "show": False,
                "dest": settings.reality_dest,
                "xver": 0,
                "serverNames": server_names,
                "privateKey": settings.reality_private_key,
                "shortIds": short_ids,
            },
        },
        "sniffing": {
            "enabled": True,
            "destOverride": ["http", "tls"],
        },
    }


def build_xray_config(users: list[VPNUser]) -> dict[str, Any]:
    """Build complete Xray-core config.json from active Shadowsocks & VLESS users."""
    api_host, api_port_str = settings.xray_api_addr.split(":", 1)
    inbounds: list[dict[str, Any]] = [
        {
            "tag": "api",
            "listen": api_host,
            "port": int(api_port_str),
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
        }
    ]

    vless_clients: list[dict[str, str]] = []

    for user in users:
        if user.status != UserStatus.ACTIVE or user.is_expired or user.is_quota_exceeded:
            continue
        # Shadowsocks
        ss_cfg = next(
            (c for c in user.configs if c.protocol == ProtocolType.SHADOWSOCKS and c.enabled),
            None,
        )
        if ss_cfg and ss_cfg.ss_port:
            inbounds.append(build_ss_inbound(user.username, ss_cfg))

        # VLESS
        vless_cfg = next(
            (c for c in user.configs if c.protocol == ProtocolType.VLESS and c.enabled),
            None,
        )
        if vless_cfg and vless_cfg.vless_uuid:
            vless_clients.append({
                "id": vless_cfg.vless_uuid,
                "flow": "xtls-rprx-vision",
                "email": f"{user.username}@vpnmgr",
            })

    if vless_clients:
        inbounds.append(build_vless_inbound(vless_clients))

    return {
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {
            "tag": "api",
            "services": ["HandlerService", "StatsService"],
        },
        "policy": {
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
            }
        },
        "inbounds": inbounds,
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["api"],
                    "outboundTag": "api",
                }
            ]
        },
    }


def write_xray_config(users: list[VPNUser], path: Path | None = None) -> Path:
    target = path or settings.xray_config_path
    target.parent.mkdir(parents=True, exist_ok=True)
    cfg = build_xray_config(users)
    target.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return target


async def sync_xray_config_file(users: list[VPNUser]) -> bool:
    """Rewrite config.json with current active users and reload/restart xray if installed."""
    try:
        write_xray_config(users)
        proc = await asyncio.create_subprocess_exec(
            "systemctl", "restart", "xray",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await proc.communicate()
        return proc.returncode == 0
    except Exception:
        return False


async def _run_xray_api(*args: str) -> tuple[int, str, str]:
    if not settings.xray_bin.exists():
        return 1, "", "xray binary not found"
    proc = await asyncio.create_subprocess_exec(
        str(settings.xray_bin),
        "api",
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate()
    return proc.returncode or 0, out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")


async def add_ss_inbound_live(username: str, cfg: UserProtocolConfig) -> bool:
    """Dynamically add a Shadowsocks inbound to running Xray via gRPC API."""
    if not cfg.ss_port:
        return False
    inbound_doc = {"inbounds": [build_ss_inbound(username, cfg)]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
        json.dump(inbound_doc, tmp)
        tmp_path = tmp.name
    try:
        rc, _, _ = await _run_xray_api("adi", f"--server={settings.xray_api_addr}", tmp_path)
        return rc == 0
    finally:
        Path(tmp_path).unlink(missing_ok=True)


async def remove_ss_inbound_live(username: str) -> bool:
    """Dynamically remove a Shadowsocks inbound from running Xray."""
    rc, _, _ = await _run_xray_api("rmi", f"--server={settings.xray_api_addr}", f"ss-{username}")
    return rc == 0


def parse_xray_stats_output(raw_output: str) -> dict[str, tuple[int, int]]:
    """Parse `xray api statsquery` output into {username: (uplink, downlink)}."""
    usage: dict[str, list[int]] = {}
    # Supports JSON or text lines like: inbound>>>ss-alice>>>traffic>>>uplink: 12345
    try:
        data = json.loads(raw_output)
        for item in data.get("stat", []):
            name = item.get("name", "")
            val = int(item.get("value", 0))
            _accumulate_stat(name, val, usage)
        return {k: (v[0], v[1]) for k, v in usage.items()}
    except Exception:
        pass

    pattern = re.compile(r"inbound>>>ss-([^>]+)>>>traffic>>>(uplink|downlink)\s*[:=]\s*(\d+)")
    for match in pattern.finditer(raw_output):
        user, direction, val_str = match.group(1), match.group(2), match.group(3)
        bucket = usage.setdefault(user, [0, 0])
        if direction == "uplink":
            bucket[0] += int(val_str)
        else:
            bucket[1] += int(val_str)
    return {k: (v[0], v[1]) for k, v in usage.items()}


def _accumulate_stat(name: str, val: int, usage: dict[str, list[int]]) -> None:
    if not name.startswith("inbound>>>ss-"):
        return
    parts = name.split(">>>")
    if len(parts) != 4:
        return
    username = parts[1].removeprefix("ss-")
    direction = parts[3]
    bucket = usage.setdefault(username, [0, 0])
    if direction == "uplink":
        bucket[0] += val
    elif direction == "downlink":
        bucket[1] += val


async def query_and_reset_ss_stats() -> dict[str, tuple[int, int]]:
    """Query Xray StatsService and reset counters atomically."""
    rc, out, _ = await _run_xray_api(
        "statsquery",
        f"--server={settings.xray_api_addr}",
        "-pattern=inbound>>>ss-",
        "-reset",
    )
    if rc != 0:
        return {}
    return parse_xray_stats_output(out)


def parse_ss_socket_ips(raw_ss_output: str, port_to_user: dict[int, str]) -> dict[str, set[str]]:
    """Parse `ss -H -tun` / `ss -H -tn state established` output to map username -> active client IPs."""
    result: dict[str, set[str]] = {}
    for line in raw_ss_output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        # Extract the two address:port columns (last two tokens containing ':')
        addr_tokens = [p for p in parts if ":" in p]
        if len(addr_tokens) < 2:
            continue
        local_addr, peer_addr = addr_tokens[-2], addr_tokens[-1]
        try:
            local_port = int(local_addr.rsplit(":", 1)[-1])
        except ValueError:
            continue
        username = port_to_user.get(local_port)
        if not username:
            continue
        peer_ip = peer_addr.rsplit(":", 1)[0].strip("[]")
        if peer_ip and peer_ip not in ("127.0.0.1", "::1", "*"):
            result.setdefault(username, set()).add(peer_ip)
    return result


async def get_active_ss_client_ips(port_to_user: dict[int, str]) -> dict[str, set[str]]:
    """Inspect active TCP/UDP connections on Shadowsocks ports via `ss`."""
    if not port_to_user:
        return {}
    try:
        proc = await asyncio.create_subprocess_exec(
            "ss",
            "-H",
            "-tn",
            "state",
            "established",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, _ = await proc.communicate()
        return parse_ss_socket_ips(out.decode("utf-8", errors="replace"), port_to_user)
    except Exception:
        return {}
