"""QR Code and unified client Subscription generation."""

from __future__ import annotations

import base64
import io
import qrcode

from vpnmgr.core.config import settings
from vpnmgr.core.models import ProtocolType, VPNUser
from vpnmgr.services.xray_ss import build_ss_uri, build_vless_uri


def get_user_vless_uri(user: VPNUser, server_host: str | None = None) -> str | None:
    host = server_host or settings.server_ip or settings.server_host
    vless_cfg = next(
        (c for c in user.configs if c.protocol == ProtocolType.VLESS and c.enabled),
        None,
    )
    if vless_cfg is None or not vless_cfg.vless_uuid:
        return None
    return build_vless_uri(
        host=host,
        port=settings.vless_port,
        uuid_str=vless_cfg.vless_uuid,
        tag=f"{user.username}-Reality",
    )


def generate_qr_png(data: str) -> bytes:
    """Generate a PNG QR code image for a URI or config string."""
    qr = qrcode.QRCode(border=2, box_size=8)
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate_qr_ascii(data: str) -> str:
    """Generate an ASCII QR code suitable for terminal output."""
    qr = qrcode.QRCode(border=1)
    qr.add_data(data)
    qr.make(fit=True)
    buf = io.StringIO()
    qr.print_ascii(out=buf, invert=True)
    return buf.getvalue()


def get_user_ss_uri(user: VPNUser, server_host: str | None = None) -> str | None:
    host = server_host or settings.server_ip or settings.server_host
    ss_cfg = next(
        (c for c in user.configs if c.protocol == ProtocolType.SHADOWSOCKS and c.enabled),
        None,
    )
    if ss_cfg is None or not ss_cfg.ss_port or not ss_cfg.ss_password:
        return None
    return build_ss_uri(
        host=host,
        port=ss_cfg.ss_port,
        method=ss_cfg.ss_method or settings.ss_default_method,
        password=ss_cfg.ss_password,
        tag=f"{user.username}-SS",
    )


def build_clash_yaml(user: VPNUser, server_host: str | None = None) -> str:
    """Generate a ready-to-use Clash.Meta / Mihomo / Clash Verge YAML config."""
    host = server_host or settings.server_ip or settings.server_host
    proxies = []
    proxy_names = []

    # Check VLESS Reality
    vless_cfg = next(
        (c for c in user.configs if c.protocol == ProtocolType.VLESS and c.enabled),
        None,
    )
    if vless_cfg and vless_cfg.vless_uuid:
        server_name = settings.reality_server_names.split(",")[0].strip()
        short_id = settings.reality_short_ids.split(",")[0].strip()
        p_name = f"{user.username}-VLESS-Reality"
        proxies.append(f"""  - name: "{p_name}"
    type: vless
    server: {host}
    port: {settings.vless_port}
    uuid: {vless_cfg.vless_uuid}
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: {server_name}
    reality-opts:
      public-key: {settings.reality_public_key}
      short-id: {short_id}
    client-fingerprint: chrome""")
        proxy_names.append(f'"{p_name}"')

    # Check Shadowsocks
    ss_cfg = next(
        (c for c in user.configs if c.protocol == ProtocolType.SHADOWSOCKS and c.enabled),
        None,
    )
    if ss_cfg and ss_cfg.ss_port and ss_cfg.ss_password:
        p_name = f"{user.username}-Shadowsocks"
        proxies.append(f"""  - name: "{p_name}"
    type: ss
    server: {host}
    port: {ss_cfg.ss_port}
    cipher: {ss_cfg.ss_method or settings.ss_default_method}
    password: "{ss_cfg.ss_password}"
    udp: true""")
        proxy_names.append(f'"{p_name}"')

    if not proxies:
        return "# No proxies enabled for this user."

    proxies_block = "\n".join(proxies)
    proxy_list_block = "\n      - ".join(proxy_names)

    return f"""port: 7890
socks-port: 7891
allow-lan: false
mode: rule
log-level: info
unified-delay: true

dns:
  enable: true
  ipv6: false
  nameserver:
    - 1.1.1.1
    - 8.8.8.8

proxies:
{proxies_block}

proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - {proxy_list_block}
      - DIRECT

rules:
  - MATCH,PROXY
"""


def build_subscription_payload(user: VPNUser, server_host: str | None = None) -> str:
    """Build base64-encoded subscription payload compatible with v2rayNG/Shadowrocket/Streisand."""
    uris: list[str] = []
    host = server_host or settings.server_ip or settings.server_host
    vless_uri = get_user_vless_uri(user, server_host=host)
    if vless_uri:
        uris.append(vless_uri)
    ss_uri = get_user_ss_uri(user, server_host=host)
    if ss_uri:
        uris.append(ss_uri)
    raw = "\n".join(uris)
    return base64.b64encode(raw.encode("utf-8")).decode("ascii")
