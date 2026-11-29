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
