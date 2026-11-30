"""FastAPI application, REST API endpoints, and Web Admin UI."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vpnmgr.core.config import settings
from vpnmgr.core.db import get_db_session, init_db
from vpnmgr.core.models import (
    AccountType,
    Admin,
    OvpnAuthMode,
    ProtocolType,
    UserStatus,
)
from vpnmgr.core.security import create_access_token, decode_access_token, verify_password
from vpnmgr.services.backup import create_backup
from vpnmgr.services.monitor import metrics_collector, monitor_loop
from vpnmgr.services.openvpn import (
    OpenVPNManagementClient,
    ensure_easyrsa_client_cert,
    render_ovpn_profile,
    revoke_easyrsa_client_cert,
)
from vpnmgr.services.subscription import (
    build_clash_yaml,
    build_subscription_payload,
    generate_qr_png,
    get_user_ss_uri,
    get_user_vless_uri,
)
from vpnmgr.services.telegram_bot import send_telegram_alert
from vpnmgr.services.user_service import (
    create_vpn_user,
    delete_vpn_user,
    get_connection_history,
    get_online_connections,
    get_user_by_sub_token,
    get_user_by_username,
    list_users,
    update_vpn_user,
)
from vpnmgr.services.xray_ss import add_ss_inbound_live, remove_ss_inbound_live, sync_xray_config_file

TEMPLATES_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
bearer_scheme = HTTPBearer(auto_error=False)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    stop_event = asyncio.Event()
    alert_cb = send_telegram_alert if settings.telegram_bot_token else None
    task = asyncio.create_task(monitor_loop(stop_event, alert_cb=alert_cb))
    try:
        yield
    finally:
        stop_event.set()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="vpnmgr Admin Panel", version="0.1.0", lifespan=lifespan)


async def get_current_admin(
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> Admin:
    if creds is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    username = decode_access_token(creds.credentials)
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    res = await session.execute(select(Admin).where(Admin.username == username))
    admin = res.scalar_one_or_none()
    if admin is None or not admin.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Admin not found")
    return admin


# --- Schemas ---


class LoginRequest(BaseModel):
    username: str
    password: str


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str | None = None
    account_type: AccountType = AccountType.SINGLE
    max_connections: int | None = Field(default=None, ge=0)
    traffic_limit_gb: float = Field(default=0, ge=0)
    days: int | None = Field(default=30, ge=0)
    protocols: list[ProtocolType] = Field(
        default_factory=lambda: [ProtocolType.OPENVPN, ProtocolType.SHADOWSOCKS, ProtocolType.VLESS]
    )
    ovpn_auth_mode: OvpnAuthMode = OvpnAuthMode.CERT_AND_PASS
    note: str = ""


class UpdateUserRequest(BaseModel):
    password: str | None = None
    account_type: AccountType | None = None
    max_connections: int | None = Field(default=None, ge=0)
    traffic_limit_gb: float | None = Field(default=None, ge=0)
    add_days: int | None = None
    clear_expiry: bool = False
    reset_traffic: bool = False
    status: UserStatus | None = None
    note: str | None = None


def _serialize_user(user, request_host: str | None = None) -> dict:
    host = settings.server_ip or settings.server_host
    return {
        "id": user.id,
        "username": user.username,
        "account_type": user.account_type.value,
        "max_connections": user.max_connections,
        "traffic_limit_bytes": user.traffic_limit_bytes,
        "traffic_used_bytes": user.traffic_used_bytes,
        "expires_at": user.expires_at.isoformat() if user.expires_at else None,
        "status": user.status.value,
        "sub_token": user.sub_token,
        "note": user.note,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "protocols": [
            {
                "protocol": c.protocol.value,
                "enabled": c.enabled,
                "ovpn_auth_mode": c.ovpn_auth_mode.value if c.ovpn_auth_mode else None,
                "ss_port": c.ss_port,
                "ss_method": c.ss_method,
            }
            for c in user.configs
        ],
        "ss_uri": get_user_ss_uri(user, server_host=host),
        "vless_uri": get_user_vless_uri(user, server_host=host),
    }


# --- Routes ---


@app.get("/", response_class=HTMLResponse)
async def index_page(request: Request):
    return templates.TemplateResponse(request, "index.html")


@app.post("/api/v1/auth/login")
async def login(
    body: LoginRequest,
    session: Annotated[AsyncSession, Depends(get_db_session)],
):
    res = await session.execute(select(Admin).where(Admin.username == body.username))
    admin = res.scalar_one_or_none()
    if admin is None or not verify_password(body.password, admin.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    token = create_access_token(admin.username)
    return {"access_token": token, "token_type": "bearer", "username": admin.username}


@app.get("/api/v1/metrics")
async def get_metrics(
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
):
    m = asdict(metrics_collector.collect())
    users = await list_users(session)
    online = await get_online_connections(session)
    m["total_users"] = len(users)
    m["active_users"] = sum(1 for u in users if u.status == UserStatus.ACTIVE)
    m["online_connections"] = len(online)
    m["server_host"] = settings.server_host
    return m


@app.get("/api/v1/users")
async def api_list_users(
    request: Request,
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    status_filter: UserStatus | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None),
):
    users = await list_users(session, status=status_filter, search=search)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "").split(":")[0] or settings.server_host
    return [_serialize_user(u, request_host=host) for u in users]


@app.post("/api/v1/users", status_code=status.HTTP_201_CREATED)
async def api_create_user(
    request: Request,
    body: CreateUserRequest,
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
):
    quota_bytes = int(body.traffic_limit_gb * (1024**3)) if body.traffic_limit_gb > 0 else 0
    days = body.days if body.days and body.days > 0 else None
    try:
        user, raw_pw = await create_vpn_user(
            session,
            username=body.username,
            password=body.password,
            account_type=body.account_type,
            max_connections=body.max_connections,
            traffic_limit_bytes=quota_bytes,
            days=days,
            protocols=body.protocols,
            ovpn_auth_mode=body.ovpn_auth_mode,
            note=body.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    if ProtocolType.OPENVPN in body.protocols and body.ovpn_auth_mode != OvpnAuthMode.PASS_ONLY:
        await ensure_easyrsa_client_cert(user.username)
    ss_cfg = next((c for c in user.configs if c.protocol == ProtocolType.SHADOWSOCKS), None)
    if ss_cfg:
        await add_ss_inbound_live(user.username, ss_cfg)
    if ProtocolType.VLESS in body.protocols:
        all_active_users = await list_users(session)
        await sync_xray_config_file(all_active_users)

    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "").split(":")[0] or settings.server_host
    data = _serialize_user(user, request_host=host)
    data["raw_password"] = raw_pw
    return data


@app.patch("/api/v1/users/{username}")
async def api_update_user(
    request: Request,
    username: str,
    body: UpdateUserRequest,
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
):
    user = await get_user_by_username(session, username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    quota_bytes = (
        int(body.traffic_limit_gb * (1024**3))
        if body.traffic_limit_gb is not None
        else None
    )
    updated = await update_vpn_user(
        session,
        user,
        password=body.password,
        account_type=body.account_type,
        max_connections=body.max_connections,
        traffic_limit_bytes=quota_bytes,
        add_days=body.add_days,
        clear_expiry=body.clear_expiry,
        reset_traffic=body.reset_traffic,
        status=body.status,
        note=body.note,
    )
    if updated.status == UserStatus.DISABLED:
        await OpenVPNManagementClient().kill_user(username)
        await remove_ss_inbound_live(username)
    elif updated.status == UserStatus.ACTIVE:
        ss_cfg = next((c for c in updated.configs if c.protocol == ProtocolType.SHADOWSOCKS), None)
        if ss_cfg:
            await add_ss_inbound_live(updated.username, ss_cfg)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "").split(":")[0] or settings.server_host
    return _serialize_user(updated, request_host=host)


@app.delete("/api/v1/users/{username}")
async def api_delete_user(
    username: str,
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
):
    user = await get_user_by_username(session, username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    await OpenVPNManagementClient().kill_user(username)
    await remove_ss_inbound_live(username)
    await revoke_easyrsa_client_cert(username)
    await delete_vpn_user(session, user)
    return {"deleted": username}


@app.post("/api/v1/users/{username}/kick")
async def api_kick_user(
    username: str,
    _admin: Annotated[Admin, Depends(get_current_admin)],
):
    killed = await OpenVPNManagementClient().kill_user(username)
    return {"username": username, "openvpn_killed": killed}


@app.get("/api/v1/users/{username}/ovpn")
async def api_download_ovpn(
    username: str,
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    proto: str = Query(default=settings.ovpn_default_proto, pattern="^(udp|tcp)$"),
):
    user = await get_user_by_username(session, username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    ovpn_cfg = next((c for c in user.configs if c.protocol == ProtocolType.OPENVPN), None)
    if not ovpn_cfg:
        raise HTTPException(status_code=404, detail="OpenVPN not enabled for user")
    port = settings.ovpn_port_udp if proto == "udp" else settings.ovpn_port_tcp
    mode = ovpn_cfg.ovpn_auth_mode or OvpnAuthMode.CERT_AND_PASS
    cert_cn = ovpn_cfg.ovpn_cert_cn or user.username
    if mode != OvpnAuthMode.PASS_ONLY:
        await ensure_easyrsa_client_cert(cert_cn)
    host = settings.server_ip or settings.server_host
    content = render_ovpn_profile(
        server_host=host,
        port=port,
        proto=proto,
        auth_mode=mode,
        cert_cn=cert_cn,
    )
    return Response(
        content=content,
        media_type="application/x-openvpn-profile",
        headers={"Content-Disposition": f'attachment; filename="{username}-{proto}.ovpn"'},
    )


@app.get("/api/v1/users/{username}/clash")
async def api_download_clash(
    username: str,
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
):
    user = await get_user_by_username(session, username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    content = build_clash_yaml(user)
    return Response(
        content=content,
        media_type="application/x-yaml",
        headers={"Content-Disposition": f'attachment; filename="{username}-clash.yaml"'},
    )


@app.get("/api/v1/users/{username}/qr")
async def api_user_qr(
    username: str,
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    proto: str = Query(default="vless", pattern="^(vless|ss)$"),
):
    user = await get_user_by_username(session, username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    uri = get_user_vless_uri(user) if proto == "vless" else get_user_ss_uri(user)
    if not uri:
        uri = get_user_ss_uri(user) or get_user_vless_uri(user)
    if not uri:
        raise HTTPException(status_code=404, detail="No URI available for user")
    png = generate_qr_png(uri)
    return Response(content=png, media_type="image/png")


@app.get("/api/v1/online")
async def api_online(
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
):
    rows = await get_online_connections(session)
    return [
        {
            "id": r.id,
            "user_id": r.user_id,
            "protocol": r.protocol.value,
            "client_ip": r.client_ip,
            "virtual_ip": r.virtual_ip,
            "connected_at": r.connected_at.isoformat(),
            "bytes_up": r.bytes_up,
            "bytes_down": r.bytes_down,
        }
        for r in rows
    ]


@app.get("/api/v1/history")
async def api_history(
    _admin: Annotated[Admin, Depends(get_current_admin)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    username: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
):
    uid = None
    if username:
        u = await get_user_by_username(session, username)
        if not u:
            return []
        uid = u.id
    rows = await get_connection_history(session, user_id=uid, limit=limit)
    return [
        {
            "id": r.id,
            "user_id": r.user_id,
            "protocol": r.protocol.value,
            "client_ip": r.client_ip,
            "virtual_ip": r.virtual_ip,
            "connected_at": r.connected_at.isoformat(),
            "disconnected_at": r.disconnected_at.isoformat() if r.disconnected_at else None,
            "bytes_up": r.bytes_up,
            "bytes_down": r.bytes_down,
            "disconnect_reason": r.disconnect_reason,
        }
        for r in rows
    ]


@app.get("/api/v1/backup")
async def api_backup(_admin: Annotated[Admin, Depends(get_current_admin)]):
    archive = create_backup()
    return FileResponse(archive, filename=archive.name, media_type="application/gzip")


@app.get("/sub/{token}", response_class=PlainTextResponse)
async def public_subscription(
    token: str,
    session: Annotated[AsyncSession, Depends(get_db_session)],
    format: str | None = Query(default=None),
):
    user = await get_user_by_sub_token(session, token)
    if not user or user.status != UserStatus.ACTIVE:
        raise HTTPException(status_code=404, detail="Subscription not found or inactive")
    if format == "clash":
        return Response(content=build_clash_yaml(user), media_type="application/x-yaml")
    return build_subscription_payload(user)
