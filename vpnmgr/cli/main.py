"""vpnmgr command-line interface (Typer + Rich)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table
from sqlalchemy import select
import typer

from vpnmgr.core.config import settings
from vpnmgr.core.db import get_session, init_db
from vpnmgr.core.models import (
    AccountType,
    Admin,
    OvpnAuthMode,
    ProtocolType,
    UserStatus,
)
from vpnmgr.core.security import hash_password
from vpnmgr.services.backup import create_backup
from vpnmgr.services.monitor import metrics_collector
from vpnmgr.services.openvpn import (
    OpenVPNManagementClient,
    ensure_easyrsa_client_cert,
    handle_auth_verify,
    handle_client_connect,
    handle_client_disconnect,
    render_ovpn_profile,
    revoke_easyrsa_client_cert,
)
from vpnmgr.services.subscription import generate_qr_ascii, get_user_ss_uri, get_user_vless_uri
from vpnmgr.services.user_service import (
    create_vpn_user,
    delete_vpn_user,
    format_bytes,
    get_connection_history,
    get_online_connections,
    get_user_by_username,
    list_users,
    parse_size_to_bytes,
    update_vpn_user,
)
from vpnmgr.services.xray_ss import add_ss_inbound_live, remove_ss_inbound_live, sync_xray_config_file

app = typer.Typer(help="vpnmgr - Multi-protocol VPN Manager (OpenVPN + Shadowsocks/Xray)")
user_app = typer.Typer(help="Manage VPN users (single-user / multi-user)")
admin_app = typer.Typer(help="Manage panel administrators")
backup_app = typer.Typer(help="Database and PKI backups")
hook_app = typer.Typer(help="Internal OpenVPN hook handlers", hidden=True)

app.add_typer(user_app, name="user")
app.add_typer(admin_app, name="admin")
app.add_typer(backup_app, name="backup")
app.add_typer(hook_app, name="hook")

console = Console()


def _run(coro):
    return asyncio.run(coro)


@user_app.command("create")
def user_create(
    username: str = typer.Argument(..., help="Unique username"),
    account_type: AccountType = typer.Option(AccountType.SINGLE, "--type", help="single or multi"),
    max_connections: Optional[int] = typer.Option(None, "--max-conn", help="Max concurrent connections (0=unlimited)"),
    quota: str = typer.Option("0", "--quota", help="Traffic limit e.g. 50G, 500M, or 0 for unlimited"),
    days: Optional[int] = typer.Option(30, "--days", help="Validity in days (0 for no expiry)"),
    protocols: str = typer.Option("openvpn,shadowsocks,vless", "--protocols", help="Comma-separated protocols"),
    ovpn_mode: OvpnAuthMode = typer.Option(OvpnAuthMode.CERT_AND_PASS, "--ovpn-mode", help="cert_and_pass|cert_only|pass_only"),
    password: Optional[str] = typer.Option(None, "--password", help="Custom password (auto-generated if omitted)"),
    note: str = typer.Option("", "--note", help="Optional note"),
) -> None:
    """Create a new VPN user."""
    proto_list: list[ProtocolType] = []
    for p in protocols.split(","):
        p_clean = p.strip().lower()
        if p_clean:
            proto_list.append(ProtocolType(p_clean))
    quota_bytes = parse_size_to_bytes(quota)
    valid_days = days if days and days > 0 else None

    async def _exec():
        await init_db()
        async with get_session() as session:
            user, raw_pw = await create_vpn_user(
                session,
                username=username,
                password=password,
                account_type=account_type,
                max_connections=max_connections,
                traffic_limit_bytes=quota_bytes,
                days=valid_days,
                protocols=proto_list,
                ovpn_auth_mode=ovpn_mode,
                note=note,
            )
            if ProtocolType.OPENVPN in proto_list and ovpn_mode != OvpnAuthMode.PASS_ONLY:
                await ensure_easyrsa_client_cert(user.username)
            ss_cfg = next((c for c in user.configs if c.protocol == ProtocolType.SHADOWSOCKS), None)
            if ss_cfg:
                await add_ss_inbound_live(user.username, ss_cfg)
            if ProtocolType.VLESS in proto_list:
                all_active_users = await list_users(session)
                await sync_xray_config_file(all_active_users)
            return user, raw_pw

    try:
        user, raw_pw = _run(_exec())
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)

    console.print(f"[green]Created user:[/green] {user.username}")
    console.print(f"  Type: {user.account_type.value} | Max Conn: {user.max_connections}")
    console.print(f"  Password: [bold]{raw_pw}[/bold]")
    console.print(f"  Quota: {format_bytes(user.traffic_limit_bytes) if user.traffic_limit_bytes else 'Unlimited'}")
    console.print(f"  Expires: {user.expires_at.strftime('%Y-%m-%d %H:%M UTC') if user.expires_at else 'Never'}")
    ss_uri = get_user_ss_uri(user)
    if ss_uri:
        console.print(f"  Shadowsocks URI: [cyan]{ss_uri}[/cyan]")
    vless_uri = get_user_vless_uri(user)
    if vless_uri:
        console.print(f"  VLESS URI: [cyan]{vless_uri}[/cyan]")


@user_app.command("list")
def user_list(
    status: Optional[UserStatus] = typer.Option(None, "--status", help="Filter by status"),
    search: Optional[str] = typer.Option(None, "--search", help="Filter by username"),
) -> None:
    """List all VPN users."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            return await list_users(session, status=status, search=search)

    users = _run(_exec())
    table = Table(title="VPN Users")
    table.add_column("Username", style="bold")
    table.add_column("Type")
    table.add_column("Status")
    table.add_column("Max Conn")
    table.add_column("Used / Limit")
    table.add_column("Expires")
    table.add_column("Protocols")

    for u in users:
        limit = format_bytes(u.traffic_limit_bytes) if u.traffic_limit_bytes else "∞"
        exp = u.expires_at.strftime("%Y-%m-%d") if u.expires_at else "Never"
        protos = ",".join(c.protocol.value for c in u.configs if c.enabled)
        table.add_row(
            u.username,
            u.account_type.value,
            u.status.value,
            str(u.max_connections),
            f"{format_bytes(u.traffic_used_bytes)} / {limit}",
            exp,
            protos,
        )
    console.print(table)


@user_app.command("info")
def user_info(username: str = typer.Argument(...)) -> None:
    """Show detailed information for a user."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            return await get_user_by_username(session, username)

    user = _run(_exec())
    if not user:
        console.print(f"[red]User '{username}' not found.[/red]")
        raise typer.Exit(1)

    limit = format_bytes(user.traffic_limit_bytes) if user.traffic_limit_bytes else "Unlimited"
    console.print(f"[bold]{user.username}[/bold] ({user.status.value})")
    console.print(f"  Account Type: {user.account_type.value} | Max Connections: {user.max_connections}")
    console.print(f"  Traffic: {format_bytes(user.traffic_used_bytes)} / {limit}")
    console.print(f"  Expires: {user.expires_at.isoformat() if user.expires_at else 'Never'}")
    console.print(f"  Subscription Token: {user.sub_token}")
    ss_uri = get_user_ss_uri(user)
    if ss_uri:
        console.print(f"  Shadowsocks URI: {ss_uri}")


@user_app.command("update")
def user_update(
    username: str = typer.Argument(...),
    quota: Optional[str] = typer.Option(None, "--quota", help="New traffic limit e.g. 100G or 0"),
    add_days: Optional[int] = typer.Option(None, "--add-days", help="Extend expiry by N days"),
    max_connections: Optional[int] = typer.Option(None, "--max-conn", help="Max concurrent connections"),
    reset_traffic: bool = typer.Option(False, "--reset-traffic", help="Reset used traffic to 0"),
    password: Optional[str] = typer.Option(None, "--password", help="New password"),
) -> None:
    """Update user limits, expiry, or password."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            user = await get_user_by_username(session, username)
            if not user:
                return None
            quota_bytes = parse_size_to_bytes(quota) if quota is not None else None
            return await update_vpn_user(
                session,
                user,
                password=password,
                max_connections=max_connections,
                traffic_limit_bytes=quota_bytes,
                add_days=add_days,
                reset_traffic=reset_traffic,
            )

    updated = _run(_exec())
    if not updated:
        console.print(f"[red]User '{username}' not found.[/red]")
        raise typer.Exit(1)
    console.print(f"[green]Updated user '{updated.username}'.[/green]")


@user_app.command("enable")
def user_enable(username: str = typer.Argument(...)) -> None:
    """Enable a disabled user."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            user = await get_user_by_username(session, username)
            if not user:
                return None
            await update_vpn_user(session, user, status=UserStatus.ACTIVE)
            ss_cfg = next((c for c in user.configs if c.protocol == ProtocolType.SHADOWSOCKS), None)
            if ss_cfg:
                await add_ss_inbound_live(user.username, ss_cfg)
            return user

    if not _run(_exec()):
        console.print(f"[red]User '{username}' not found.[/red]")
        raise typer.Exit(1)
    console.print(f"[green]Enabled '{username}'.[/green]")


@user_app.command("disable")
def user_disable(username: str = typer.Argument(...)) -> None:
    """Disable a user and disconnect active sessions."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            user = await get_user_by_username(session, username)
            if not user:
                return None
            await update_vpn_user(session, user, status=UserStatus.DISABLED)
            await OpenVPNManagementClient().kill_user(username)
            await remove_ss_inbound_live(username)
            return user

    if not _run(_exec()):
        console.print(f"[red]User '{username}' not found.[/red]")
        raise typer.Exit(1)
    console.print(f"[yellow]Disabled '{username}'.[/yellow]")


@user_app.command("delete")
def user_delete(username: str = typer.Argument(...)) -> None:
    """Delete a user and revoke their credentials."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            user = await get_user_by_username(session, username)
            if not user:
                return False
            await OpenVPNManagementClient().kill_user(username)
            await remove_ss_inbound_live(username)
            await revoke_easyrsa_client_cert(username)
            await delete_vpn_user(session, user)
            return True

    if not _run(_exec()):
        console.print(f"[red]User '{username}' not found.[/red]")
        raise typer.Exit(1)
    console.print(f"[green]Deleted '{username}'.[/green]")


@user_app.command("export")
def user_export(
    username: str = typer.Argument(...),
    fmt: str = typer.Option("ss", "--format", help="ovpn | ss | qr | json"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Optional output file path"),
) -> None:
    """Export client configuration (.ovpn, ss:// URI, QR code, or JSON)."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            return await get_user_by_username(session, username)

    user = _run(_exec())
    if not user:
        console.print(f"[red]User '{username}' not found.[/red]")
        raise typer.Exit(1)

    fmt_l = fmt.lower()
    if fmt_l == "ovpn":
        ovpn_cfg = next((c for c in user.configs if c.protocol == ProtocolType.OPENVPN), None)
        mode = ovpn_cfg.ovpn_auth_mode if ovpn_cfg and ovpn_cfg.ovpn_auth_mode else OvpnAuthMode.PASS_ONLY
        proto = settings.ovpn_default_proto
        port = settings.ovpn_port_tcp if proto == "tcp" else settings.ovpn_port_udp
        host = settings.server_ip or settings.server_host
        content = render_ovpn_profile(
            server_host=host,
            port=port,
            proto=proto,
            auth_mode=mode,
            cert_cn=ovpn_cfg.ovpn_cert_cn if ovpn_cfg else None,
        )
        if output:
            output.write_text(content, encoding="utf-8")
            console.print(f"[green]Saved .ovpn to {output}[/green]")
        else:
            typer.echo(content)
    elif fmt_l == "ss":
        uri = get_user_ss_uri(user)
        if not uri:
            console.print("[red]Shadowsocks not enabled for this user.[/red]")
            raise typer.Exit(1)
        typer.echo(uri)
    elif fmt_l == "qr":
        uri = get_user_ss_uri(user)
        if not uri:
            console.print("[red]Shadowsocks not enabled for this user.[/red]")
            raise typer.Exit(1)
        typer.echo(generate_qr_ascii(uri))
    elif fmt_l == "json":
        payload = {
            "username": user.username,
            "account_type": user.account_type.value,
            "max_connections": user.max_connections,
            "ss_uri": get_user_ss_uri(user),
            "sub_token": user.sub_token,
        }
        typer.echo(json.dumps(payload, indent=2))
    else:
        console.print(f"[red]Unknown format '{fmt}'[/red]")
        raise typer.Exit(1)


@app.command("online")
def online_cmd() -> None:
    """Show active VPN connections across OpenVPN and Shadowsocks."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            return await get_online_connections(session)

    logs = _run(_exec())
    table = Table(title="Active VPN Connections")
    table.add_column("User ID")
    table.add_column("Protocol")
    table.add_column("Client IP")
    table.add_column("Virtual IP")
    table.add_column("Connected At")
    for c in logs:
        table.add_row(
            str(c.user_id),
            c.protocol.value,
            c.client_ip,
            c.virtual_ip or "-",
            c.connected_at.strftime("%Y-%m-%d %H:%M:%S"),
        )
    console.print(table)


@app.command("kick")
def kick_cmd(username: str = typer.Argument(...)) -> None:
    """Immediately disconnect an active user."""
    killed = _run(OpenVPNManagementClient().kill_user(username))
    console.print(f"Kick signal sent for '{username}' (openvpn_killed={killed}).")


@app.command("history")
def history_cmd(
    username: Optional[str] = typer.Option(None, "--user", help="Filter by username"),
    limit: int = typer.Option(50, "--limit", help="Max rows"),
) -> None:
    """Show connection history."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            uid = None
            if username:
                u = await get_user_by_username(session, username)
                if not u:
                    return []
                uid = u.id
            return await get_connection_history(session, user_id=uid, limit=limit)

    rows = _run(_exec())
    table = Table(title="Connection History")
    table.add_column("User ID")
    table.add_column("Protocol")
    table.add_column("Client IP")
    table.add_column("Connected")
    table.add_column("Disconnected")
    table.add_column("Up / Down")
    table.add_column("Reason")
    for r in rows:
        table.add_row(
            str(r.user_id),
            r.protocol.value,
            r.client_ip,
            r.connected_at.strftime("%m-%d %H:%M"),
            r.disconnected_at.strftime("%m-%d %H:%M") if r.disconnected_at else "ONLINE",
            f"{format_bytes(r.bytes_up)} / {format_bytes(r.bytes_down)}",
            r.disconnect_reason or "-",
        )
    console.print(table)


@app.command("status")
def status_cmd() -> None:
    """Show server resource metrics and database summary."""
    m = metrics_collector.collect()

    async def _exec():
        await init_db()
        async with get_session() as session:
            users = await list_users(session)
            online = await get_online_connections(session)
            return len(users), len(online)

    total_users, online_count = _run(_exec())
    console.print(f"[bold]Server Status[/bold] ({settings.server_host})")
    console.print(f"  CPU: {m.cpu_percent:.1f}% | RAM: {m.ram_used_mb}/{m.ram_total_mb} MB ({m.ram_percent:.1f}%) | Disk: {m.disk_percent:.1f}%")
    console.print(f"  Users: {total_users} | Online sessions: {online_count}")


@admin_app.command("create")
def admin_create(
    username: str = typer.Argument(...),
    password: str = typer.Option(..., "--password", prompt=True, hide_input=True),
) -> None:
    """Create or update a web panel administrator."""

    async def _exec():
        await init_db()
        async with get_session() as session:
            res = await session.execute(select(Admin).where(Admin.username == username))
            adm = res.scalar_one_or_none()
            if adm:
                adm.password_hash = hash_password(password)
            else:
                adm = Admin(username=username, password_hash=hash_password(password))
                session.add(adm)
            await session.commit()

    _run(_exec())
    console.print(f"[green]Admin '{username}' saved.[/green]")


@backup_app.command("create")
def backup_create_cmd() -> None:
    """Create a compressed backup of database and PKI."""
    archive = create_backup()
    console.print(f"[green]Backup created:[/green] {archive}")


@hook_app.command("auth-verify")
def hook_auth_verify(cred_file: Optional[Path] = typer.Argument(None)) -> None:
    """OpenVPN auth-user-pass-verify handler (via-file or via-env)."""
    username = os.environ.get("username", "")
    password = os.environ.get("password", "")
    if cred_file and cred_file.exists():
        lines = cred_file.read_text(encoding="utf-8").splitlines()
        if len(lines) >= 2:
            username, password = lines[0], lines[1]

    async def _exec():
        await init_db()
        async with get_session() as session:
            return await handle_auth_verify(session, username, password)

    ok, reason = _run(_exec())
    if not ok:
        typer.echo(f"Auth denied: {reason}", err=True)
        raise typer.Exit(1)


@hook_app.command("client-connect")
def hook_client_connect() -> None:
    """OpenVPN client-connect handler."""
    username = os.environ.get("username") or os.environ.get("common_name", "")
    client_ip = os.environ.get("trusted_ip", "")
    virtual_ip = os.environ.get("ifconfig_pool_remote_ip", "")

    async def _exec():
        await init_db()
        async with get_session() as session:
            await handle_client_connect(
                session, username=username, client_ip=client_ip, virtual_ip=virtual_ip
            )

    _run(_exec())


@hook_app.command("client-disconnect")
def hook_client_disconnect() -> None:
    """OpenVPN client-disconnect handler."""
    username = os.environ.get("username") or os.environ.get("common_name", "")
    client_ip = os.environ.get("trusted_ip", "")
    bytes_rx = int(os.environ.get("bytes_received", "0") or 0)
    bytes_tx = int(os.environ.get("bytes_sent", "0") or 0)

    async def _exec():
        await init_db()
        async with get_session() as session:
            await handle_client_disconnect(
                session,
                username=username,
                client_ip=client_ip,
                bytes_received=bytes_rx,
                bytes_sent=bytes_tx,
            )

    _run(_exec())


if __name__ == "__main__":
    app()
