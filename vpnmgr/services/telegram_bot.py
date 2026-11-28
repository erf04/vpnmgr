"""Optional Telegram Admin Bot for alerts and quick VPN user management."""

from __future__ import annotations

import logging

import httpx
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes

from vpnmgr.core.config import settings
from vpnmgr.core.db import get_session, init_db
from vpnmgr.core.models import AccountType, ProtocolType
from vpnmgr.services.monitor import metrics_collector
from vpnmgr.services.user_service import (
    create_vpn_user,
    format_bytes,
    get_online_connections,
    get_user_by_username,
    list_users,
    parse_size_to_bytes,
)

logger = logging.getLogger("vpnmgr.telegram")


async def send_telegram_alert(message: str) -> None:
    """Send a push notification to all configured admin chat IDs."""
    token = settings.telegram_bot_token.strip()
    chat_ids = settings.admin_chat_id_list
    if not token or not chat_ids:
        return
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    async with httpx.AsyncClient(timeout=10.0) as client:
        for cid in chat_ids:
            try:
                await client.post(url, json={"chat_id": cid, "text": message})
            except Exception as exc:
                logger.warning("Failed to send Telegram alert to %s: %s", cid, exc)


def _is_authorized(update: Update) -> bool:
    chat = update.effective_chat
    if chat is None:
        return False
    allowed = settings.admin_chat_id_list
    return not allowed or chat.id in allowed


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    await update.message.reply_text(
        "vpnmgr Admin Bot\n"
        "Commands:\n"
        "/stats - Server & user summary\n"
        "/online - Active connections\n"
        "/user <username> - User details\n"
        "/create <username> <single|multi> <quota_gb> <days> - Quick create user"
    )


async def cmd_stats(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    m = metrics_collector.collect()
    async with get_session() as session:
        users = await list_users(session)
        online = await get_online_connections(session)
    await update.message.reply_text(
        f"Server Stats:\n"
        f"CPU: {m.cpu_percent:.1f}% | RAM: {m.ram_percent:.1f}%\n"
        f"Users: {len(users)} | Online sessions: {len(online)}"
    )


async def cmd_online(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    async with get_session() as session:
        online = await get_online_connections(session)
    if not online:
        await update.message.reply_text("No active connections.")
        return
    lines = [f"- user_id={c.user_id} | {c.protocol.value} | {c.client_ip}" for c in online[:30]]
    await update.message.reply_text("Online Connections:\n" + "\n".join(lines))


async def cmd_user(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    if not context.args:
        await update.message.reply_text("Usage: /user <username>")
        return
    uname = context.args[0]
    async with get_session() as session:
        user = await get_user_by_username(session, uname)
    if not user:
        await update.message.reply_text(f"User '{uname}' not found.")
        return
    limit = format_bytes(user.traffic_limit_bytes) if user.traffic_limit_bytes else "Unlimited"
    exp = user.expires_at.strftime("%Y-%m-%d") if user.expires_at else "Never"
    await update.message.reply_text(
        f"User: {user.username}\n"
        f"Status: {user.status.value} ({user.account_type.value}, max_conn={user.max_connections})\n"
        f"Traffic: {format_bytes(user.traffic_used_bytes)} / {limit}\n"
        f"Expires: {exp}"
    )


async def cmd_create(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    if len(context.args) < 4:
        await update.message.reply_text("Usage: /create <username> <single|multi> <quota e.g. 50G> <days>")
        return
    uname, acct_raw, quota_raw, days_raw = context.args[:4]
    acct_type = AccountType.MULTI if acct_raw.lower() == "multi" else AccountType.SINGLE
    quota_bytes = parse_size_to_bytes(quota_raw)
    days = int(days_raw) if days_raw.isdigit() else 30
    async with get_session() as session:
        try:
            user, raw_pw = await create_vpn_user(
                session,
                username=uname,
                account_type=acct_type,
                traffic_limit_bytes=quota_bytes,
                days=days,
                protocols=[ProtocolType.OPENVPN, ProtocolType.SHADOWSOCKS],
            )
            await update.message.reply_text(
                f"Created '{user.username}'\nPassword: {raw_pw}\nMax Conn: {user.max_connections}"
            )
        except ValueError as exc:
            await update.message.reply_text(f"Error: {exc}")


def run_bot() -> None:
    """Start the Telegram bot polling loop."""
    if not settings.telegram_bot_token:
        raise RuntimeError("VPNMGR_TELEGRAM_BOT_TOKEN is not configured")
    import asyncio

    asyncio.run(init_db())
    app = Application.builder().token(settings.telegram_bot_token).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("stats", cmd_stats))
    app.add_handler(CommandHandler("online", cmd_online))
    app.add_handler(CommandHandler("user", cmd_user))
    app.add_handler(CommandHandler("create", cmd_create))
    app.run_polling()


if __name__ == "__main__":
    run_bot()
