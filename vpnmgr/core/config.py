"""Application configuration using Pydantic Settings."""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VPNMGR_",
        env_file="/etc/vpnmgr/vpnmgr.env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Server identity
    server_host: str = "127.0.0.1"
    server_ip: str = ""  # Explicit public IP for client VPN configs (bypassing CDN/Cloudflare)
    panel_port: int = 8443
    panel_bind: str = "0.0.0.0"
    secret_key: str = "change-me-in-production-to-a-long-random-string"
    access_token_expire_minutes: int = 720

    # Database
    db_path: Path = Path("/var/lib/vpnmgr/vpnmgr.db")

    # OpenVPN
    ovpn_default_proto: str = "udp"
    ovpn_port_udp: int = 51820
    ovpn_port_tcp: int = 2083
    ovpn_management_host: str = "127.0.0.1"
    ovpn_management_port: int = 7505
    ovpn_easyrsa_dir: Path = Path("/etc/openvpn/easy-rsa")
    ovpn_config_dir: Path = Path("/etc/openvpn/server")
    ovpn_clients_dir: Path = Path("/var/lib/vpnmgr/ovpn-clients")

    # Xray / Shadowsocks / VLESS
    xray_bin: Path = Path("/usr/local/bin/xray")
    xray_config_path: Path = Path("/usr/local/etc/xray/config.json")
    xray_api_addr: str = "127.0.0.1:10085"
    ss_port_min: int = 20000
    ss_port_max: int = 40000
    ss_default_method: str = "chacha20-ietf-poly1305"
    vless_port: int = 2053
    reality_server_names: str = "www.microsoft.com,learn.microsoft.com"
    reality_dest: str = "www.microsoft.com:443"
    reality_private_key: str = "gNP8p6n7iGq1s_k_9z_wX_8q_s_9k_X_s9k_X_s9k_U="  # Overwritten or loaded
    reality_public_key: str = "p6n7iGq1s_k_9z_wX_8q_s_9k_X_s9k_X_s9k_X_s8="
    reality_short_ids: str = "6ba7b810,0123456789abcdef"

    # Monitor & enforcement
    monitor_interval_seconds: int = 10
    quota_warning_percent: int = 80
    expiry_warning_hours: int = 24

    # Telegram Bot (optional)
    telegram_bot_token: str = ""
    telegram_admin_chat_ids: str = ""  # comma-separated chat IDs

    # Backups
    backup_dir: Path = Path("/var/lib/vpnmgr/backups")

    @property
    def database_url(self) -> str:
        return f"sqlite+aiosqlite:///{self.db_path}"

    @property
    def admin_chat_id_list(self) -> list[int]:
        if not self.telegram_admin_chat_ids.strip():
            return []
        return [
            int(cid.strip())
            for cid in self.telegram_admin_chat_ids.split(",")
            if cid.strip().lstrip("-").isdigit()
        ]


settings = Settings()
