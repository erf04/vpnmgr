# vpnmgr — Multi-Protocol VPN Manager for Ubuntu

A complete, modular VPN management suite for Ubuntu 22.04 / 24.04 LTS supporting **OpenVPN** and **Shadowsocks (Xray-core)** with:
- Single-user and Multi-user accounts (`max_connections` enforcement)
- Traffic quota limits & expiration dates (auto-disconnect & alerts)
- Connection history & live online sessions
- Both **CLI (`vpnmgr`)** and **Web Admin Panel (FastAPI + Tailwind)**
- QR Code & Subscription URL (`/sub/{token}`) generation
- Optional Telegram Admin Bot for alerts & quick commands

## Quick Install on Ubuntu

```bash
sudo bash scripts/install.sh
```

## CLI Examples

```bash
# Create a single-user account (50GB, 30 days)
vpnmgr user create alice --type single --quota 50G --days 30

# Create a multi-user account (max 5 concurrent devices, 200GB, 60 days)
vpnmgr user create team1 --type multi --max-conn 5 --quota 200G --days 60

# Export OpenVPN profile or Shadowsocks QR
vpnmgr user export alice --format ovpn -o alice.ovpn
vpnmgr user export alice --format qr

# Monitor online sessions & connection history
vpnmgr online
vpnmgr history --user alice
vpnmgr status
```

## Development & Testing

```bash
pip install -e ".[dev]"
pytest tests/ -v
```
"# vpnmgr" 
