#!/usr/bin/env bash
set -euo pipefail

# vpnmgr Ubuntu 22.04 / 24.04 LTS Automated Installer
# Usage: sudo bash scripts/install.sh

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo bash scripts/install.sh)"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

SERVER_IP="${VPNMGR_SERVER_HOST:-$(curl -s4 --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')}"
PANEL_PORT="${VPNMGR_PANEL_PORT:-8443}"
OVPN_PORT="${VPNMGR_OVPN_PORT_UDP:-51820}"
OVPN_PROTO="${VPNMGR_OVPN_DEFAULT_PROTO:-udp}"
ADMIN_USER="${VPNMGR_ADMIN_USER:-admin}"
ADMIN_PASS="${VPNMGR_ADMIN_PASS:-$(head -c 12 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')}"
SECRET_KEY="${VPNMGR_SECRET_KEY:-$(head -c 36 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')}"

echo "=================================================="
echo "  vpnmgr Installer (OpenVPN + Shadowsocks/Xray)"
echo "  Detected Server IP: $SERVER_IP"
echo "=================================================="

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y openvpn easy-rsa conntrack ufw openssl \
  python3 python3-venv python3-pip curl unzip sqlite3

# 1. Enable IPv4 forwarding
cat >/etc/sysctl.d/99-vpnmgr.conf <<EOF
net.ipv4.ip_forward=1
EOF
sysctl --system >/dev/null

# 2. Setup NAT MASQUERADE for OpenVPN subnet (persisted via UFW before.rules)
DEFAULT_IFACE="$(ip route show default | awk '/default/ && !seen++ {print $5}')"
if [[ -z "$DEFAULT_IFACE" ]]; then
  echo "WARNING: Could not detect default network interface. NAT may not work."
else
  echo "[*] Configuring NAT masquerade on interface: $DEFAULT_IFACE"

  # Inject NAT rules at top of /etc/ufw/before.rules (only once)
  if ! grep -q "10.8.0.0/24" /etc/ufw/before.rules; then
    TMP_BEFORE="$(mktemp)"
    cat >"$TMP_BEFORE" <<EOF
*nat
:POSTROUTING ACCEPT [0:0]
-A POSTROUTING -s 10.8.0.0/24 -o ${DEFAULT_IFACE} -j MASQUERADE
COMMIT

EOF
    cat /etc/ufw/before.rules >>"$TMP_BEFORE"
    cp "$TMP_BEFORE" /etc/ufw/before.rules
    rm -f "$TMP_BEFORE"
  fi

  # Allow packet forwarding in UFW
  sed -i 's/^DEFAULT_FORWARD_POLICY="DROP"/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw

  # Apply nat rule immediately (in-memory, before UFW enable)
  iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$DEFAULT_IFACE" -j MASQUERADE 2>/dev/null || \
    iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$DEFAULT_IFACE" -j MASQUERADE
fi

# 3. Install Xray-core
ARCH="$(dpkg --print-architecture)"
case "$ARCH" in
  amd64) XRAY_ARCH="64" ;;
  arm64) XRAY_ARCH="arm64-v8a" ;;
  *) echo "Unsupported arch: $ARCH"; exit 1 ;;
esac

if [[ ! -x /usr/local/bin/xray ]]; then
  echo "[*] Installing Xray-core..."
  TMP_XRAY="$(mktemp -d)"
  curl -fsSL "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${XRAY_ARCH}.zip" -o "${TMP_XRAY}/xray.zip"
  unzip -qo "${TMP_XRAY}/xray.zip" -d "${TMP_XRAY}/out"
  install -m 755 "${TMP_XRAY}/out/xray" /usr/local/bin/xray
  rm -rf "$TMP_XRAY"
fi

mkdir -p /usr/local/etc/xray
if [[ ! -f /usr/local/etc/xray/config.json ]]; then
  cat >/usr/local/etc/xray/config.json <<'EOF'
{
  "log": {"loglevel": "warning"},
  "stats": {},
  "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
  "policy": {"system": {"statsInboundUplink": true, "statsInboundDownlink": true}},
  "inbounds": [
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085,
      "protocol": "dokodemo-door",
      "settings": {"address": "127.0.0.1"}
    }
  ],
  "outbounds": [
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {
    "rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]
  }
}
EOF
fi

cat >/etc/systemd/system/xray.service <<'EOF'
[Unit]
Description=Xray Service
After=network.target

[Service]
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

# 4. Initialize Easy-RSA & OpenVPN
EASYRSA_DIR="/etc/openvpn/easy-rsa"
if [[ ! -d "${EASYRSA_DIR}/pki" ]]; then
  echo "[*] Initializing Easy-RSA PKI..."
  mkdir -p "$EASYRSA_DIR"
  cp -r /usr/share/easy-rsa/* "$EASYRSA_DIR/"
  cd "$EASYRSA_DIR"
  ./easyrsa init-pki
  EASYRSA_BATCH=1 ./easyrsa build-ca nopass
  EASYRSA_BATCH=1 ./easyrsa build-server-full server nopass
  EASYRSA_BATCH=1 ./easyrsa gen-dh
  EASYRSA_BATCH=1 ./easyrsa gen-crl
  openvpn --genkey secret /etc/openvpn/server/tc.key
  cp "${EASYRSA_DIR}/pki/ca.crt" /etc/openvpn/server/
  cp "${EASYRSA_DIR}/pki/issued/server.crt" /etc/openvpn/server/
  cp "${EASYRSA_DIR}/pki/private/server.key" /etc/openvpn/server/
  cp "${EASYRSA_DIR}/pki/dh.pem" /etc/openvpn/server/
  cp "${EASYRSA_DIR}/pki/crl.pem" /etc/openvpn/server/
fi

# 5. Install vpnmgr Python package
echo "[*] Installing vpnmgr..."
mkdir -p /opt/vpnmgr /etc/vpnmgr /var/lib/vpnmgr/backups /var/lib/vpnmgr/ovpn-clients
cp -r "${PROJECT_DIR}/vpnmgr" /opt/vpnmgr/
cp "${PROJECT_DIR}/pyproject.toml" /opt/vpnmgr/
python3 -m venv /opt/vpnmgr/venv
/opt/vpnmgr/venv/bin/pip install --upgrade pip >/dev/null
/opt/vpnmgr/venv/bin/pip install --no-cache-dir --force-reinstall /opt/vpnmgr >/dev/null
ln -sf /opt/vpnmgr/venv/bin/vpnmgr /usr/local/bin/vpnmgr

cat >/etc/vpnmgr/vpnmgr.env <<EOF
VPNMGR_SERVER_HOST=${SERVER_IP}
VPNMGR_PANEL_PORT=${PANEL_PORT}
VPNMGR_SECRET_KEY=${SECRET_KEY}
VPNMGR_OVPN_DEFAULT_PROTO=${OVPN_PROTO}
VPNMGR_OVPN_PORT_UDP=${OVPN_PORT}
VPNMGR_OVPN_PORT_TCP=2083
VPNMGR_DB_PATH=/var/lib/vpnmgr/vpnmgr.db
EOF
chmod 600 /etc/vpnmgr/vpnmgr.env

# OpenVPN hook wrappers
cat >/usr/local/bin/vpnmgr-auth <<'EOF'
#!/usr/bin/env bash
exec /opt/vpnmgr/venv/bin/vpnmgr hook auth-verify "$@"
EOF
cat >/usr/local/bin/vpnmgr-connect <<'EOF'
#!/usr/bin/env bash
exec /opt/vpnmgr/venv/bin/vpnmgr hook client-connect
EOF
cat >/usr/local/bin/vpnmgr-disconnect <<'EOF'
#!/usr/bin/env bash
exec /opt/vpnmgr/venv/bin/vpnmgr hook client-disconnect
EOF
chmod +x /usr/local/bin/vpnmgr-auth /usr/local/bin/vpnmgr-connect /usr/local/bin/vpnmgr-disconnect

# OpenVPN server configuration
OVPN_SERVER_PROTO="tcp-server"
if [[ "${OVPN_PROTO}" == "udp" ]]; then
  OVPN_SERVER_PROTO="udp"
fi

cat >/etc/openvpn/server/server.conf <<EOF
port ${OVPN_PORT}
proto ${OVPN_SERVER_PROTO}
dev tun
ca ca.crt
cert server.crt
key server.key
dh dh.pem
tls-crypt tc.key
crl-verify crl.pem
topology subnet
server 10.8.0.0 255.255.255.0
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
duplicate-cn
verify-client-cert optional
keepalive 10 120
cipher AES-256-GCM
auth SHA256
persist-key
persist-tun
management 127.0.0.1 7505
script-security 2
auth-user-pass-verify /usr/local/bin/vpnmgr-auth via-file
client-connect /usr/local/bin/vpnmgr-connect
client-disconnect /usr/local/bin/vpnmgr-disconnect
verb 3
EOF

# Create initial admin
/opt/vpnmgr/venv/bin/vpnmgr admin create "$ADMIN_USER" --password "$ADMIN_PASS"

# Generate self-signed TLS certificate for HTTPS Web Panel
SSL_DIR="/etc/vpnmgr/ssl"
mkdir -p "$SSL_DIR"
if [[ ! -f "${SSL_DIR}/panel.crt" || ! -f "${SSL_DIR}/panel.key" ]]; then
  echo "[*] Generating self-signed TLS certificate for ${SERVER_IP}..."
  openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
    -keyout "${SSL_DIR}/panel.key" \
    -out "${SSL_DIR}/panel.crt" \
    -subj "/CN=${SERVER_IP}" \
    -addext "subjectAltName=IP:${SERVER_IP}" >/dev/null 2>&1
  chmod 600 "${SSL_DIR}/panel.key"
fi

# Create systemd service for web panel + monitor (HTTPS)
cat >/etc/systemd/system/vpnmgr-panel.service <<EOF
[Unit]
Description=vpnmgr Web Admin Panel & Monitor (HTTPS)
After=network.target xray.service

[Service]
EnvironmentFile=/etc/vpnmgr/vpnmgr.env
ExecStart=/opt/vpnmgr/venv/bin/uvicorn vpnmgr.web.app:app --host 0.0.0.0 --port ${PANEL_PORT} --ssl-keyfile ${SSL_DIR}/panel.key --ssl-certfile ${SSL_DIR}/panel.crt
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# Optional Telegram Bot service
cat >/etc/systemd/system/vpnmgr-bot.service <<'EOF'
[Unit]
Description=vpnmgr Telegram Admin Bot
After=network.target vpnmgr-panel.service

[Service]
EnvironmentFile=/etc/vpnmgr/vpnmgr.env
ExecStart=/opt/vpnmgr/venv/bin/python -m vpnmgr.services.telegram_bot
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

# 6. Firewall rules — allow required ports, then enable UFW
ufw allow 22/tcp >/dev/null || true
ufw allow 443/tcp >/dev/null || true
ufw allow 2083/tcp >/dev/null || true
ufw allow 51820/udp >/dev/null || true
ufw allow "${OVPN_PORT}/${OVPN_PROTO}" >/dev/null || true
ufw allow "${PANEL_PORT}/tcp" >/dev/null || true
ufw allow 20000:40000/tcp >/dev/null || true
ufw allow 20000:40000/udp >/dev/null || true

# Enable UFW non-interactively (keeps SSH open from above rule)
echo "y" | ufw enable >/dev/null 2>&1 || true
ufw reload >/dev/null 2>&1 || true

# 7. Enable & start services
systemctl daemon-reload
systemctl enable --now xray.service
systemctl enable --now openvpn-server@server.service
systemctl enable --now vpnmgr-panel.service

echo ""
echo "=================================================="
echo "  Installation Complete!"
echo "  Web Panel: https://${SERVER_IP}:${PANEL_PORT}"
echo "  Admin User: ${ADMIN_USER}"
echo "  Admin Pass: ${ADMIN_PASS}"
echo "  CLI: vpnmgr --help"
echo "=================================================="
