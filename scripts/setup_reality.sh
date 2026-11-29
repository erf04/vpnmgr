#!/usr/bin/env bash
set -euo pipefail

# Setup VLESS Reality with valid Xray keys and port 2053

echo "[*] Generating valid Reality x25519 keypair via Xray..."
KEYPAIR=$(/usr/local/bin/xray x25519)
PRIV_KEY=$(echo "$KEYPAIR" | awk '/Password:/{print $2}' || true)
if [[ -z "$PRIV_KEY" ]]; then
    PRIV_KEY=$(echo "$KEYPAIR" | awk '/Private key:/{print $3}')
fi
PUB_KEY=$(echo "$KEYPAIR" | awk '/Public key:/{print $3}')

SHORT_ID=$(head -c 4 /dev/urandom | xxd -p)

echo "Private Key: $PRIV_KEY"
echo "Public Key:  $PUB_KEY"
echo "Short ID:    $SHORT_ID"

# Save to /etc/vpnmgr/vpnmgr.env
cat >> /etc/vpnmgr/vpnmgr.env << EOF
VPNMGR_VLESS_PORT=2053
VPNMGR_REALITY_PRIVATE_KEY=${PRIV_KEY}
VPNMGR_REALITY_PUBLIC_KEY=${PUB_KEY}
VPNMGR_REALITY_SHORT_IDS=${SHORT_ID}
VPNMGR_REALITY_DEST=www.microsoft.com:443
VPNMGR_REALITY_SERVER_NAMES=www.microsoft.com,learn.microsoft.com
EOF

# Allow port 2053 in UFW
ufw allow 2053/tcp >/dev/null || true

# Regenerate xray config from database
/opt/vpnmgr/venv/bin/python3 -c "
import asyncio
from vpnmgr.core.db import get_session, init_db
from vpnmgr.services.user_service import list_users
from vpnmgr.services.xray_ss import write_xray_config

async def main():
    await init_db()
    async with get_session() as s:
        users = await list_users(s)
        write_xray_config(users)
        print('Xray config successfully rewritten with Reality keys!')

asyncio.run(main())
"

systemctl restart xray vpnmgr-panel

echo "[*] Done! Xray is listening on port 2053 for VLESS Reality."
ss -tlnp | grep 2053 || true
