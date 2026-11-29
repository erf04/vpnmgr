#!/usr/bin/env bash
set -euo pipefail

# Setup Nginx Reverse Proxy with Let's Encrypt SSL for vpnmgr Web Panel
# Usage: sudo bash scripts/setup_domain.sh yourdomain.com [admin_email]

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo bash scripts/setup_domain.sh yourdomain.com)"
  exit 1
fi

DOMAIN="${1:-}"
EMAIL="${2:-}"

if [[ -z "$DOMAIN" ]]; then
  echo "Usage: sudo bash scripts/setup_domain.sh <your-domain.com> [optional-email-for-certbot]"
  exit 1
fi

echo "=========================================================="
echo " Setting up Nginx Reverse Proxy for Domain: $DOMAIN"
echo " Routing port 80 & 443 -> vpnmgr panel (127.0.0.1:8443)"
echo "=========================================================="

# 1. Install Nginx and Certbot
apt-get update -y
apt-get install -y nginx certbot python3-certbot-nginx ufw

# 2. Allow HTTP/HTTPS ports in firewall
ufw allow 80/tcp >/dev/null || true
ufw allow 443/tcp >/dev/null || true

# 3. Create Nginx Site Configuration
cat >/etc/nginx/sites-available/vpnmgr <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN};

    location / {
        proxy_pass https://127.0.0.1:8443;
        proxy_ssl_verify off;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
EOF

ln -sf /etc/nginx/sites-available/vpnmgr /etc/nginx/sites-enabled/
rm -f /etc/nginx/sites-enabled/default

nginx -t
systemctl reload nginx

# 4. Optional Automatic SSL Certificate with Let's Encrypt
echo ""
read -r -p "Do you want to request a free Let's Encrypt SSL certificate now for ${DOMAIN}? (y/n) " GET_SSL
if [[ "$GET_SSL" =~ ^[Yy]$ ]]; then
  if [[ -n "$EMAIL" ]]; then
    certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos -m "$EMAIL" --redirect
  else
    certbot --nginx -d "$DOMAIN" --agree-tos --register-unsafely-without-email --redirect
  fi
  echo "[*] SSL Certificate configured successfully!"
fi

# Update VPNMGR_SERVER_HOST in environment so subscription & configs use the domain
if [[ -f /etc/vpnmgr/vpnmgr.env ]]; then
  sed -i "s|^VPNMGR_SERVER_HOST=.*|VPNMGR_SERVER_HOST=${DOMAIN}|" /etc/vpnmgr/vpnmgr.env
  systemctl restart vpnmgr-panel || true
fi

echo ""
echo "=========================================================="
echo " Done! You can now access your panel at:"
echo " https://${DOMAIN}"
echo "=========================================================="
