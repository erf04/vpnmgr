#!/usr/bin/env bash
# vpnmgr diagnostics — run on the Ubuntu server: sudo bash scripts/diagnose.sh

echo "====== OPENVPN SERVICE ======"
systemctl status openvpn-server@server --no-pager -l | tail -20

echo ""
echo "====== OPENVPN LAST LOGS ======"
journalctl -u openvpn-server@server -n 30 --no-pager

echo ""
echo "====== OPENVPN PORT LISTENING ======"
ss -ulnp | grep -E "1194|LISTEN" || echo "(nothing on 1194/udp)"

echo ""
echo "====== UFW STATUS ======"
ufw status verbose

echo ""
echo "====== NAT RULES ======"
iptables -t nat -L POSTROUTING -n -v

echo ""
echo "====== IP FORWARD ======"
sysctl net.ipv4.ip_forward

echo ""
echo "====== BEFORE.RULES NAT BLOCK ======"
head -10 /etc/ufw/before.rules

echo ""
echo "====== VPNMGR PANEL ======"
systemctl status vpnmgr-panel --no-pager -l | tail -15

echo ""
echo "====== XRAY SERVICE ======"
systemctl status xray --no-pager | tail -10
