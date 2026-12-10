#!/bin/bash
# Run on the Pi as root from the copied folder. Safe to run again: accounts and the onion address are kept.
set -euo pipefail
cd "$(dirname "$0")/.."
dpkg -s tor >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -q tor >/dev/null
touch /etc/secure-chat.env && chmod 600 /etc/secure-chat.env
rm -rf /opt/secure-chat.new && install -d -m 755 /opt/secure-chat.new/web
install -m 644 server.mjs /opt/secure-chat.new/
install -m 644 web/* /opt/secure-chat.new/web/
rm -rf /opt/secure-chat && mv /opt/secure-chat.new /opt/secure-chat
install -m 644 pi/secure-chat.service /etc/systemd/system/secure-chat.service
install -m 755 pi/secure-chat /usr/local/bin/secure-chat
[ -e /etc/tor/torrc.original ] || cp /etc/tor/torrc /etc/tor/torrc.original
install -m 644 pi/torrc /etc/tor/torrc
if /usr/sbin/tor --list-modules 2>/dev/null | grep -q '^pow: yes'; then echo 'HiddenServicePoWDefensesEnabled 1' >>/etc/tor/torrc; fi
systemctl daemon-reload
systemctl enable -q secure-chat tor
systemctl restart secure-chat
runuser -u debian-tor -- /usr/sbin/tor --verify-config -f /etc/tor/torrc | tail -1
systemctl restart tor@default
for _ in $(seq 30); do [ -s /var/lib/tor/secure-chat/hostname ] && break; sleep 1; done
onion="http://$(cat /var/lib/tor/secure-chat/hostname)"
if ! grep -qx "ONION=$onion" /etc/secure-chat.env; then
  sed -i '/^ONION=/d' /etc/secure-chat.env; echo "ONION=$onion" >>/etc/secure-chat.env
  systemctl restart secure-chat
fi
sleep 1; systemctl is-active secure-chat tor@default
