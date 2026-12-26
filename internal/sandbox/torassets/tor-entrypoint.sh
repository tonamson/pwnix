#!/bin/sh
set -eu
nft -f /etc/rtkill.nft
mkdir -p /run/tor/data
echo "pwnix-tor: awaiting bridge config"
i=0
while [ ! -f /run/tor/bridges.conf ] && [ ! -f /run/tor/no-bridges ] && [ $i -lt 240 ]; do sleep 0.25; i=$((i+1)); done
echo "pwnix-tor: awaiting network"
i=0
while [ ! -f /run/tor/network-ready ] && [ $i -lt 240 ]; do sleep 0.25; i=$((i+1)); done
if [ -f /run/tor/bridges.conf ]; then
  BRIDGES=$(cat /run/tor/bridges.conf)
  rm -f /run/tor/bridges.conf
else
  BRIDGES=""
fi
if [ -n "${PWNIX_TOR_CONTROL_PASSWORD_HASH:-}" ]; then CONTROL_LINE="ControlPort 0.0.0.0:__CONTROL_PORT__"; HASH_LINE="HashedControlPassword ${PWNIX_TOR_CONTROL_PASSWORD_HASH}"; else CONTROL_LINE=""; HASH_LINE=""; fi
sed -e "s|__SOCKS_PORT__|${PWNIX_TOR_SOCKS_PORT:-9050}|g" -e "s|__DNS_PORT__|${PWNIX_TOR_DNS_PORT:-5353}|g" -e "s|__CONTROL_PORT__|${PWNIX_TOR_CONTROL_PORT:-9051}|g" -e "s|__CONTROL_LINE__|${CONTROL_LINE}|g" -e "s|__BRIDGE_LINES__|${BRIDGES}\n${HASH_LINE}|g" /etc/torrc.template > /run/tor/torrc
chown -R tor:tor /run/tor
chmod 0400 /run/tor/torrc
echo "pwnix-tor: starting tor"
exec su-exec tor:tor tor -f /run/tor/torrc
