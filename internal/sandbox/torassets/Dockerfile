FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache tor=0.4.9.18-r0 nftables=1.1.3-r0 su-exec=0.2-r3 \
    && (deluser tor 2>/dev/null || true) && (delgroup tor 2>/dev/null || true) && addgroup -g 10001 tor && adduser -D -u 10001 -G tor -H -s /sbin/nologin tor \
    && mkdir -p /run/tor /etc
COPY torrc.template /etc/torrc.template
COPY killswitch.nft /etc/rtkill.nft
COPY tor-entrypoint.sh /usr/local/bin/tor-entrypoint.sh
RUN chmod 0755 /usr/local/bin/tor-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/tor-entrypoint.sh"]
