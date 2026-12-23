# Hybrid APT lab Samba AD DC (lab-apt profile, isolated lab-apt-net only).
# No credentials are baked into this image: PWNIX_SAMBA_ADMIN_PASSWORD is supplied
# at runtime via compose/environment (lab-only default documented in
# compose.yaml). Provisioning happens once in the entrypoint when sam.ldb is
# missing; the domain is served in the foreground by `samba -i -M single`.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        samba \
        samba-ad-provision \
        samba-dsdb-modules \
        samba-vfs-modules \
        winbind \
        ldap-utils \
        krb5-user \
    && rm -rf /var/lib/apt/lists/*

COPY docker/lab-samba-ad-entrypoint.sh /usr/local/bin/lab-samba-ad-entrypoint.sh
RUN chmod 0755 /usr/local/bin/lab-samba-ad-entrypoint.sh

EXPOSE 53/tcp 53/udp 88/tcp 88/udp 389/tcp 445/tcp 464/tcp 464/udp 636/tcp

ENTRYPOINT ["/usr/local/bin/lab-samba-ad-entrypoint.sh"]
