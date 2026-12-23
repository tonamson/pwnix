# Hybrid APT lab member/client container (lab-apt profile, isolated lab-apt-net
# only). Stays idle as a jump/validation shell with LDAP/SMB/Kerberos clients.
# Base and apk packages pinned to verified Alpine 3.22 versions.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

RUN apk add --no-cache samba-client=4.21.9-r1 openldap-clients=2.6.8-r0 krb5=1.21.3-r0 cifs-utils=7.3-r1 python3=3.12.16-r0

ENTRYPOINT ["sleep", "infinity"]
