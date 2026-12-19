# Hybrid APT lab member/client container (lab-apt profile, isolated lab-apt-net
# only). Stays idle as a jump/validation shell with LDAP/SMB/Kerberos clients.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

RUN apk add --no-cache samba-client openldap-clients krb5 cifs-utils python3

ENTRYPOINT ["sleep", "infinity"]
