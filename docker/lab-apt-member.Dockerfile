# Hybrid APT lab member/client container (lab-apt profile, isolated lab-apt-net
# only). Stays idle as a jump/validation shell with LDAP/SMB/Kerberos clients.
FROM alpine:3.22

RUN apk add --no-cache samba-client openldap-clients krb5

ENTRYPOINT ["sleep", "infinity"]
