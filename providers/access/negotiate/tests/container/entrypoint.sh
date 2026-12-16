#!/bin/bash
# Starts a KDC for COQUI.TEST.
#
# Mounted by the test:  /out (read-write) receives svc.keytab, then the file `ready`
# Environment:          ALICE_PW, WS_PW (the accounts `alice` and `ws$`, a machine account),
#                       SHARED_PW (the key two service names share)
# Principals: alice; ws$; HTTP/localhost and HTTP/alias.coqui.test, which share one key (the
# keytab holds the first only, as an Active Directory account with two service names does);
# HOST/localhost, with a key of its own that the keytab also holds.
set -eu
REALM=COQUI.TEST

cat > /etc/krb5.conf <<KRB
[libdefaults]
  default_realm = $REALM
  dns_lookup_kdc = false
  dns_lookup_realm = false
  rdns = false
[realms]
  $REALM = {
    kdc = 127.0.0.1:88
  }
KRB
mkdir -p /var/kerberos/krb5kdc
cat > /var/kerberos/krb5kdc/kdc.conf <<KDC
[kdcdefaults]
  kdc_ports = 88
  kdc_tcp_ports = 88
[realms]
  $REALM = {
    acl_file = /var/kerberos/krb5kdc/kadm5.acl
  }
KDC
kdb5_util create -s -r $REALM -P "$(head -c 24 /dev/urandom | base64)" >/dev/null
kadmin.local -q "addprinc -pw $ALICE_PW alice" >/dev/null
kadmin.local -q "addprinc -pw $WS_PW ws\$" >/dev/null
# One salt for both names, so one password gives one key.
kadmin.local -q "addprinc -pw $SHARED_PW -e aes256-cts-hmac-sha1-96:onlyrealm HTTP/localhost" >/dev/null
kadmin.local -q "addprinc -pw $SHARED_PW -e aes256-cts-hmac-sha1-96:onlyrealm HTTP/alias.coqui.test" >/dev/null
kadmin.local -q "addprinc -randkey HOST/localhost" >/dev/null
kadmin.local -q "ktadd -norandkey -k /out/svc.keytab HTTP/localhost" >/dev/null
kadmin.local -q "ktadd -k /out/svc.keytab HOST/localhost" >/dev/null
chmod 644 /out/svc.keytab
krb5kdc
touch /out/ready
exec sleep infinity
