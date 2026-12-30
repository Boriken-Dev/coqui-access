#!/bin/bash
# Provisions the Active Directory domain COQUI.TEST (NetBIOS name COQUI) and starts its KDC.
#
# Mounted by the test:  /out (read-write) receives svc.keytab, bare.keytab, `sids` (an account's
#                       name and security identifier a line), then the file `ready`
# Environment:          ALICE_PW, MALLORY_PW, NADIA_PW (the passwords of three ordinary accounts)
# Accounts:             alice; mallory, whose userPrincipalName is alice@other.test; nadia, whose
#                       userPrincipalName is carol@COQUI.TEST; svc, which holds HTTP/localhost;
#                       bare, which holds HTTP/bare.coqui.test and is marked
#                       NO_AUTH_DATA_REQUIRED, so its tickets carry no PAC
set -eu
REALM=COQUI.TEST

cat > /etc/krb5.conf <<KRB
[libdefaults]
  default_realm = $REALM
  dns_lookup_kdc = false
  dns_lookup_realm = false
  rdns = false
KRB
rm -f /etc/samba/smb.conf
# The file permissions of the domain's share are left out: a KDC has no use for them.
cat > /provision.py <<'PY'
import sys
import samba.provision
from samba.netcmd.main import samba_tool
samba.provision.setsysvolacl = lambda *args, **kwargs: None
sys.exit(samba_tool(*sys.argv[1:]))
PY
python3 /provision.py domain provision --realm=$REALM --domain=COQUI --server-role=dc \
    --dns-backend=NONE --adminpass="Aa1-$(head -c 24 /dev/urandom | base64)" >/provision.log 2>&1 \
    || { cat /provision.log; exit 1; }
samba-tool domain passwordsettings set --complexity=off >/dev/null
samba-tool user create alice "$ALICE_PW" >/dev/null
samba-tool user create mallory "$MALLORY_PW" >/dev/null
samba-tool user create nadia "$NADIA_PW" >/dev/null
samba-tool user create svc --random-password >/dev/null
samba-tool user create bare --random-password >/dev/null
samba-tool user rename nadia --upn=carol@$REALM >/dev/null
samba-tool spn add HTTP/localhost svc >/dev/null
samba-tool spn add HTTP/bare.coqui.test bare >/dev/null
# other.test is no suffix of this domain, which samba-tool asks for and the directory does not.
# bare is NORMAL_ACCOUNT and NO_AUTH_DATA_REQUIRED.
ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null <<LDIF
dn: CN=mallory,CN=Users,DC=coqui,DC=test
changetype: modify
replace: userPrincipalName
userPrincipalName: alice@other.test

dn: CN=bare,CN=Users,DC=coqui,DC=test
changetype: modify
replace: userAccountControl
userAccountControl: $((0x200 | 0x2000000))
LDIF
samba-tool domain exportkeytab /out/svc.keytab --principal=HTTP/localhost >/dev/null
samba-tool domain exportkeytab /out/bare.keytab --principal=HTTP/bare.coqui.test >/dev/null
for account in alice mallory nadia; do
    echo "$account $(samba-tool user show $account --attributes=objectSid | sed -n 's/^objectSid: //p')"
done > /out/sids
chmod 644 /out/*

samba --foreground --no-process-group --debug-stdout </dev/null &
until (echo > /dev/tcp/127.0.0.1/88) 2>/dev/null; do
    kill -0 $!
    sleep 0.2
done
touch /out/ready
wait
