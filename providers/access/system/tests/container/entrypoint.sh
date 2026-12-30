#!/bin/bash
# Makes the accounts and the PAM services the tests ask about, then waits.
#
# Environment: ACCOUNT_PW, the password of every account.
# Accounts:    each is named for what was done to it; `plain` and `neighbour` are as made.
# Services:    coqui-access is the README's example; the others are named for their account part.
set -eu

for name in plain neighbour locked expired nologin must-change aged aged-out; do
  useradd -M "$name"
  echo "$name:$ACCOUNT_PW" | chpasswd
done
usermod -L locked
chage -E 0 expired
usermod -s /sbin/nologin nologin
chage -d 0 must-change
chage -d 2020-01-01 -M 30 aged
chage -d 2020-01-01 -M 30 -I 1 aged-out

if [ -e /etc/pam.d/common-account ]; then
  auth="@include common-auth" account="@include common-account"
else
  auth="auth include system-auth" account="account include system-auth"
fi
service() { printf '%s\n' "$auth" "${@:2}" > "/etc/pam.d/$1"; }
service coqui-access "$account"
service counted "account optional pam_exec.so quiet /count.sh" "$account"
service closed-now "account required pam_time.so conffile=/etc/closed.conf" "$account"
service shut "account required pam_nologin.so file=/etc/shut" "$account"
service no-module "account required pam_no_such_module.so"
service no-pass-expiry "account required pam_unix.so no_pass_expiry"
service broken-shadow "account required pam_unix.so broken_shadow"
service vanishing "$account"
printf 'auth required pam_unix.so\n' > /etc/pam.d/only-auth
printf 'account requird pam_unix.so\n' > /etc/pam.d/bad-control
printf 'acount required pam_unix.so\n' > /etc/pam.d/bad-type
cat > /etc/pam.d/counts-failures <<'PAM'
auth required pam_faillock.so preauth deny=3
auth sufficient pam_unix.so nodelay
auth [default=die] pam_faillock.so authfail deny=3
account required pam_faillock.so
account required pam_unix.so
PAM
cat > /etc/pam.d/counts-in-auth <<'PAM'
auth required pam_faillock.so preauth deny=3
auth [success=1 default=bad] pam_unix.so nodelay
auth [default=die] pam_faillock.so authfail deny=3
auth sufficient pam_faillock.so authsucc deny=3
auth required pam_deny.so
account required pam_unix.so
PAM
mkdir -p /usr/lib/pam.d
printf '%s\n' "$account" > /usr/lib/pam.d/in-usr-lib

printf '#!/bin/sh\necho asked >> /run/asked\n' > /count.sh
chmod 755 /count.sh
touch /run/asked
echo 'closed-now;*;plain;!Al0000-2400' > /etc/closed.conf
echo 'closed for the night' > /etc/shut

touch /ready
exec sleep infinity
