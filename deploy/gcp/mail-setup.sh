#!/usr/bin/env bash
# Installed on the VM as /usr/local/sbin/costorah-mail-setup. Sets up msmtp so the cloud can send sign-up codes
# through your mail provider's SMTP server, then restarts the cloud:
#   sudo costorah-mail-setup
# Resend: server smtp.resend.com, port 465, user name resend, password: an API key with sending access only.
# Google Cloud blocks outgoing port 25, so use the provider's port 587 (STARTTLS) or 465 (TLS).
# The password is written to /etc/msmtprc, readable only by root and the costorah group.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
ENVFILE=/etc/costorah/cloud.env
[ -f "$ENVFILE" ] || { echo "$ENVFILE missing; run deploy.sh first" >&2; exit 1; }

ask() { local v; read -r -p "$1: " v; printf '%s' "$v"; }
host="$(ask 'SMTP server (Resend: smtp.resend.com)')"
port="$(ask 'Port [587] (Resend: 465)')"; port="${port:-587}"
user="$(ask 'SMTP user name (Resend: resend)')"
from="$(ask 'From address the provider lets you send as (e.g. support@costorah.com)')"
read -r -s -p "SMTP password or API key (not shown): " pass; echo

[[ "$host" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "not a host name" >&2; exit 1; }
[[ "$port" =~ ^(587|465|2525)$ ]] || { echo "use port 587, 465 or 2525 (Google Cloud blocks 25)" >&2; exit 1; }
[[ "$from" =~ ^[^@[:space:]\<\>\"]+@[A-Za-z0-9.-]+$ ]] || { echo "not an e-mail address" >&2; exit 1; }
[[ -n "$user" && "$user" != *[[:space:]]* ]] || { echo "user name must not be empty or contain spaces" >&2; exit 1; }
[ -n "$pass" ] || { echo "empty password" >&2; exit 1; }

starttls=on
[ "$port" = 465 ] && starttls=off
umask 077
tmp="$(mktemp /etc/msmtprc.XXXXXX)"
cat >"$tmp" <<RC
# written by costorah-mail-setup
defaults
auth on
tls on
tls_starttls $starttls
tls_trust_file /etc/ssl/certs/ca-certificates.crt

account default
host $host
port $port
user $user
from $from
password $pass
RC
chown root:costorah "$tmp"
chmod 0640 "$tmp"
mv -f "$tmp" /etc/msmtprc

# COSTORAH_MAIL and COSTORAH_MAIL_FROM in the cloud's settings
grep -v -e '^COSTORAH_MAIL=' -e '^COSTORAH_MAIL_FROM=' "$ENVFILE" >"$ENVFILE.new"
{
  echo 'COSTORAH_MAIL="command:/usr/bin/msmtp -t"'
  echo "COSTORAH_MAIL_FROM=\"Costorah <$from>\""
} >>"$ENVFILE.new"
chown root:costorah "$ENVFILE.new"
chmod 0640 "$ENVFILE.new"
mv -f "$ENVFILE.new" "$ENVFILE"

test_to="$(ask 'Send a test message to (empty to skip)')"
if [ -n "$test_to" ]; then
  [[ "$test_to" =~ ^[^@[:space:]\<\>\"]+@[A-Za-z0-9.-]+$ ]] || { echo "not an e-mail address" >&2; exit 1; }
  if printf 'From: Costorah <%s>\r\nTo: %s\r\nSubject: Costorah mail test\r\n\r\nMail from the Costorah account server works.\r\n' "$from" "$test_to" |
    runuser -u costorah -- env HOME=/var/lib/costorah /usr/bin/msmtp -t; then
    echo "sent; check $test_to"
  else
    echo "the test message failed; check the SMTP settings and run costorah-mail-setup again" >&2
  fi
fi
systemctl restart costorah-cloud
echo "Mail set up; the cloud was restarted."
