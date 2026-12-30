#!/usr/bin/env bash
# Runs ON the VM as root; deploy.sh copies it there with deploy.env, mail-setup.sh and the source tarball and runs
#   sudo bash ./costorah-deploy/provision.sh
# Safe to run again: it rebuilds only when the commit changed, and keeps the database, the signing key, the
# settings in /etc/costorah/cloud.env, the mail settings and the certificate. The build folder is kept between runs
# and the source is synced file by file, so an update recompiles only what changed; the Rust toolchain is updated
# only with RUST_UPDATE=yes in deploy.env, because a new compiler means a full rebuild.
set -euo pipefail

say() { printf '\n\033[1m-- %s\033[0m\n' "$*"; }
die() { printf 'provision.sh: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root (sudo)"

here="$(cd "$(dirname "$0")" && pwd)"
[ -f "$here/deploy.env" ] || die "deploy.env missing next to provision.sh"
DOMAIN="$(sed -n 's/^DOMAIN=//p' "$here/deploy.env")"
SIGNUP="$(sed -n 's/^SIGNUP=//p' "$here/deploy.env")"
LE_EMAIL="$(sed -n 's/^LE_EMAIL=//p' "$here/deploy.env")"
COMMIT="$(sed -n 's/^COMMIT=//p' "$here/deploy.env")"
RUST_UPDATE="$(sed -n 's/^RUST_UPDATE=//p' "$here/deploy.env")"
[[ "$DOMAIN" =~ ^[a-z0-9.-]+$ ]] || die "bad DOMAIN in deploy.env"
case "$SIGNUP" in open | invite | closed) ;; *) die "bad SIGNUP in deploy.env" ;; esac
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "bad COMMIT in deploy.env"
[ -z "$LE_EMAIL" ] || [[ "$LE_EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+$ ]] || die "bad LE_EMAIL in deploy.env"

DATA=/var/lib/costorah
DATA_DEV=/dev/disk/by-id/google-costorah-data
BIN=/usr/local/bin/costorah-cloud
ENVFILE=/etc/costorah/cloud.env
CERT_DIR="/etc/letsencrypt/live/$DOMAIN"

# ---------- disks ----------
say "Database disk at $DATA"
[ -e "$DATA_DEV" ] || die "the costorah-data disk is not attached"
if ! blkid "$DATA_DEV" >/dev/null 2>&1; then
  echo "new disk: making an ext4 file system on it"
  mkfs.ext4 -q -L costorah-data -m 0 "$DATA_DEV"
fi
mkdir -p "$DATA"
uuid="$(blkid -s UUID -o value "$DATA_DEV")"
grep -q "UUID=$uuid" /etc/fstab || echo "UUID=$uuid $DATA ext4 defaults,nofail,discard 0 2" >>/etc/fstab
mountpoint -q "$DATA" || mount "$DATA"

say "Swap file (the Rust build needs more than 2 GB of memory)"
if ! grep -qx /swapfile <<<"$(swapon --show=NAME --noheadings)"; then
  [ -f /swapfile ] || { fallocate -l 2G /swapfile; chmod 600 /swapfile; mkswap /swapfile >/dev/null; }
  swapon /swapfile
fi
grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >>/etc/fstab

# ---------- packages and users ----------
say "Packages (Debian): build tools, nginx, certbot, msmtp, sqlite3, automatic security updates"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends build-essential pkg-config libssl-dev ca-certificates curl \
  nginx certbot msmtp sqlite3 rsync unattended-upgrades
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true

say "Users: costorah runs the server, costorah-build builds it"
id costorah >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin costorah
id costorah-build >/dev/null 2>&1 || useradd --system --create-home --home-dir /opt/costorah-build --shell /bin/bash costorah-build
chown costorah:costorah "$DATA"
chmod 700 "$DATA"

# ---------- build ----------
as_build() {
  runuser -u costorah-build -- env HOME=/opt/costorah-build CARGO_HOME=/opt/costorah-build/.cargo \
    RUSTUP_HOME=/opt/costorah-build/.rustup PATH=/opt/costorah-build/.cargo/bin:/usr/local/bin:/usr/bin:/bin "$@"
}
deployed="$(cat /usr/local/lib/costorah/commit 2>/dev/null || true)"
if [ -x "$BIN" ] && [ "$deployed" = "$COMMIT" ] && [ "${FORCE_BUILD:-no}" != yes ]; then
  say "Commit ${COMMIT:0:12} is already installed; not rebuilding"
else
  say "Rust toolchain for costorah-build"
  if [ -x /opt/costorah-build/.cargo/bin/rustup ]; then
    if [ "$RUST_UPDATE" = yes ]; then as_build rustup update stable; else echo "installed; kept as it is (RUST_UPDATE=yes updates it, then everything is rebuilt)"; fi
  else
    as_build bash -c 'cd /opt/costorah-build && curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal --default-toolchain stable'
  fi
  say "Building costorah-cloud from commit ${COMMIT:0:12}"
  # unpack into a fresh folder, then copy over only the files whose content changed: cargo decides what to
  # recompile from file times, and the build folder (/opt/costorah-build/src/target) stays between runs
  rm -rf /opt/costorah-build/incoming
  install -d -o costorah-build -g costorah-build /opt/costorah-build/incoming /opt/costorah-build/src
  install -m 0644 -o costorah-build -g costorah-build "$here/costorah-src.tar.gz" /opt/costorah-build/costorah-src.tar.gz
  as_build tar -xzf /opt/costorah-build/costorah-src.tar.gz -C /opt/costorah-build/incoming
  as_build rsync -rlp --checksum --delete --exclude=/target/ /opt/costorah-build/incoming/ /opt/costorah-build/src/
  rm -rf /opt/costorah-build/incoming
  started=$SECONDS
  as_build bash -c 'cd /opt/costorah-build/src && cargo build --release --locked -p costorah-cloud'
  echo "built in $(((SECONDS - started) / 60)) min $(((SECONDS - started) % 60)) s"
  install -m 0755 -o root -g root /opt/costorah-build/src/target/release/costorah-cloud "$BIN.new"
  mv -f "$BIN.new" "$BIN"
  install -d /usr/local/lib/costorah
  echo "$COMMIT" >/usr/local/lib/costorah/commit
fi

# ---------- settings ----------
say "Settings in $ENVFILE"
install -d -m 0750 -o root -g costorah /etc/costorah
if [ ! -f "$ENVFILE" ]; then
  umask 027
  cat >"$ENVFILE" <<ENV
# Costorah cloud settings (test deployment). Edit, then: sudo systemctl restart costorah-cloud
COSTORAH_CLOUD_ORIGIN=https://$DOMAIN
COSTORAH_CLOUD_LISTEN=127.0.0.1:8787
COSTORAH_CLOUD_DB=$DATA/costorah-cloud.db
COSTORAH_CLOUD_KEY=$DATA/costorah-cloud.key
COSTORAH_SIGNUP=$SIGNUP
# on: accounts get 30 free days of Pro and are then on Free, unless they have a plan. Off: everything is free for everybody.
COSTORAH_PLANS=off
# stderr: sign-up codes go to the log (journalctl -u costorah-cloud). sudo costorah-mail-setup sets up real mail.
COSTORAH_MAIL=stderr
ENV
  chown root:costorah "$ENVFILE"
  chmod 0640 "$ENVFILE"
  umask 022
else
  echo "kept as it is (edit it by hand to change settings)"
  grep -qx "COSTORAH_CLOUD_ORIGIN=https://$DOMAIN" "$ENVFILE" ||
    echo "NOTE: COSTORAH_CLOUD_ORIGIN in $ENVFILE is not https://$DOMAIN. Passkeys only work on the origin set there."
fi

say "Helper commands: costorah-admin and costorah-mail-setup"
cat >/usr/local/sbin/costorah-admin <<'ADMIN'
#!/bin/sh
# Operator commands of the cloud (invites, plan keys, an account's plan, counts), run as the costorah user.
#   sudo costorah-admin invite create --count 5 --days 28
#   sudo costorah-admin stats
set -eu
if [ "$#" -eq 0 ]; then
  cat >&2 <<'USAGE'
usage: sudo costorah-admin invite create [--count N] [--uses N] [--days N] [--note TEXT] | invite list | invite revoke CODE
       sudo costorah-admin key create --plan pro|power|unlimited [--for-days N] [--uses N] [--days N] [--note TEXT] | key list | key revoke KEY
       sudo costorah-admin account plan EMAIL pro|power|unlimited [--for-days N] | account plan EMAIL none | account codes EMAIL
       sudo costorah-admin stats
USAGE
  exit 2
fi
cd /var/lib/costorah
exec runuser -u costorah -- env COSTORAH_CLOUD_DB=/var/lib/costorah/costorah-cloud.db /usr/local/bin/costorah-cloud "$@"
ADMIN
chmod 0755 /usr/local/sbin/costorah-admin
install -m 0755 "$here/mail-setup.sh" /usr/local/sbin/costorah-mail-setup

# ---------- service ----------
say "systemd service costorah-cloud"
cat >/etc/systemd/system/costorah-cloud.service <<'UNIT'
[Unit]
Description=Costorah cloud (test deployment)
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/var/lib/costorah

[Service]
User=costorah
Group=costorah
EnvironmentFile=/etc/costorah/cloud.env
WorkingDirectory=/var/lib/costorah
ExecStart=/usr/local/bin/costorah-cloud
Restart=on-failure
RestartSec=2
# the server reports every 20 seconds that it can still read its database; after a minute of silence systemd restarts it
WatchdogSec=60
NotifyAccess=main
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ReadWritePaths=/var/lib/costorah
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable costorah-cloud >/dev/null 2>&1
systemctl restart costorah-cloud
# the server needs a moment to open its port; ask quietly until it answers, then once more out loud
for _ in $(seq 1 30); do
  sleep 1
  curl -fs -o /dev/null http://127.0.0.1:8787/healthz 2>/dev/null && break
done
curl -fsS -o /dev/null http://127.0.0.1:8787/healthz || { journalctl -u costorah-cloud -n 30 --no-pager; die "the server did not start"; }
echo "server answers on 127.0.0.1:8787"

# ---------- nginx ----------
say "nginx: per-IP limit on sign-up and sign-in, real client IPs behind Cloudflare"
rm -f /etc/nginx/sites-enabled/default
install -d /var/www/certbot
# Cloudflare's published ranges. Trusting CF-Connecting-IP only from them is safe whether or not the Cloudflare
# proxy is on: with it off, no request comes from these ranges, so the header is ignored.
cf_tmp="$(mktemp)"
if curl -fsS https://www.cloudflare.com/ips-v4 >"$cf_tmp" && echo >>"$cf_tmp" && curl -fsS https://www.cloudflare.com/ips-v6 >>"$cf_tmp"; then
  {
    echo "# Cloudflare ranges, fetched by provision.sh $(date -u +%F)"
    grep -E '^[0-9a-fA-F:.]+/[0-9]+$' "$cf_tmp" | sed 's/.*/set_real_ip_from &;/'
    echo "real_ip_header CF-Connecting-IP;"
  } >/etc/nginx/conf.d/costorah-cloudflare.conf
else
  echo "could not fetch Cloudflare's ranges; keeping the previous list (if any)"
  [ -f /etc/nginx/conf.d/costorah-cloudflare.conf ] || echo "# Cloudflare ranges could not be fetched; run provision.sh again" >/etc/nginx/conf.d/costorah-cloudflare.conf
fi
rm -f "$cf_tmp"

cat >/etc/nginx/conf.d/costorah-limits.conf <<'LIMITS'
# About 30 requests a minute per client on sign-up, sign-in, recovery and device codes. An IPv6 client
# counts by its /64, because one customer has all of those addresses.
map $remote_addr $costorah_client {
    default $binary_remote_addr;
    "~^(?<net>(?:[0-9a-f]+:){4})" $net;
    "~^(?<net>[0-9a-f:]*?)::" $net;
}
limit_req_zone $costorah_client zone=costorah_auth:10m rate=30r/m;
limit_req_status 429;
LIMITS

# No record of visitors (docs/legal/PRIVACY.md): no access log, and of errors only those that stop nginx, because the
# others carry the visitor's IP address. The line goes into every server block, or nginx.conf's own logs would count.
no_log='    access_log off;
    error_log /var/log/nginx/error.log emerg;'

write_site() { # $1 = with-tls | http-only
  {
    cat <<SITE
# Costorah cloud at $DOMAIN (written by deploy/gcp/provision.sh; changes here are replaced on the next run)
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
$no_log
    return 444;
}
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
$no_log
    location /.well-known/acme-challenge/ { root /var/www/certbot; }
    location / { return 301 https://\$host\$request_uri; }
}
SITE
    if [ "$1" = with-tls ]; then
      cat <<SITE
server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
$no_log
    ssl_reject_handshake on;
}
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name $DOMAIN;
    ssl_certificate     $CERT_DIR/fullchain.pem;
    ssl_certificate_key $CERT_DIR/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:costorah_tls:10m;
    # Strict-Transport-Security and the other security headers come from costorah-cloud itself
$no_log
    server_tokens off;
    client_max_body_size 256k;

    proxy_http_version 1.1;
    proxy_set_header Host \$host;
    proxy_set_header X-Forwarded-For \$remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_read_timeout 75s;  # phone approvals long-poll for up to 30 s

    location /.well-known/acme-challenge/ { root /var/www/certbot; }
    location ~ ^/v1/(signup/|login/|recover/|device/code\$) {
        limit_req zone=costorah_auth burst=10 nodelay;
        proxy_pass http://127.0.0.1:8787;
    }
    location / {
        proxy_pass http://127.0.0.1:8787;
    }
}
SITE
    fi
  } >/etc/nginx/sites-available/costorah
  ln -sf /etc/nginx/sites-available/costorah /etc/nginx/sites-enabled/costorah
  nginx -t
  systemctl reload nginx || systemctl restart nginx
}

if [ -f "$CERT_DIR/fullchain.pem" ]; then
  write_site with-tls
else
  write_site http-only
  say "Let's Encrypt certificate for $DOMAIN"
  echo "certbot now asks you to agree to the Let's Encrypt terms (and for an e-mail if LE_EMAIL was not set)."
  echo "$DOMAIN must already point at this VM, with the Cloudflare proxy off (DNS only)."
  email_args=()
  if [ -n "$LE_EMAIL" ]; then email_args=(--email "$LE_EMAIL"); fi
  if certbot certonly --webroot -w /var/www/certbot -d "$DOMAIN" "${email_args[@]}" --deploy-hook "systemctl reload nginx"; then
    write_site with-tls
  else
    die "no certificate yet. Check that $DOMAIN points at this VM's address, then run deploy.sh again."
  fi
fi

say "Check through nginx"
if curl -fsS --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/v1/signup/mode"; then
  echo
  echo "https://$DOMAIN answers."
else
  die "nginx does not answer for https://$DOMAIN"
fi
if [ -s /var/log/nginx/access.log ] || [ -e /var/log/nginx/access.log.1 ]; then
  echo "Visitor logs from before are still in /var/log/nginx (nothing new is added). To delete them for good:"
  echo "  sudo find /var/log/nginx -name '*.log*' -delete && sudo systemctl restart nginx"
fi
grep -q '^COSTORAH_MAIL=stderr' "$ENVFILE" && echo "Mail is not set up yet: sign-up codes are in 'journalctl -u costorah-cloud'. Run: sudo costorah-mail-setup"
echo "Deployed commit ${COMMIT:0:12}."
