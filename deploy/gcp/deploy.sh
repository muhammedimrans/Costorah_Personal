#!/usr/bin/env bash
# Costorah cloud: a TEST deployment on Google Cloud (one small VM, nginx in front, Let's Encrypt certificate).
#
# Run it in Google Cloud Shell, from a checkout of this repository:
#
#   git clone https://github.com/muhammedimrans/Costorah_Personal.git
#   cd Costorah_Personal
#   PROJECT_ID=costorah-test-12345 deploy/gcp/deploy.sh
#
# Cloud Shell is already signed in as you, so no key or token is needed or made. The script says what each step does
# and stops for a yes before every step that creates something Google bills for. It is safe to run again: anything
# that already exists is kept, and running it again after `git pull` deploys the new code.
#
# Settings (environment variables; only PROJECT_ID is required):
#   PROJECT_ID        GCP project to use or create (6-30 characters: lower-case letters, digits, hyphens)
#   BILLING_ACCOUNT   billing account id (XXXXXX-XXXXXX-XXXXXX) to link to a new project; see `gcloud billing accounts list`
#   DOMAIN            public name of the web app (default app.costorah.com)
#   REGION / ZONE     default asia-south1 (Mumbai) / asia-south1-a
#   MACHINE_TYPE      default e2-small
#   DATA_DISK_GB      size of the disk that holds the database (default 10)
#   SIGNUP            invite (default: an invite code is needed), open or closed
#   LE_EMAIL          e-mail for Let's Encrypt expiry notices (asked by certbot if not set)
#   ASSUME_YES        yes to skip the questions (only once you know what it creates)
#   RUST_UPDATE       yes to update the Rust compiler on the VM first (then everything is rebuilt, ~20 minutes)
#
# Updating: `deploy/gcp/update.sh` (git pull, then this script with --update). With --update it creates nothing,
# leaves the project, network, IP, disk, DNS and certificate alone, and only sends the new code to the existing VM
# and rebuilds there. After a successful run the project, zone and domain are saved in
# ~/.config/costorah/gcp-deploy.env, so later runs need no settings.
#
# docs: deploy/gcp/README.md
set -euo pipefail

MODE=deploy
case "${1:-}" in
  --update) MODE=update ;;
  "") ;;
  *) echo "usage: deploy.sh [--update]" >&2; exit 2 ;;
esac

# what an earlier successful run saved (settings given now win)
SAVED="${XDG_CONFIG_HOME:-$HOME/.config}/costorah/gcp-deploy.env"
saved() { if [ -f "$SAVED" ]; then sed -n "s/^$1=//p" "$SAVED" | head -n 1; fi; }
PROJECT_ID="${PROJECT_ID:-$(saved PROJECT_ID)}"
REGION="${REGION:-$(saved REGION)}"
ZONE="${ZONE:-$(saved ZONE)}"
DOMAIN="${DOMAIN:-$(saved DOMAIN)}"

BILLING_ACCOUNT="${BILLING_ACCOUNT:-}"
DOMAIN="${DOMAIN:-app.costorah.com}"
REGION="${REGION:-asia-south1}"
ZONE="${ZONE:-${REGION}-a}"
MACHINE_TYPE="${MACHINE_TYPE:-e2-small}"
DATA_DISK_GB="${DATA_DISK_GB:-10}"
SIGNUP="${SIGNUP:-invite}"
LE_EMAIL="${LE_EMAIL:-}"
ASSUME_YES="${ASSUME_YES:-no}"
RUST_UPDATE="${RUST_UPDATE:-no}"

# resource names (teardown.sh uses the same ones)
NET=costorah-net
FW_WEB=costorah-allow-web
FW_SSH=costorah-allow-iap-ssh
IP_NAME=costorah-ip
DISK=costorah-data
POLICY=costorah-daily-snapshots
VM=costorah-vm
TAG=costorah-web
IAP_RANGE=35.235.240.0/20 # Google's range for SSH through Identity-Aware Proxy

n=0
step() { n=$((n + 1)); printf '\n\033[1m== %d. %s\033[0m\n' "$n" "$1"; }
info() { printf '   %s\n' "$*"; }
die() { printf '\ndeploy.sh: %s\n' "$*" >&2; exit 1; }
confirm() {
  [ "$ASSUME_YES" = yes ] && return 0
  printf '   %s [y/N] ' "$1"
  read -r answer
  case "$answer" in y | Y | yes | YES) ;; *) die "stopped; nothing more was created. Run the script again to go on." ;; esac
}
exists() { "$@" >/dev/null 2>&1; }

# ---------- checks before anything is created ----------
command -v gcloud >/dev/null || die "gcloud not found; run this in Google Cloud Shell"
command -v git >/dev/null || die "git not found"
[ -n "$PROJECT_ID" ] || die "set PROJECT_ID, e.g. PROJECT_ID=costorah-test-$RANDOM deploy/gcp/deploy.sh (for an update: the project you deployed to)"
[[ "$PROJECT_ID" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] || die "PROJECT_ID must be 6-30 lower-case letters, digits or hyphens, starting with a letter"
[[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || die "DOMAIN is not a host name: $DOMAIN"
case "$SIGNUP" in open | invite | closed) ;; *) die "SIGNUP must be open, invite or closed" ;; esac
case "$RUST_UPDATE" in yes | no) ;; *) die "RUST_UPDATE must be yes or no" ;; esac
[[ "$REGION" =~ ^[a-z0-9-]+$ && "$ZONE" =~ ^[a-z0-9-]+$ ]] || die "REGION and ZONE must be GCP names like asia-south1 and asia-south1-a"
[[ "$DATA_DISK_GB" =~ ^[0-9]+$ ]] || die "DATA_DISK_GB must be a number"
[ -z "$LE_EMAIL" ] || [[ "$LE_EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+$ ]] || die "LE_EMAIL is not an e-mail address"

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)" || die "run this from a git checkout of Costorah_Personal"
commit="$(git -C "$repo" rev-parse HEAD)"
account="$(gcloud config get-value account 2>/dev/null || true)"
[ -n "$account" ] || die "gcloud is not signed in (in Cloud Shell it is; elsewhere run: gcloud auth login)"

cat <<INFO
Costorah cloud test deployment
   signed in as   $account
   project        $PROJECT_ID
   web address    https://$DOMAIN
   VM             $VM ($MACHINE_TYPE, Debian 12) in $ZONE, database disk ${DATA_DISK_GB} GB
   sign-up        $SIGNUP
   code           commit ${commit:0:12} of this checkout
INFO
if [ -n "$(git -C "$repo" status --porcelain)" ]; then
  info "Note: this checkout has uncommitted changes. Only the committed code (HEAD) is deployed."
fi
gc() { gcloud --project="$PROJECT_ID" --quiet "$@"; }

if [ "$MODE" = update ]; then
  step "Update: the VM $VM in $ZONE must already exist (nothing is created)"
  exists gc compute instances describe "$VM" --zone="$ZONE" ||
    die "no VM $VM in $ZONE of project $PROJECT_ID. Check PROJECT_ID and ZONE, or run deploy.sh without --update to create it."
  if [ "$(gc compute instances describe "$VM" --zone="$ZONE" --format='value(status)')" != RUNNING ]; then
    confirm "The VM is stopped. Start it?"
    gc compute instances start "$VM" --zone="$ZONE"
  fi
  info "found and running"
else

# ---------- 1. project ----------
step "Project $PROJECT_ID"
if exists gcloud projects describe "$PROJECT_ID"; then
  info "exists, using it"
else
  info "does not exist yet. A new project costs nothing by itself."
  confirm "Create project $PROJECT_ID?"
  gcloud projects create "$PROJECT_ID" --name="Costorah test"
fi
billing="$(gcloud billing projects describe "$PROJECT_ID" --format='value(billingEnabled)' 2>/dev/null || true)"
if [ "$billing" != "True" ]; then
  if [ -z "$BILLING_ACCOUNT" ]; then
    info "Billing is not turned on for this project (or could not be read). The VM needs it."
    info "Your billing accounts:"
    gcloud billing accounts list --format='table(name.basename():label=ID,displayName,open)' || true
    die "run again with BILLING_ACCOUNT=<ID from the list> (or link billing in the console and run again)"
  fi
  confirm "Link billing account $BILLING_ACCOUNT to $PROJECT_ID? From here on the resources below are billed to it."
  gcloud billing projects link "$PROJECT_ID" --billing-account="$BILLING_ACCOUNT"
fi

# ---------- 2. APIs ----------
step "Turn on the Compute Engine and IAP APIs (free; IAP is used for SSH so port 22 is not open to the internet)"
gc services enable compute.googleapis.com iap.googleapis.com

# ---------- 3. network and firewall ----------
step "Network $NET and firewall: 80/443 open to everyone, SSH only through Google's IAP"
if exists gc compute networks describe "$NET"; then info "network exists"; else gc compute networks create "$NET" --subnet-mode=auto; fi
if exists gc compute firewall-rules describe "$FW_WEB"; then info "web rule exists"; else
  gc compute firewall-rules create "$FW_WEB" --network="$NET" --direction=INGRESS --action=ALLOW \
    --rules=tcp:80,tcp:443 --source-ranges=0.0.0.0/0 --target-tags="$TAG"
fi
if exists gc compute firewall-rules describe "$FW_SSH"; then info "SSH rule exists"; else
  gc compute firewall-rules create "$FW_SSH" --network="$NET" --direction=INGRESS --action=ALLOW \
    --rules=tcp:22 --source-ranges="$IAP_RANGE" --target-tags="$TAG"
fi

# ---------- 4. static IP ----------
step "Static IP address $IP_NAME (billed while it exists)"
if exists gc compute addresses describe "$IP_NAME" --region="$REGION"; then info "exists"; else
  confirm "Reserve a static IP address in $REGION?"
  gc compute addresses create "$IP_NAME" --region="$REGION"
fi
ip="$(gc compute addresses describe "$IP_NAME" --region="$REGION" --format='value(address)')"
info "address: $ip"

# ---------- 5. database disk and daily snapshots ----------
step "Disk $DISK (${DATA_DISK_GB} GB) for the database and signing key, with daily snapshots kept 7 days (billed)"
if exists gc compute disks describe "$DISK" --zone="$ZONE"; then info "disk exists (kept as it is)"; else
  confirm "Create the ${DATA_DISK_GB} GB database disk?"
  gc compute disks create "$DISK" --zone="$ZONE" --size="${DATA_DISK_GB}GB" --type=pd-balanced
fi
if exists gc compute resource-policies describe "$POLICY" --region="$REGION"; then info "snapshot schedule exists"; else
  confirm "Create a daily snapshot schedule (02:30 IST, kept 7 days)?"
  gc compute resource-policies create snapshot-schedule "$POLICY" --region="$REGION" \
    --daily-schedule --start-time=21:00 --max-retention-days=7 --on-source-disk-delete=keep-auto-snapshots
fi
if grep -q "$POLICY" <<<"$(gc compute disks describe "$DISK" --zone="$ZONE" --format='value(resourcePolicies)')"; then
  info "snapshot schedule attached"
else
  gc compute disks add-resource-policies "$DISK" --zone="$ZONE" --resource-policies="$POLICY"
fi

# ---------- 6. VM ----------
step "VM $VM ($MACHINE_TYPE, Debian 12, no Google service account) (billed)"
if exists gc compute instances describe "$VM" --zone="$ZONE"; then
  info "exists"
  if [ "$(gc compute instances describe "$VM" --zone="$ZONE" --format='value(status)')" != RUNNING ]; then
    confirm "The VM is stopped. Start it?"
    gc compute instances start "$VM" --zone="$ZONE"
  fi
else
  confirm "Create the VM?"
  gc compute instances create "$VM" --zone="$ZONE" --machine-type="$MACHINE_TYPE" \
    --image-family=debian-12 --image-project=debian-cloud --boot-disk-size=20GB --boot-disk-type=pd-balanced \
    --network="$NET" --address="$ip" --tags="$TAG" \
    --disk=name="$DISK",device-name="$DISK",mode=rw,boot=no,auto-delete=no \
    --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
    --no-service-account --no-scopes --metadata=enable-oslogin=TRUE
fi

# ---------- 7. DNS ----------
step "DNS: point $DOMAIN at $ip"
cat <<DNS
   In Cloudflare (dash.cloudflare.com > costorah.com > DNS > Records):
     - If $DOMAIN is attached to a Cloudflare Pages project, remove it there first
       (Workers & Pages > the project > Custom domains), or the records clash.
     - Add (or edit) a record:  Type A   Name ${DOMAIN%%.*}   IPv4 $ip   Proxy status: DNS only (grey cloud)
   Keep it "DNS only" until this script has the certificate. deploy/gcp/README.md says how to turn the
   Cloudflare proxy on afterwards.
DNS
seen=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  seen="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1 {print $1}' || true)"
  [ "$seen" = "$ip" ] && break
  if [ "$ASSUME_YES" = yes ]; then sleep 30; else
    printf '   %s resolves to "%s", not %s yet. Press Enter to check again (or type skip): ' "$DOMAIN" "${seen:-nothing}" "$ip"
    read -r answer
    [ "$answer" = skip ] && break
  fi
done
if [ "$seen" = "$ip" ]; then info "$DOMAIN -> $ip"; else
  info "$DOMAIN does not point at $ip yet. The certificate step on the VM will fail until it does; run this script again then."
fi

fi # end of the steps that create things (skipped by --update)

# ---------- 8. install on the VM ----------
step "Wait for SSH to the VM (through IAP)"
ssh_vm() { gc compute ssh "$VM" --zone="$ZONE" --tunnel-through-iap "$@"; }
for i in $(seq 1 20); do
  if ssh_vm --command=true >/dev/null 2>&1; then break; fi
  [ "$i" = 20 ] && die "could not reach the VM by SSH; wait a minute and run the script again"
  info "not ready yet ($i/20)"
  sleep 15
done

step "Send this checkout's code and the setup scripts to the VM"
tmp="$(mktemp -d)"
trap 'rm -rf -- "${tmp:?}"' EXIT
git -C "$repo" archive --format=tar.gz -o "$tmp/costorah-src.tar.gz" HEAD
cp "$here/provision.sh" "$here/mail-setup.sh" "$tmp/"
cat >"$tmp/deploy.env" <<ENV
DOMAIN=$DOMAIN
SIGNUP=$SIGNUP
LE_EMAIL=$LE_EMAIL
COMMIT=$commit
RUST_UPDATE=$RUST_UPDATE
ENV
ssh_vm --command='rm -rf ~/costorah-deploy && mkdir -p ~/costorah-deploy'
gc compute scp --zone="$ZONE" --tunnel-through-iap \
  "$tmp/costorah-src.tar.gz" "$tmp/provision.sh" "$tmp/mail-setup.sh" "$tmp/deploy.env" "$VM:~/costorah-deploy/"

if [ "$MODE" = update ]; then
  step "Rebuild and restart on the VM (only what changed is recompiled; the server keeps running until the restart)"
else
  step "Build and install on the VM (the first build takes 10-20 minutes on $MACHINE_TYPE)"
fi
ssh_vm -- -t 'sudo bash ./costorah-deploy/provision.sh'

# remember where this went, so `deploy/gcp/update.sh` needs no settings next time
mkdir -p "$(dirname "$SAVED")"
printf 'PROJECT_ID=%s\nREGION=%s\nZONE=%s\nDOMAIN=%s\n' "$PROJECT_ID" "$REGION" "$ZONE" "$DOMAIN" >"$SAVED"
if [ "$MODE" = update ]; then
  printf '\nUpdated https://%s to commit %s.\n' "$DOMAIN" "${commit:0:12}"
  exit 0
fi

cat <<DONE

Done. https://$DOMAIN should now show the Costorah sign-in page.

Next (see deploy/gcp/README.md):
  - Sign-up e-mail: until mail is set up, sign-up codes are only written to the server log. Set it up with
      gcloud compute ssh $VM --zone=$ZONE --tunnel-through-iap --project=$PROJECT_ID -- -t sudo costorah-mail-setup
  - Invite codes (SIGNUP=$SIGNUP):
      gcloud compute ssh $VM --zone=$ZONE --tunnel-through-iap --project=$PROJECT_ID -- sudo costorah-admin invite create --count 5 --days 28
  - A tester's laptop: aineb-agent login --server https://$DOMAIN
DONE
