#!/usr/bin/env bash
# Removes the Costorah test deployment that deploy.sh made. Run in Google Cloud Shell:
#   PROJECT_ID=costorah-test-12345 deploy/gcp/teardown.sh
#   PROJECT_ID=costorah-test-12345 deploy/gcp/teardown.sh --whole-project   # shut down the whole project instead
# It asks before each deletion. The database disk (all test accounts) is deleted only if you type its name.
# Snapshots that the daily schedule already took are kept until you delete them (they are billed while they exist).
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-}"
REGION="${REGION:-asia-south1}"
ZONE="${ZONE:-${REGION}-a}"
NET=costorah-net
FW_WEB=costorah-allow-web
FW_SSH=costorah-allow-iap-ssh
IP_NAME=costorah-ip
DISK=costorah-data
POLICY=costorah-daily-snapshots
VM=costorah-vm

die() { printf 'teardown.sh: %s\n' "$*" >&2; exit 1; }
ask() { printf '%s [y/N] ' "$1"; read -r a; case "$a" in y | Y | yes | YES) return 0 ;; *) return 1 ;; esac; }
exists() { "$@" >/dev/null 2>&1; }
[ -n "$PROJECT_ID" ] || die "set PROJECT_ID"
gc() { gcloud --project="$PROJECT_ID" --quiet "$@"; }

if [ "${1:-}" = --whole-project ]; then
  echo "This shuts down project $PROJECT_ID and everything in it (Google keeps it restorable for about 30 days)."
  printf 'Type the project id to confirm: '
  read -r typed
  [ "$typed" = "$PROJECT_ID" ] || die "not confirmed; nothing deleted"
  gcloud projects delete "$PROJECT_ID" --quiet
  echo "Project $PROJECT_ID is shut down. Remove the app's A record in Cloudflare too."
  exit 0
fi

if exists gc compute instances describe "$VM" --zone="$ZONE" && ask "Delete VM $VM?"; then
  gc compute instances delete "$VM" --zone="$ZONE" --keep-disks=data
fi
if exists gc compute disks describe "$DISK" --zone="$ZONE"; then
  echo "The disk $DISK holds the database (all test accounts) and the cloud's signing key."
  printf 'Type %s to delete it, or press Enter to keep it: ' "$DISK"
  read -r typed
  if [ "$typed" = "$DISK" ]; then
    gc compute disks delete "$DISK" --zone="$ZONE"
  else
    echo "kept $DISK"
  fi
fi
if exists gc compute resource-policies describe "$POLICY" --region="$REGION"; then
  if exists gc compute disks describe "$DISK" --zone="$ZONE"; then
    echo "keeping the snapshot schedule: the kept disk still uses it"
  elif ask "Delete the snapshot schedule $POLICY?"; then
    gc compute resource-policies delete "$POLICY" --region="$REGION"
  fi
fi
if exists gc compute addresses describe "$IP_NAME" --region="$REGION" && ask "Release the static IP $IP_NAME?"; then
  gc compute addresses delete "$IP_NAME" --region="$REGION"
fi
for rule in "$FW_WEB" "$FW_SSH"; do
  if exists gc compute firewall-rules describe "$rule" && ask "Delete firewall rule $rule?"; then
    gc compute firewall-rules delete "$rule"
  fi
done
if exists gc compute networks describe "$NET" && ask "Delete network $NET?"; then
  gc compute networks delete "$NET" || echo "the network is still in use; delete what uses it first"
fi
echo
echo "Snapshots left from the daily schedule (delete with: gcloud compute snapshots delete NAME --project=$PROJECT_ID):"
gc compute snapshots list --filter="sourceDisk~$DISK" --format='table(name,creationTimestamp,storageBytes)' || true
echo "Remove the A record for the app in Cloudflare too."
