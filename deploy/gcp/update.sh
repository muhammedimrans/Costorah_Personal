#!/usr/bin/env bash
# Update the Costorah cloud on the Google Cloud VM to the newest code on main. Run in Google Cloud Shell, in the
# checkout you deployed from:
#
#   deploy/gcp/update.sh                                  # after the first time
#   PROJECT_ID=costorah-personal deploy/gcp/update.sh     # the first time (the project is then remembered). Google never
#                                                         # changes a project's ID, so it keeps the old name
#
# It pulls main, sends the code to the existing VM, rebuilds only what changed and restarts the server, which keeps
# answering until the restart. It creates nothing in Google Cloud and does not touch the database, the signing key,
# /etc/costorah/cloud.env, the mail settings or the certificate.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
branch="$(git -C "$repo" rev-parse --abbrev-ref HEAD)"
if [ "$branch" != main ]; then
  echo "update.sh: this checkout is on '$branch', not main. Run: git -C $repo checkout main" >&2
  exit 1
fi
echo "== Pulling main"
git -C "$repo" pull --ff-only origin main
exec "$repo/deploy/gcp/deploy.sh" --update
