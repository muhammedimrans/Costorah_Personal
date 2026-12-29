#!/usr/bin/env bash
# How many copies of Costorah are out there? Reads GitHub's own public download counts (and npm's, if it answers);
# Costorah itself sends nothing for this.
#
#   scripts/installs.sh            # print the counts, and save today's line in ~/.costorah-installs.csv
#
# Run it once a day or once a week. Every running copy looks for updates once a day and once after each start, so the
# daily growth of manifest.json is a rough count of active copies; copies that do not look for updates are missing in it.
set -euo pipefail
R="${COSTORAH_REPO:-muhammedimrans/Costorah_Personal}"
log="${COSTORAH_INSTALLS_LOG:-$HOME/.costorah-installs.csv}"
command -v gh >/dev/null || { echo "This needs the GitHub program gh: https://cli.github.com" >&2; exit 2; }
rows=$(gh api --paginate "repos/$R/releases?per_page=100" --jq '.[] | select(.draft | not) | .tag_name as $t | .assets[] | [$t, .name, .download_count] | @tsv')
[ -n "$rows" ] || { echo "No releases found." >&2; exit 1; }
echo "Program downloads (installs, updates, tests and robots together):"
printf '%s\n' "$rows" | awk -F'\t' '
  $2 ~ /^aineb-agent-|\.deb$/ { n[$1] += $3; all += $3; k = $2; sub(/^aineb-agent-/, "", k); sub(/-.*/, "", k); if ($2 ~ /\.deb$/) k = "linux (.deb)"; s[k] += $3; if (!($1 in seen)) { seen[$1]; o[++c] = $1 } }
  END { for (i = 1; i <= c; i++) printf "  %-10s %6d\n", o[i], n[o[i]]; printf "  %-10s %6d\n\nBy system:\n", "all", all; for (x in s) printf "  %-14s %6d\n", x, s[x] | "sort" }'
looks=$(printf '%s\n' "$rows" | awk -F'\t' '$2 == "manifest.json" { n += $3 } END { print n + 0 }')
all=$(printf '%s\n' "$rows" | awk -F'\t' '$2 ~ /^aineb-agent-|\.deb$/ { n += $3 } END { print n + 0 }')
npm=$(curl -fsS -m 10 https://api.npmjs.org/downloads/point/last-week/costorah 2>/dev/null | sed -n 's/.*"downloads":\([0-9]*\).*/\1/p' || true)
echo
echo "npm, last week: ${npm:-no answer}"
now=$(date +%s)
if [ -s "$log" ]; then
  IFS=, read -r t0 _ l0 _ < <(tail -1 "$log")
  if [ $((now - t0)) -ge 3600 ]; then
    awk -v a="$looks" -v b="$l0" -v t="$((now - t0))" 'BEGIN { printf "Looks for updates since the last run: %d, about %.0f a day (a rough count of active copies)\n", a - b, (a - b) * 86400 / t }'
  else
    echo "The last run was less than an hour ago: run it again tomorrow for the number of active copies."
  fi
else
  echo "Looks for updates so far: $looks. Run this again tomorrow for a rough number of active copies."
fi
if [ ! -s "$log" ] || [ $((now - ${t0:-0})) -ge 3600 ]; then echo "$now,$all,$looks,${npm:-}" >> "$log"; fi
echo "People with an account: costorah-cloud stats, on the server."
