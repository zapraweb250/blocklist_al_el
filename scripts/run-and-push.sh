#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="/opt/custom-dns-blocklist"
cd "$REPO_DIR"

/usr/bin/nice -n 15 /usr/bin/ionice -c 2 -n 7 /usr/bin/python3 "$REPO_DIR/scripts/build_blocklist.py"

git add -A
if git diff --cached --quiet; then
  echo "[GIT] Tidak ada perubahan file yang di-track, lewati commit/push."
  exit 0
fi

STAMP="$(date -u '+%Y-%m-%d %H:%M UTC')"
git commit -m "Auto-build DNS blocklist (${STAMP})"
GIT_SSH_COMMAND="ssh -i /home/opc/.ssh/id_ed25519_al_el_block_list -o IdentitiesOnly=yes" git push origin main
echo "[GIT] Berhasil push ke origin/main (${STAMP})."
