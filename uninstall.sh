#!/usr/bin/env bash
# Removes ASHunter. Results and database are kept unless --purge is given.
#
#   sudo ./uninstall.sh            # remove binary and service
#   sudo ./uninstall.sh --purge    # also delete /usr/share/ASHunter and /var/lib/ashunter
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }

if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now ashunter >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/ashunter.service
  systemctl daemon-reload || true
fi
if [ "$(readlink /usr/bin/ashunter 2>/dev/null)" = /usr/local/bin/ashunter ]; then rm -f /usr/bin/ashunter; fi
rm -f /usr/local/bin/ashunter /run/ashunter/ashunter.sock

if [ "${1:-}" = "--purge" ]; then
  rm -rf /usr/share/ASHunter /var/lib/ashunter /var/log/ashunter.log
  echo "ASHunter removed, including all results and the database."
else
  echo "ASHunter removed. Kept: /usr/share/ASHunter and /var/lib/ashunter (use --purge to delete them)."
fi
