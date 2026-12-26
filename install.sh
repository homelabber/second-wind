#!/usr/bin/env bash
# Installs or updates the backup server on this Linux machine: sudo ./install.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
cd "$(dirname "$(readlink -f "$0")")"

if ! python3 -c 'import sys, ensurepip, venv; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
  command -v apt-get >/dev/null && apt-get update -qq && apt-get install -y -qq python3-venv
  python3 -c 'import sys, ensurepip, venv; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 or newer, with venv, is needed."; exit 1; }
fi

id second-wind >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin second-wind
[ -x /opt/second-wind/bin/python ] || python3 -m venv /opt/second-wind
echo "Installing..."
build=$(mktemp -d); trap 'rm -rf "$build"' EXIT
cp -r pyproject.toml second_wind "$build"
/opt/second-wind/bin/pip install -q --upgrade "$build"
version() { (cd "$1" && PYTHONDONTWRITEBYTECODE=1 /opt/second-wind/bin/python -c 'import second_wind; print(second_wind.BUILD)'); }
new=$(version "$build")
[ "$(version /)" = "$new" ] || { echo "The new version was not installed. The old one is still there."; exit 1; }
install -m 644 systemd/second-wind.service /etc/systemd/system/second-wind.service
systemctl daemon-reload
systemctl enable -q second-wind
systemctl restart second-wind

for _ in $(seq 30); do
  (exec 3<>/dev/tcp/127.0.0.1/8443) 2>/dev/null && break
  sleep 1
done
systemctl is-active -q second-wind || { journalctl -u second-wind -n 20 --no-pager; exit 1; }
echo
echo "Installed version:     $new"
echo "Open in your browser:  https://$(hostname -I | awk '{print $1}'):8443"
if [ -f /var/lib/second-wind/setup-code ]; then
  echo "Setup code:            $(cat /var/lib/second-wind/setup-code)"
fi
echo "The browser warns about the certificate on the first visit, because this server made its own."
