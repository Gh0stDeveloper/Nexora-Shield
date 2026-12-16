#!/bin/sh
# Nexora Shield server — install helper (PREPARED, not run).
#
# This script is part of the deploy bundle. It does
# nothing unless invoked with --apply on the target host,
# after the operator has decided where/domain/TLS mode
# (docs/SERVER.md §8 decision list). Default = dry run:
# prints every step it would take.
#
# Usage:
#   ./install.sh                 # dry run, prints plan
#   sudo ./install.sh --apply    # actually install
#   BINARY=/path/to/nexora-shield-server sudo ./install.sh --apply
set -eu

APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
BINARY="${BINARY:-./nexora-shield-server}"
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

run() {
    if [ "$APPLY" = 1 ]; then
        echo "+ $*"
        "$@"
    else
        echo "would run: $*"
    fi
}

echo "Nexora Shield server install plan (apply=$APPLY)"
echo "binary: $BINARY"
if [ "$APPLY" = 1 ] && [ ! -x "$BINARY" ]; then
    echo "error: binary '$BINARY' not found/executable." >&2
    echo "Build it first: cargo build --release -p nexora-shield-server --features tls" >&2
    exit 1
fi

# Dedicated system user, no shell.
if id nexora-shield >/dev/null 2>&1; then
    echo "user nexora-shield already exists"
else
    run useradd --system --home /var/lib/nexora-shield --shell /usr/sbin/nologin nexora-shield
fi

run install -d -o nexora-shield -g nexora-shield -m 0700 /var/lib/nexora-shield
run install -d -o root -g root -m 0755 /etc/nexora-shield
run install -m 0755 "$BINARY" /usr/local/bin/nexora-shield-server
run install -m 0644 "$HERE/nexora-shield-server.service" /etc/systemd/system/nexora-shield-server.service

if [ -f /etc/nexora-shield/server.env ]; then
    echo "/etc/nexora-shield/server.env exists; left untouched (secrets are the operator's)"
else
    run install -m 0600 "$HERE/server.env.example" /etc/nexora-shield/server.env
    echo "IMPORTANT: edit /etc/nexora-shield/server.env and replace every REPLACE_ME"
    echo "  /usr/local/bin/nexora-shield-server gen-token       (operator + device)"
    echo "  /usr/local/bin/nexora-shield-server gen-master-key  (key master)"
fi

run systemctl daemon-reload
echo
echo "Not started automatically. After editing server.env and"
echo "configuring the reverse proxy (Caddyfile.example /"
echo "nginx.conf.example) or native TLS certificates:"
echo "  sudo systemctl enable --now nexora-shield-server"
echo "  curl -s https://<domain>/v1/health"
echo "Custody note: disable swap on the host (client keystore"
echo "tmpfs pages must not reach disk). See docs/SERVER.md."
