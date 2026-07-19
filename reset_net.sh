#!/bin/bash
# Reset macOS networking: cycle Wi-Fi, flush DNS/routes, then re-run force_wifi.sh.

set -e

if [[ "$(uname)" != "Darwin" ]]; then
    echo "This script only works on macOS." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

wifi_dev="$(networksetup -listallhardwareports \
    | awk '/Hardware Port: Wi-Fi/{getline; print $2}')"

if [[ -z "$wifi_dev" ]]; then
    echo "Could not determine Wi-Fi device." >&2
    exit 1
fi

echo "Cycling Wi-Fi ($wifi_dev)..."
sudo ifconfig "$wifi_dev" down
sleep 2
sudo ifconfig "$wifi_dev" up

echo "Flushing DNS cache..."
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder 2>/dev/null || true

echo "Flushing route table..."
sudo route -n flush >/dev/null 2>&1 || true

echo "Waiting for Wi-Fi to reassociate..."
for i in {1..15}; do
    if ifconfig "$wifi_dev" | grep -q "status: active"; then
        break
    fi
    sleep 1
done

echo "Running force_wifi.sh..."
"$SCRIPT_DIR/force_wifi.sh"
