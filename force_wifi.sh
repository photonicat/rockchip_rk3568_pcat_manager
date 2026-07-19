#!/bin/bash
# Force macOS to prefer Wi-Fi over all other network services.
# Reorders network services so Wi-Fi is first; others keep their relative order.

set -e

if [[ "$(uname)" != "Darwin" ]]; then
    echo "This script only works on macOS." >&2
    exit 1
fi

services=$(networksetup -listnetworkserviceorder \
    | awk -F'\\) ' '/^\([0-9]+\)/ {sub(/\r/,"",$2); print $2}')

if [[ -z "$services" ]]; then
    echo "Failed to read network services." >&2
    exit 1
fi

wifi=""
rest=()
while IFS= read -r svc; do
    [[ -z "$svc" ]] && continue
    if [[ "$svc" == "Wi-Fi" ]]; then
        wifi="$svc"
    else
        rest+=("$svc")
    fi
done <<< "$services"

if [[ -z "$wifi" ]]; then
    echo "No 'Wi-Fi' service found." >&2
    exit 1
fi

echo "Setting service order: Wi-Fi first, then ${rest[*]}"
sudo networksetup -ordernetworkservices "$wifi" "${rest[@]}"

echo "Done. Current default route:"
route -n get default 2>/dev/null | grep -E 'interface|gateway' || true
