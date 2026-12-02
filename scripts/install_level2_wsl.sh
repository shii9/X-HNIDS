#!/usr/bin/env bash
# Install Level 2 runtime packages from the configured Ubuntu repositories.
# This script deliberately does not add third-party repositories or import keys.

set -euo pipefail

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This installer supports apt-based Ubuntu/Debian environments only." >&2
  exit 2
fi

echo "Refreshing configured package indexes..."
sudo apt-get update

echo "Installing Suricata and bounded inspection utilities..."
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y suricata tshark jq

if apt-cache policy zeek-8.0 2>/dev/null | grep -q 'Candidate: [^()]'; then
  echo "Installing Zeek 8.0 LTS from the configured package repositories..."
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y zeek-8.0
else
  echo "Zeek 8.0 LTS is not available from the configured repositories." >&2
  echo "Configure Zeek's official signed repository for a supported Ubuntu release, then rerun." >&2
fi

echo "Installed tool versions:"
if command -v zeek >/dev/null 2>&1; then
  zeek --version
elif [ -x /opt/zeek/bin/zeek ]; then
  /opt/zeek/bin/zeek --version
else
  echo "zeek: NOT FOUND"
fi
suricata --build-info | head -n 1
tshark --version | head -n 1
jq --version

echo "Package installation finished. This does not complete the operational gate."
echo "Run L2-OPS-001 through L2-OPS-003 and retain the required evidence."
