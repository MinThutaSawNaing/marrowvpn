#!/usr/bin/env bash
set -euo pipefail

echo "[Entrypoint] Starting AmneziaWG 2.0 Management Portal..."

# Ensure IPv4 forwarding is enabled (ignore if read-only in rootless/mock)
sysctl -w net.ipv4.ip_forward=1 2>/dev/null || true

exec /opt/awg-portal/awg_portal
