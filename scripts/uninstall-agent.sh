#!/usr/bin/env bash
# Снятие агента MK FW (Linux).
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Запустите от root" >&2
  exit 1
fi

systemctl stop mkfw-agent.service 2>/dev/null || true
systemctl disable mkfw-agent.service 2>/dev/null || true
rm -f /etc/systemd/system/mkfw-agent.service
systemctl daemon-reload || true

rm -rf /opt/mkfw-agent
rm -rf /etc/mkfw-agent
rm -rf /var/lib/mkfw-agent

echo "Агент MK FW удалён."
