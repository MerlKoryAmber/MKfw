#!/usr/bin/env bash
# Снятие сервера MK FW. /var/lib/mkfw удаляется только с --purge.
set -euo pipefail

PURGE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge)
      PURGE=1
      shift
      ;;
    -h|--help)
      echo "Usage: uninstall.sh [--purge]"
      exit 0
      ;;
    *)
      echo "Неизвестный аргумент: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Запустите от root" >&2
  exit 1
fi

if systemctl list-unit-files mkfw-server.service >/dev/null 2>&1; then
  systemctl disable --now mkfw-server.service 2>/dev/null || true
fi
rm -f /etc/systemd/system/mkfw-server.service
systemctl daemon-reload || true

if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --remove-port=8443/tcp || true
  firewall-cmd --remove-port=8444/tcp || true
  firewall-cmd --permanent --remove-port=8443/tcp || true
  firewall-cmd --permanent --remove-port=8444/tcp || true
fi

rm -rf /opt/mkfw

if [[ "${PURGE}" -eq 1 ]]; then
  rm -rf /var/lib/mkfw
  if id -u mkfw >/dev/null 2>&1; then
    userdel mkfw 2>/dev/null || true
  fi
  echo "Данные /var/lib/mkfw удалены (--purge)."
else
  echo "Данные /var/lib/mkfw сохранены (для удаления: uninstall.sh --purge)."
fi

echo "MK FW снят."
