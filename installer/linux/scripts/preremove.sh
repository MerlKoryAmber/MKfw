#!/bin/sh
# Останавливать и отключать службу только при удалении пакета.
# При обновлении rpm скрипт старой версии выполняется ПОСЛЕ установки новой ($1=1),
# deb — с аргументом upgrade: службу не трогаем, иначе после обновления агент выключен.
set -eu
case "${1:-0}" in
  0|remove|purge)
    systemctl stop mkfw-agent.service || true
    systemctl disable mkfw-agent.service || true
    ;;
  *)
    ;;
esac
exit 0