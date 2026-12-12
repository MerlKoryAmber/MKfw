#!/usr/bin/env bash
# Установка сервера MK FW на AlmaLinux 10 (systemd, без контейнеров). Идемпотентный.
set -euo pipefail

FROM_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --from)
      FROM_DIR="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: install.sh --from <каталог server-linux-x64>"
      exit 0
      ;;
    *)
      echo "Неизвестный аргумент: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "${FROM_DIR}" ]]; then
  echo "Нужен параметр --from <каталог server-linux-x64>" >&2
  exit 1
fi

if [[ ! -d "${FROM_DIR}" ]]; then
  echo "Каталог не найден: ${FROM_DIR}" >&2
  exit 1
fi

FROM_DIR="$(cd "${FROM_DIR}" && pwd)"
VERSION="$(basename "$(dirname "${FROM_DIR}")")"
if [[ -z "${VERSION}" || "${VERSION}" == "." || "${VERSION}" == "/" ]]; then
  VERSION="$(date +%Y%m%d%H%M%S)"
fi

BIN_NAME="MkFw.Server"
if [[ ! -f "${FROM_DIR}/${BIN_NAME}" ]]; then
  # иногда publish кладёт имя в нижнем регистре / без расширения
  if [[ -f "${FROM_DIR}/mkfw.server" ]]; then
    BIN_NAME="mkfw.server"
  else
    echo "В ${FROM_DIR} нет исполняемого файла MkFw.Server" >&2
    ls -la "${FROM_DIR}" >&2 || true
    exit 1
  fi
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Запустите от root" >&2
  exit 1
fi

echo "MK FW install: version=${VERSION} from=${FROM_DIR}"

if ! id -u mkfw >/dev/null 2>&1; then
  useradd --system --home /var/lib/mkfw --shell /sbin/nologin --comment "MK FW" mkfw
fi

install -d -o root -g root -m 755 /opt/mkfw
install -d -o root -g root -m 755 /opt/mkfw/releases
RELEASE_DIR="/opt/mkfw/releases/${VERSION}"
rm -rf "${RELEASE_DIR}"
mkdir -p "${RELEASE_DIR}"
cp -a "${FROM_DIR}/." "${RELEASE_DIR}/"
chmod 755 "${RELEASE_DIR}/${BIN_NAME}"

ln -sfn "${RELEASE_DIR}" /opt/mkfw/current

install -d -o mkfw -g mkfw -m 700 /var/lib/mkfw

UNIT_PATH=/etc/systemd/system/mkfw-server.service
cat > "${UNIT_PATH}" <<EOF
[Unit]
Description=MK FW Server
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=mkfw
Group=mkfw
WorkingDirectory=/opt/mkfw/current
ExecStart=/opt/mkfw/current/${BIN_NAME}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
Environment=ASPNETCORE_ENVIRONMENT=Production
Environment=DOTNET_ENVIRONMENT=Production
Environment=MkFw__DataDir=/var/lib/mkfw
Environment=MkFw__PanelPort=8443
Environment=MkFw__AgentPort=8444
# логи в journald (stdout)
SyslogIdentifier=mkfw-server

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable mkfw-server.service
# restart, а не start: при обновлении служба уже работает со старым бинарём
systemctl restart mkfw-server.service

# Файрвол: только добавление портов, без --reload (не сбрасывать чужие runtime-правила).
if command -v firewall-cmd >/dev/null 2>&1; then
  if firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --add-port=8443/tcp || true
    firewall-cmd --add-port=8444/tcp || true
    firewall-cmd --permanent --add-port=8443/tcp || true
    firewall-cmd --permanent --add-port=8444/tcp || true
  else
    echo "firewalld не запущен — порты 8443/8444 не добавлялись" >&2
  fi
else
  echo "firewall-cmd не найден — пропуск настройки firewalld" >&2
fi

sleep 1
echo "Проверка health:"
curl -sk "https://127.0.0.1:8443/health" || true
echo
curl -sk "https://127.0.0.1:8444/health" || true
echo
echo "Установка завершена. Панель: https://<этот-хост>:8443/"
