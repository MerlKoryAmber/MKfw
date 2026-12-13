#!/usr/bin/env bash
# Установка сервера MK FW на AlmaLinux 10 (systemd, без контейнеров). Идемпотентный.
set -euo pipefail

FROM_DIR=""
PANEL_CERT=""
PANEL_KEY=""
DEV_PASSWORDLESS=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --from)
      FROM_DIR="${2:-}"
      shift 2
      ;;
    --panel-cert)
      PANEL_CERT="${2:-}"
      shift 2
      ;;
    --panel-key)
      PANEL_KEY="${2:-}"
      shift 2
      ;;
    --dev-passwordless)
      DEV_PASSWORDLESS="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: install.sh --from <каталог server-linux-x64> [--panel-cert <PEM лист+цепочка> --panel-key <PEM ключ>]"
      echo "  --panel-cert/--panel-key — свой сертификат панели (порт 8443), например от корпоративного CA;"
      echo "  без них панель на внутреннем CA MK FW. Однажды заданный сертификат сохраняется при обновлениях."
      echo "  --dev-passwordless on|off — ТОЛЬКО ДЛЯ РАЗРАБОТКИ: вход без пароля; состояние сохраняется при обновлениях."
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

FROM_DIR="$(cd "${FROM_DIR}" && pwd -P)"
if [[ "${FROM_DIR}" == /opt/mkfw/* ]]; then
  echo "--from не может указывать внутрь /opt/mkfw (каталог будет перезаписан). Укажите каталог сборки …/<версия>/server-linux-x64" >&2
  exit 1
fi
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
cp -r "${FROM_DIR}/." "${RELEASE_DIR}/"
# права не наследовать от источника (scp с Windows даёт o+w): владелец root, остальным только чтение
chown -R root:root "${RELEASE_DIR}"
chmod -R u=rwX,go=rX "${RELEASE_DIR}"
chmod 755 "${RELEASE_DIR}/${BIN_NAME}"
if [[ -f "${RELEASE_DIR}/tools/nfpm" ]]; then
  chmod 755 "${RELEASE_DIR}/tools/nfpm"
  if [[ -f "${RELEASE_DIR}/tools/nfpm.sha256.txt" ]]; then
    expected="$(tr -d '\r' < "${RELEASE_DIR}/tools/nfpm.sha256.txt" | sed $'s/^\xef\xbb\xbf//' | awk '{print $1}')"
    actual="$(sha256sum "${RELEASE_DIR}/tools/nfpm" | awk '{print $1}')"
    if [[ "${expected}" != "${actual}" ]]; then
      echo "SHA-256 tools/nfpm не совпал (ожидалось ${expected}, получено ${actual})" >&2
      exit 1
    fi
  fi
fi

# Чистка релизов: проверить lib до переключения current (при отсутствии — пропустить, установку не прерывать).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELECT_RELEASES_LIB="${SCRIPT_DIR}/lib/select-releases-to-delete.sh"
PRUNE_READY=0
if [[ -f "${SELECT_RELEASES_LIB}" ]]; then
  # shellcheck source=lib/select-releases-to-delete.sh
  # shellcheck disable=SC1091
  source "${SELECT_RELEASES_LIB}"
  PRUNE_READY=1
else
  echo "Предупреждение: нет ${SELECT_RELEASES_LIB} — чистку старых релизов пропускаю" >&2
fi

ln -sfn "${RELEASE_DIR}" /opt/mkfw/current

# Хранение релизов: N из settings + текущий + предыдущий + версии с хостов.
prune_old_releases() {
  if [[ "${PRUNE_READY}" -ne 1 ]]; then
    return 0
  fi

  local keep_n=5
  local db=/var/lib/mkfw/mkfw.db
  # БД есть, а sqlite3 нет — не чистить вслепую (без версий с хостов можно снести нужный откат)
  if [[ -f "${db}" ]] && ! command -v sqlite3 >/dev/null 2>&1; then
    echo "Предупреждение: есть ${db}, но нет sqlite3 — чистку старых релизов пропускаю" >&2
    return 0
  fi

  if command -v sqlite3 >/dev/null 2>&1 && [[ -f "${db}" ]]; then
    local from_db
    from_db="$(sqlite3 -readonly "${db}" "SELECT Value FROM settings WHERE Key='server.keep_releases' LIMIT 1;" 2>/dev/null || true)"
    if [[ "${from_db}" =~ ^[0-9]+$ ]] && (( from_db >= 2 && from_db <= 50 )); then
      keep_n="${from_db}"
    fi
  fi

  local previous=""
  previous="$(find /opt/mkfw/releases -mindepth 1 -maxdepth 1 -type d -printf '%T@ %f\n' 2>/dev/null \
    | sort -nr | awk -v cur="${VERSION}" '$2 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ && $2 != cur { print $2; exit }' || true)"

  local must=("${VERSION}")
  [[ -n "${previous}" ]] && must+=("${previous}")
  if command -v sqlite3 >/dev/null 2>&1 && [[ -f "${db}" ]]; then
    local host_ver
    while IFS= read -r host_ver; do
      [[ "${host_ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
      must+=("${host_ver}")
    done < <(sqlite3 -readonly "${db}" "SELECT DISTINCT AgentVersion FROM hosts WHERE AgentVersion IS NOT NULL;" 2>/dev/null || true)
  fi

  local all_newest_first=()
  while IFS= read -r v; do
    all_newest_first+=("${v}")
  done < <(find /opt/mkfw/releases -mindepth 1 -maxdepth 1 -type d -printf '%T@ %f\n' 2>/dev/null \
    | sort -nr | awk '$2 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ { print $2 }')

  local must_str="${must[*]}"
  local all_str="${all_newest_first[*]}"
  local to_delete=()
  mapfile -t to_delete < <(mkfw_select_releases_to_delete_lists "${keep_n}" "${must_str}" "${all_str}")
  if [[ ${#to_delete[@]} -eq 1 && -z "${to_delete[0]}" ]]; then
    to_delete=()
  fi

  if [[ ${#to_delete[@]} -eq 0 ]]; then
    echo "Старые релизы не удалялись (лимит ${keep_n})"
    return 0
  fi
  local v
  for v in "${to_delete[@]}"; do
    echo "Удаляю старый релиз /opt/mkfw/releases/${v}"
    rm -rf "/opt/mkfw/releases/${v}"
  done
}
prune_old_releases

install -d -o mkfw -g mkfw -m 700 /var/lib/mkfw
install -d -o mkfw -g mkfw -m 700 /var/lib/mkfw/pki
install -d -o mkfw -g mkfw -m 700 /var/lib/mkfw/dp-keys
# ключи Data Protection — только владелец сервиса
chmod 700 /var/lib/mkfw/dp-keys
find /var/lib/mkfw/dp-keys -type f -exec chmod 600 {} \; 2>/dev/null || true
chown -R mkfw:mkfw /var/lib/mkfw/dp-keys

# Свой сертификат панели: копируем в pki; при обновлении без ключей — остаётся прежний.
if [[ -n "${PANEL_CERT}" || -n "${PANEL_KEY}" ]]; then
  if [[ ! -f "${PANEL_CERT}" || ! -f "${PANEL_KEY}" ]]; then
    echo "--panel-cert и --panel-key задаются вместе и должны быть файлами" >&2
    exit 1
  fi
  install -o mkfw -g mkfw -m 600 "${PANEL_CERT}" /var/lib/mkfw/pki/panel.crt.pem
  install -o mkfw -g mkfw -m 600 "${PANEL_KEY}" /var/lib/mkfw/pki/panel.key.pem
fi
PANEL_ENV=""
if [[ -f /var/lib/mkfw/pki/panel.crt.pem && -f /var/lib/mkfw/pki/panel.key.pem ]]; then
  PANEL_ENV="Environment=MkFw__PanelCertificatePath=/var/lib/mkfw/pki/panel.crt.pem
Environment=MkFw__PanelCertificateKeyPath=/var/lib/mkfw/pki/panel.key.pem"
  echo "Панель: свой сертификат (/var/lib/mkfw/pki/panel.crt.pem)"
fi

# Режим разработки «вход без пароля»: флаг-файл, переживает обновления; выключение — --dev-passwordless off.
DEV_MARKER=/var/lib/mkfw/dev-passwordless
case "${DEV_PASSWORDLESS}" in
  on)  install -o mkfw -g mkfw -m 600 /dev/null "${DEV_MARKER}" ;;
  off) rm -f "${DEV_MARKER}" ;;
  "")  ;;
  *)   echo "--dev-passwordless: on или off" >&2; exit 1 ;;
esac
if [[ -f "${DEV_MARKER}" ]]; then
  PANEL_ENV="${PANEL_ENV}
Environment=MkFw__DevPasswordlessLogin=true"
  echo "ВНИМАНИЕ: режим разработки — вход в панель без пароля (выключить: --dev-passwordless off)"
fi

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
${PANEL_ENV}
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
