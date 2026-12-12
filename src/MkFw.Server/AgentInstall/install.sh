#!/usr/bin/env bash
# Установка агента MK FW (Linux). Вызывается только после проверки отпечатка CA.
set -euo pipefail

SERVER=""
CA_FILE=""
TOKEN_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="${2:-}"; shift 2 ;;
    --ca-file) CA_FILE="${2:-}"; shift 2 ;;
    --token-file) TOKEN_FILE="${2:-}"; shift 2 ;;
    -h|--help)
      echo "Usage: install.sh --server <host:port> --ca-file <ca.pem> --token-file <файл с токеном>"
      exit 0
      ;;
    *) echo "Неизвестный аргумент: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${SERVER}" || -z "${CA_FILE}" || -z "${TOKEN_FILE}" ]]; then
  echo "Нужны --server, --ca-file и --token-file" >&2
  exit 1
fi
# Токен — только из файла: не попадает в аргументы процесса (ps) и журнал sudo (аудит 1b H3).
if [[ ! -f "${TOKEN_FILE}" ]]; then
  echo "Файл токена не найден: ${TOKEN_FILE}" >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "Запустите от root" >&2
  exit 1
fi
if [[ ! -f "${CA_FILE}" ]]; then
  echo "Файл CA не найден: ${CA_FILE}" >&2
  exit 1
fi

BASE_URL="https://${SERVER}"
INSTALL_ROOT="/opt/mkfw-agent"
DATA_DIR="/var/lib/mkfw-agent"
CONF_DIR="/etc/mkfw-agent"
BIN="${INSTALL_ROOT}/mkfw-agent"
UNIT="/etc/systemd/system/mkfw-agent.service"

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "Скачивание агента linux-x64…"
curl -fsSL --cacert "${CA_FILE}" "${BASE_URL}/api/agent/download/linux-x64" -o "${tmpdir}/mkfw-agent"
curl -fsSL --cacert "${CA_FILE}" "${BASE_URL}/api/agent/download/linux-x64.sha256" -o "${tmpdir}/mkfw-agent.sha256"
expected="$(awk '{print tolower($1)}' "${tmpdir}/mkfw-agent.sha256" | tr -d '\r')"
actual="$(sha256sum "${tmpdir}/mkfw-agent" | awk '{print $1}')"
if [[ "${expected}" != "${actual}" ]]; then
  echo "Контрольная сумма агента не совпала." >&2
  echo "ожидалось: ${expected}" >&2
  echo "получено:  ${actual}" >&2
  exit 1
fi
chmod 755 "${tmpdir}/mkfw-agent"

install -d -o root -g root -m 755 "${INSTALL_ROOT}"
install -d -o root -g root -m 755 "${CONF_DIR}"
install -d -o root -g root -m 700 "${DATA_DIR}"
install -m 755 "${tmpdir}/mkfw-agent" "${BIN}"
install -m 644 "${CA_FILE}" "${DATA_DIR}/ca.pem"
# отпечаток CA (sha256 файла) — для сверки агентом
sha256sum "${DATA_DIR}/ca.pem" | awk '{print tolower($1)}' > "${DATA_DIR}/ca.sha256"
chmod 600 "${DATA_DIR}/ca.sha256"
install -m 600 /dev/null "${DATA_DIR}/enroll.token"
tr -d '[:space:]' < "${TOKEN_FILE}" > "${DATA_DIR}/enroll.token"
# повторный запуск = перерегистрация: ждём новую отметку, а не прежнюю (аудит 1b M2)
rm -f "${DATA_DIR}/enrolled.ok"

cat > "${CONF_DIR}/agent.json" <<EOF
{
  "MkFwAgent": {
    "ServerUrl": "${BASE_URL}",
    "TrustCaPath": "${DATA_DIR}/ca.pem",
    "DataDir": "${DATA_DIR}",
    "CaFingerprintSha256": "$(tr -d '[:space:]' < "${DATA_DIR}/ca.sha256")"
  }
}
EOF
chmod 644 "${CONF_DIR}/agent.json"

cat > "${UNIT}" <<'EOF'
[Unit]
Description=MK FW Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/opt/mkfw-agent/mkfw-agent --urls ""
WorkingDirectory=/opt/mkfw-agent
Environment=DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=0
Environment=MkFwAgent__ConfigPath=/etc/mkfw-agent/agent.json
Restart=always
RestartSec=5
User=root
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictRealtime=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF

# Передаём конфиг через файл рядом с бинарником / переменные окружения
install -m 644 "${CONF_DIR}/agent.json" "${INSTALL_ROOT}/appsettings.json"

systemctl daemon-reload
systemctl enable mkfw-agent.service
systemctl restart mkfw-agent.service

echo "Ожидание регистрации (до 60 с)…"
deadline=$((SECONDS + 60))
ok=0
while (( SECONDS < deadline )); do
  if [[ -f "${DATA_DIR}/enrolled.ok" ]]; then
    ok=1
    break
  fi
  sleep 2
done

if [[ "${ok}" -eq 1 ]]; then
  echo "Агент установлен и зарегистрирован."
  exit 0
fi

echo "Агент установлен, но регистрация за 60 с не подтверждена. Смотрите: journalctl -u mkfw-agent -e" >&2
exit 1
