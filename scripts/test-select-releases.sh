#!/usr/bin/env bash
# Юнит-проверка выбора релизов к удалению (без rm).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/select-releases-to-delete.sh
source "${ROOT}/lib/select-releases-to-delete.sh"

fail=0
assert_eq() {
  local name="$1" got="$2" want="$3"
  if [[ "${got}" != "${want}" ]]; then
    echo "FAIL ${name}: got=[${got}] want=[${want}]" >&2
    fail=1
  else
    echo "OK ${name}"
  fi
}

# keep=5, must=0.13.0 0.12.8, all newest→oldest: 0.13.0 0.12.8 0.12.7 0.12.6 0.12.5 0.12.4 0.12.3
# selected: must + fill to 5 from newest → 0.13.0 0.12.8 0.12.7 0.12.6 0.12.5; delete 0.12.4 0.12.3
got="$(mkfw_select_releases_to_delete_lists 5 "0.13.0 0.12.8" "0.13.0 0.12.8 0.12.7 0.12.6 0.12.5 0.12.4 0.12.3" | tr '\n' ' ' | sed 's/ *$//')"
assert_eq "basic" "${got}" "0.12.4 0.12.3"

# must включает старую 0.11.0 (хост на ней) — не удалять даже сверх лимита
got="$(mkfw_select_releases_to_delete_lists 3 "0.13.0 0.12.8 0.11.0" "0.13.0 0.12.8 0.12.7 0.12.6 0.11.0" | tr '\n' ' ' | sed 's/ *$//')"
assert_eq "host-pinned" "${got}" "0.12.7 0.12.6"

# не-semver имена игнорируются; keep=2 → остаются 0.13.0 и 0.12.8, удалить 0.12.7
got="$(mkfw_select_releases_to_delete_lists 2 "0.13.0 current" "0.13.0 0.12.8 0.12.7 bak" | tr '\n' ' ' | sed 's/ *$//')"
assert_eq "ignore-noise" "${got}" "0.12.7"

if [[ "${fail}" -ne 0 ]]; then
  echo "select-releases: FAILED" >&2
  exit 1
fi
echo "select-releases: PASSED"
