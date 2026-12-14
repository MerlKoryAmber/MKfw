#!/usr/bin/env bash
# Выбор каталогов релизов x.y.z к удалению.
# mkfw_select_releases_to_delete_lists KEEP_N "must1 must2" "newest ... oldest"
# Печатает имена версий к удалению (по одной на строку).

mkfw_select_releases_to_delete_lists() {
  local keep_n="$1"
  local must_list="$2"
  local all_list="$3"
  local -A must_keep=()
  local -A selected=()
  local v

  for v in ${must_list}; do
    [[ "${v}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    must_keep["${v}"]=1
    selected["${v}"]=1
  done

  for v in ${all_list}; do
    [[ "${v}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    if (( ${#selected[@]} >= keep_n )); then
      break
    fi
    selected["${v}"]=1
  done

  for v in "${!must_keep[@]}"; do
    selected["${v}"]=1
  done

  for v in ${all_list}; do
    [[ "${v}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    [[ -n "${selected[${v}]+x}" ]] && continue
    printf '%s\n' "${v}"
  done
}
