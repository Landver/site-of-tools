#!/usr/bin/env bash
# If a download 404s, re-check its product code on your IP2Location account's download page.
set -euo pipefail

cd "$(dirname "$0")/../.."
[ -f .env ] && set -a && . ./.env && set +a

: "${IP2LOCATION_DOWNLOAD_TOKEN:?set IP2LOCATION_DOWNLOAD_TOKEN in .env}"
BASE="https://www.ip2location.com/download/?token=${IP2LOCATION_DOWNLOAD_TOKEN}"

# dest_path|product_code|bin_name_inside_zip
targets=(
  "tools/iptools/assets/ipv4|DB11LITEBIN|IP2LOCATION-LITE-DB11.BIN"
  "tools/iptools/assets/ipv6|DB11LITEBINIPV6|IP2LOCATION-LITE-DB11.IPV6.BIN"
  "tools/iptools/assets/asn|DBASNLITEBIN|IP2LOCATION-LITE-ASN.BIN"
  "tools/iptools/assets/asn|DBASNLITEBINIPV6|IP2LOCATION-LITE-ASN.IPV6.BIN"
  # IP2Proxy PX12 (~1.6 GB); unzip -j extracts only the .BIN from the zip.
  "tools/iptools/assets/ip2proxy|PX12LITEBIN|IP2PROXY-LITE-PX12.BIN"
)

command -v unzip >/dev/null || unzip() { busybox unzip "$@"; }

# Header bytes 2-4 are the edition's yy mm dd; printed as YYYYMMDD so editions compare as numbers.
edition() { head -c 5 "$1" | od -An -tu1 | awk 'NR == 1 { printf "20%02d%02d%02d\n", $3, $4, $5 }'; }

# Next to the BINs, so the final mv is a same-filesystem rename and /tmp's size doesn't matter.
mkdir -p tools/iptools/assets
tmp="$(mktemp -d tools/iptools/assets/.tmp.XXXXXX)"
changed=0
# The app holds the BINs open, so it reads a swapped file only after a restart, even if a later fetch failed.
trap 'rm -rf "$tmp"; [ "$changed" -eq 0 ] || ! docker compose ps -q site-of-tools 2>/dev/null | grep -q . || docker compose restart site-of-tools' EXIT

for t in "${targets[@]}"; do
  IFS='|' read -r dir code bin <<<"$t"
  mkdir -p "$dir"
  curl -fsSL -o "$tmp/db.zip" "${BASE}&file=${code}"
  unzip -o -q -j "$tmp/db.zip" "$bin" -d "$tmp"
  old=0
  [ -f "$dir/$bin" ] && old=$(edition "$dir/$bin")
  new=$(edition "$tmp/$bin")
  if [ "$new" -le "$old" ]; then
    echo "same  $bin ($old)"
    rm -f "$tmp/$bin"
    continue
  fi
  mv "$tmp/$bin" "$dir/$bin"
  echo "new   $bin: $old -> $new"
  changed=$((changed + 1))
done
