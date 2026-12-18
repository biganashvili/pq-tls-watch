#!/usr/bin/env bash
#
# tls-pq-check.sh - Audit TLS endpoints against NIST post-quantum guidance.
#
# Reads hostnames from a file (default: domains.txt), probes each with
# OpenSSL >= 3.5 and prints a matrix of security features, plus CSV and
# Markdown reports.
#
# NIST references used for the verdict:
#   FIPS 203        ML-KEM (Kyber) key encapsulation
#   FIPS 204 / 205  ML-DSA / SLH-DSA signatures (PQ certificates)
#   SP 800-52r2     TLS 1.3 support required, TLS 1.2 minimum, no TLS 1.0/1.1, PFS
#   SP 800-227      hybrid KEMs (e.g. X25519MLKEM768) for the transition
#   IR 8547         RSA/ECC (112-bit) deprecated after 2030, disallowed after 2035
#   (CNSA 2.0)      AES-256 preferred for quantum-resistant symmetric security
#
# Usage: ./tls-pq-check.sh [-f domains.txt] [-p 443] [-j 6] [-t 8] [-o reports]

set -uo pipefail

DOMAINS_FILE="domains.txt"
PORT=443
JOBS=6
TIMEOUT_SECS=8
OUT_DIR="reports"

usage() {
  sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

# ---------------------------------------------------------------- helpers --

find_openssl() {
  local c
  for c in "${OPENSSL:-}" openssl \
           /opt/homebrew/opt/openssl@3/bin/openssl \
           /opt/homebrew/opt/openssl/bin/openssl \
           /usr/local/opt/openssl@3/bin/openssl; do
    [ -n "$c" ] || continue
    command -v "$c" >/dev/null 2>&1 || continue
    # Need OpenSSL (not LibreSSL) 3.5+ for ML-KEM groups.
    if "$c" list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM'; then
      echo "$c"; return 0
    fi
  done
  return 1
}

find_timeout() {
  if command -v timeout >/dev/null 2>&1; then echo "timeout $TIMEOUT_SECS"
  elif command -v gtimeout >/dev/null 2>&1; then echo "gtimeout $TIMEOUT_SECS"
  else echo ""
  fi
}

# probe HOST [s_client args...] -> full s_client output
probe() {
  local host=$1; shift
  # shellcheck disable=SC2086
  $TO "$OPENSSL" s_client -connect "$host:$PORT" -servername "$host" "$@" </dev/null 2>&1
}

handshake_ok() { grep -q 'Cipher is ' <<<"$1" && ! grep -q 'Cipher is (NONE)' <<<"$1"; }

# Days until "notAfter=Mar 10 12:00:00 2027 GMT"
days_left() {
  local end=$1 end_ts now_ts
  end_ts=$(date -j -f "%b %e %T %Y %Z" "$end" +%s 2>/dev/null || date -d "$end" +%s 2>/dev/null) || { echo "?"; return; }
  now_ts=$(date +%s)
  echo $(( (end_ts - now_ts) / 86400 ))
}

# ----------------------------------------------------------------- worker --
# Prints one '|'-separated record for a host.

check_host() {
  local host=$1
  local dns hs tls13 tls12 legacy pq_x25519 pq_p256 pq_p384 def_group aes256
  local t12ciph cert_key cert_sig pq_cert days chain hsts verdict note out

  dns=$( (dig +short "$host" A; dig +short "$host" AAAA) 2>/dev/null | grep -E '^[0-9a-fA-F.:]+$' | head -1)
  if [ -z "$dns" ] && ! host "$host" >/dev/null 2>&1; then
    echo "$host|NO|-|-|-|-|-|-|-|-|-|-|-|NO-DNS|hostname does not resolve"
    return
  fi

  out=$(probe "$host")
  if ! handshake_ok "$out"; then
    note=$(grep -oE 'alert [a-z ]+|SSL alert number [0-9]+|Connection refused|timed out|errno=[0-9]+' <<<"$out" | head -1)
    echo "$host|YES|FAIL|-|-|-|-|-|-|-|-|-|-|UNREACHABLE|handshake failed${note:+ ($note)}"
    return
  fi
  hs=OK

  # Group the server picks when offered OpenSSL's default (hybrid-first) list.
  def_group=$(grep -oE 'Negotiated TLS1.3 group: [^ ]+' <<<"$out" | awk '{print $4}')
  [ -z "$def_group" ] && def_group=$(grep -oE 'Server Temp Key: [^,]+' <<<"$out" | cut -d' ' -f4-)
  [ -z "$def_group" ] && def_group="-"

  # Certificate
  local cert certtxt keyalg bits curve
  cert=$("$OPENSSL" x509 <<<"$out" 2>/dev/null)
  if [ -n "$cert" ]; then
    certtxt=$("$OPENSSL" x509 -noout -text <<<"$cert" 2>/dev/null)
    keyalg=$(grep -m1 'Public Key Algorithm:' <<<"$certtxt" | awk -F': ' '{print $2}')
    bits=$(grep -m1 -oE 'Public-Key: \([0-9]+ bit\)' <<<"$certtxt" | grep -oE '[0-9]+')
    curve=$(grep -m1 -oE 'NIST CURVE: [^ ]+' <<<"$certtxt" | awk '{print $3}')
    case "$keyalg" in
      rsaEncryption)  cert_key="RSA-${bits}" ;;
      id-ecPublicKey) cert_key="EC-${curve:-${bits}}" ;;
      ED25519|ED448)  cert_key="$keyalg" ;;
      *)              cert_key="${keyalg:-?}" ;;
    esac
    cert_sig=$(grep -m1 'Signature Algorithm:' <<<"$certtxt" | awk -F': ' '{print $2}')
    if grep -qiE 'ML-?DSA|SLH-?DSA|dilithium|sphincs' <<<"$keyalg $cert_sig"; then pq_cert=YES; else pq_cert=NO; fi
    days=$(days_left "$("$OPENSSL" x509 -noout -enddate <<<"$cert" | cut -d= -f2)")
  else
    cert_key="?"; cert_sig="?"; pq_cert="?"; days="?"
  fi
  chain=$(grep -m1 'Verify return code:' <<<"$out" | sed -E 's/.*: [0-9]+ \((.*)\)/\1/')
  [ "$chain" = "ok" ] && chain=OK

  # Protocol versions
  handshake_ok "$(probe "$host" -tls1_3)" && tls13=YES || tls13=NO
  handshake_ok "$(probe "$host" -tls1_2)" && tls12=YES || tls12=NO
  legacy=OFF
  handshake_ok "$(probe "$host" -tls1_1 -cipher 'DEFAULT@SECLEVEL=0')" && legacy="TLS1.1"
  handshake_ok "$(probe "$host" -tls1   -cipher 'DEFAULT@SECLEVEL=0')" && legacy="TLS1.0${legacy/OFF/}"
  [ "$legacy" = "TLS1.0TLS1.1" ] && legacy="TLS1.0+1.1"

  # Post-quantum hybrid key exchange (only that one group is offered)
  pq_x25519=NO; pq_p256=NO; pq_p384=NO
  if [ "$tls13" = YES ]; then
    handshake_ok "$(probe "$host" -tls1_3 -groups X25519MLKEM768)"     && pq_x25519=YES
    handshake_ok "$(probe "$host" -tls1_3 -groups SecP256r1MLKEM768)"  && pq_p256=YES
    handshake_ok "$(probe "$host" -tls1_3 -groups SecP384r1MLKEM1024)" && pq_p384=YES
    handshake_ok "$(probe "$host" -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384)" && aes256=YES || aes256=NO
  else
    aes256=NO
  fi

  # TLS 1.2 cipher hygiene: static RSA (no PFS) is a fail, CBC/non-AEAD a warning.
  t12ciph="-"
  if [ "$tls12" = YES ]; then
    t12ciph=OK
    handshake_ok "$(probe "$host" -tls1_2 -cipher 'ALL:!AESGCM:!CHACHA20:!AESCCM:!aNULL:!eNULL@SECLEVEL=0')" && t12ciph=CBC
    handshake_ok "$(probe "$host" -tls1_2 -cipher 'kRSA:@SECLEVEL=0')" && t12ciph=NOPFS
  fi

  # HSTS
  local hdr maxage
  hdr=$(curl -sI --max-time "$TIMEOUT_SECS" "https://$host:$PORT/" 2>/dev/null | grep -i '^strict-transport-security:' | tr -d '\r')
  if [ -z "$hdr" ]; then hsts=NO
  else
    maxage=$(grep -oiE 'max-age=[0-9]+' <<<"$hdr" | cut -d= -f2)
    if [ "${maxage:-0}" -ge 31536000 ]; then hsts=YES; else hsts="SHORT"; fi
  fi

  # Verdict
  local pq_kex=NO notes=()
  [ "$pq_x25519$pq_p256$pq_p384" != "NONONO" ] && pq_kex=YES
  [ "$tls13" = NO ]      && notes+=("no TLS1.3 (SP 800-52r2)")
  [ "$legacy" != OFF ]   && notes+=("$legacy enabled (SP 800-52r2)")
  [ "$t12ciph" = NOPFS ] && notes+=("TLS1.2 static-RSA kex, no PFS")
  [ "$pq_kex" = NO ]     && notes+=("no ML-KEM hybrid kex (FIPS 203) - harvest-now-decrypt-later risk")
  [ "$aes256" = NO ]     && notes+=("AES-256 suite not offered")
  [ "$chain" != OK ]     && notes+=("chain: $chain")
  [ "$days" != "?" ] && [ "$days" -lt 14 ] && notes+=("cert expires in ${days}d")
  [ "$pq_cert" != YES ]  && notes+=("classical cert $cert_key - migrate to ML-DSA by 2030/2035 (IR 8547)")

  if [ "$pq_kex" = YES ] && [ "$pq_cert" = YES ] && [ "$legacy" = OFF ] && [ "$t12ciph" != NOPFS ]; then
    verdict="FULL-PQ"
  elif [ "$pq_kex" = YES ] && [ "$legacy" = OFF ] && [ "$t12ciph" != NOPFS ] && [ "$tls13" = YES ]; then
    verdict="PQ-KEX-READY"
  elif [ "$pq_kex" = YES ]; then
    verdict="PARTIAL"
  else
    verdict="NOT-PQ"
  fi

  # Combined columns: enabled protocol versions, and ML-KEM groups + server default.
  local versions="" pq_groups=""
  [ "$tls13" = YES ] && versions="1.3"
  [ "$tls12" = YES ] && versions="${versions:+$versions,}1.2"
  case "$legacy" in *1.1*) versions="${versions:+$versions,}1.1" ;; esac
  case "$legacy" in *1.0*) versions="${versions:+$versions,}1.0" ;; esac
  [ -z "$versions" ] && versions="none"

  [ "$pq_x25519" = YES ] && pq_groups="X25519MLKEM768"
  [ "$pq_p256" = YES ]   && pq_groups="${pq_groups:+$pq_groups,}SecP256r1MLKEM768"
  [ "$pq_p384" = YES ]   && pq_groups="${pq_groups:+$pq_groups,}SecP384r1MLKEM1024"
  if [ -z "$pq_groups" ]; then
    pq_groups="none (default=$def_group)"
  elif grep -q "MLKEM" <<<"$def_group"; then
    pq_groups="${pq_groups/$def_group/$def_group*}"
  else
    pq_groups="$pq_groups (default=$def_group)"
  fi

  note=$(IFS=';'; echo "${notes[*]:-}" | sed 's/;/; /g')
  echo "$host|YES|$hs|$versions|$pq_groups|$aes256|$t12ciph|$cert_key|$cert_sig|$pq_cert|$days|$chain|$hsts|$verdict|$note"
}

# --------------------------------------------------------------- rendering --

HEADERS="DOMAIN|DNS|HANDSHAKE|TLS-VERSIONS|PQ-KEX (*=default)|AES-256|TLS1.2-CIPHERS|CERT-KEY|CERT-SIG|PQ-CERT|DAYS-LEFT|CHAIN|HSTS|NIST-PQ-VERDICT|NOTES"

colorize() {
  # Colour one already-padded cell based on its trimmed value and column index.
  local cell=$1 col=$2 v
  v=$(echo "$cell" | sed 's/ *$//')
  [ -t 1 ] || { printf '%s' "$cell"; return; }
  local g=$'\e[32m' r=$'\e[31m' y=$'\e[33m' z=$'\e[0m'
  case "$col:$v" in
    *:-) printf '%s' "$cell" ;;
    3:*1.0*|3:*1.1*|3:none|3:1.2) printf '%s%s%s' "$r" "$cell" "$z" ;;
    3:*) printf '%s%s%s' "$g" "$cell" "$z" ;;
    4:none*) printf '%s%s%s' "$r" "$cell" "$z" ;;
    4:*default=*) printf '%s%s%s' "$y" "$cell" "$z" ;;
    4:*) printf '%s%s%s' "$g" "$cell" "$z" ;;
    *:OK|*:YES|*:PQ-KEX-READY|*:FULL-PQ) printf '%s%s%s' "$g" "$cell" "$z" ;;
    *:NO|*:FAIL|*:NOPFS|*:NOT-PQ|*:UNREACHABLE|*:NO-DNS) printf '%s%s%s' "$r" "$cell" "$z" ;;
    *:CBC|*:SHORT|*:PARTIAL) printf '%s%s%s' "$y" "$cell" "$z" ;;
    *) printf '%s' "$cell" ;;
  esac
}

print_matrix() {
  # Terminal matrix: all columns except NOTES; notes listed below.
  local file=$1 widths line i cell
  widths=$( { echo "$HEADERS"; cat "$file"; } | awk -F'|' '
    { for (i=1;i<NF;i++) if (length($i)>w[i]) w[i]=length($i); n=NF-1 }
    END { for (i=1;i<=n;i++) printf "%d ", w[i] }')
  read -r -a W <<<"$widths"
  { echo "$HEADERS"; cat "$file"; } | while IFS='|' read -r -a F; do
    for ((i=0; i<${#W[@]}; i++)); do
      cell=$(printf "%-${W[$i]}s" "${F[$i]}")
      if [ "${F[0]}" = DOMAIN ]; then printf '%s' "$cell"; else colorize "$cell" "$i"; fi
      printf '  '
    done
    echo
  done
  echo
  echo "Findings:"
  while IFS='|' read -r -a F; do
    [ -n "${F[14]:-}" ] && printf '  %-34s %s\n' "${F[0]}" "${F[14]}"
  done <"$file"
}

write_csv() {
  { echo "$HEADERS" | tr '|' ','
    sed -e 's/"/""/g' -e 's/[^|]*/"&"/g' -e 's/|/,/g' "$1"; } >"$2"
}

write_md() {
  local file=$1 dest=$2
  {
    echo "# TLS / NIST Post-Quantum Readiness Report"
    echo
    echo "Generated: $(date -u '+%Y-%m-%d %H:%M UTC') with $("$OPENSSL" version | cut -d' ' -f1-2)"
    echo
    echo "| ${HEADERS//|/ | } |"
    echo "|$(echo "$HEADERS" | sed 's/[^|]*/---/g')|"
    sed -e 's/|/ | /g' -e 's/^/| /' -e 's/$/ |/' "$file"
    echo
    echo "## Verdict legend"
    echo
    echo "- **FULL-PQ** - ML-KEM hybrid key exchange and ML-DSA/SLH-DSA certificate."
    echo "- **PQ-KEX-READY** - TLS 1.3 with ML-KEM hybrid key exchange (FIPS 203 / SP 800-227), no legacy TLS,"
    echo "  PFS only. Traffic is protected against harvest-now-decrypt-later; certificate is still classical"
    echo "  (RSA/ECDSA deprecated after 2030, disallowed after 2035 per NIST IR 8547)."
    echo "- **PARTIAL** - ML-KEM offered, but legacy protocols or non-PFS ciphers remain."
    echo "- **NOT-PQ** - no post-quantum key exchange."
    echo "- **UNREACHABLE / NO-DNS** - could not be assessed."
  } >"$dest"
}

# ------------------------------------------------------------------- main --

if [ "${1:-}" = "--worker" ]; then
  check_host "$2"
  exit 0
fi

while getopts "f:p:j:t:o:h" opt; do
  case $opt in
    f) DOMAINS_FILE=$OPTARG ;;
    p) PORT=$OPTARG ;;
    j) JOBS=$OPTARG ;;
    t) TIMEOUT_SECS=$OPTARG ;;
    o) OUT_DIR=$OPTARG ;;
    h) usage 0 ;;
    *) usage 1 ;;
  esac
done

[ -r "$DOMAINS_FILE" ] || { echo "error: cannot read $DOMAINS_FILE" >&2; exit 1; }
OPENSSL=$(find_openssl) || {
  echo "error: OpenSSL >= 3.5 with ML-KEM support is required (macOS: brew install openssl@3)." >&2
  exit 1
}
TO=$(find_timeout)
export OPENSSL TO PORT TIMEOUT_SECS

DOMAINS=$(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$DOMAINS_FILE" | grep -v '^$')
COUNT=$(echo "$DOMAINS" | wc -l | tr -d ' ')
echo "Checking $COUNT domains on port $PORT using $("$OPENSSL" version | cut -d' ' -f1-2) ($JOBS parallel)..." >&2

RESULTS=$(mktemp)
trap 'rm -f "$RESULTS"' EXIT

# Run workers in parallel, then restore input order.
echo "$DOMAINS" | xargs -P "$JOBS" -I{} bash "$0" --worker {} >"$RESULTS.unsorted"
echo "$DOMAINS" | while read -r d; do grep -F "$d|" "$RESULTS.unsorted" | grep "^$d|" | head -1; done >"$RESULTS"
rm -f "$RESULTS.unsorted"

echo
print_matrix "$RESULTS"

mkdir -p "$OUT_DIR"
STAMP=$(date '+%Y%m%d-%H%M%S')
write_csv "$RESULTS" "$OUT_DIR/tls-pq-report-$STAMP.csv"
write_md  "$RESULTS" "$OUT_DIR/tls-pq-report-$STAMP.md"
echo
echo "Reports: $OUT_DIR/tls-pq-report-$STAMP.csv, $OUT_DIR/tls-pq-report-$STAMP.md"

# Exit non-zero if any reachable host is not PQ-ready (useful in CI).
! cut -d'|' -f14 "$RESULTS" | grep -qE '^(NOT-PQ|PARTIAL)$'
