#!/usr/bin/env bash
# Rota en caliente (nginx -t && nginx -s reload, cero caída) el almacén de confianza
# (trust-bundle.crt) o el certificado interno (rsa | mldsa) de cualquier servicio/pasarela.
#
# Uso:
#   herramientas/aplicar_pki_vivo.sh trust <rsa|dual|mldsa> [RELOAD_LOG]
#   herramientas/aplicar_pki_vivo.sh cert <nombre> <rsa|mldsa> [RELOAD_LOG]
#   herramientas/aplicar_pki_vivo.sh sync-canonical <rsa|mldsa>
set -euo pipefail

ACTION="${1:?Uso: aplicar_pki_vivo.sh <trust|cert|sync-canonical> ...}"
ALL_NODES=(kms identidad compensacion pagos-a pagos-b pasarela-a pasarela-b)

log_event() {
  local log_file="${1:-}"
  local label="$2"
  local ts_iso ts_epoch
  ts_iso="$(python3 -c 'from datetime import datetime,timezone; print(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]+"Z")')"
  ts_epoch="$(python3 -c 'import time; print(f"{time.time():.6f}")')"
  echo "[${ts_iso}] ${label}"
  if [[ -n "$log_file" ]]; then
    printf '{"ts_utc":"%s","ts_epoch":%s,"event":"%s"}\n' "$ts_iso" "$ts_epoch" "$label" >> "$log_file"
  fi
}

reload_node() {
  local name="$1"
  local container="qbank-${name}"
  local conf="/tmp/nginx-${name}.conf"
  docker exec -i "$container" bash -c "
    set -euo pipefail
    /opt/nginx/sbin/nginx -t -c '${conf}' >/dev/null 2>&1
    /opt/nginx/sbin/nginx -s reload -c '${conf}'
  "
}

if [[ "$ACTION" == "trust" ]]; then
  MODE="${2:?Indica modo de confianza: rsa | dual | mldsa}"
  RELOAD_LOG="${3:-}"
  docker run --rm -v quantum-safe-crypto-banking_qbank_pki:/pki qbank-referencia:0.1 bash -c "
    set -euo pipefail
    cp '/pki/internal/trust-${MODE}.crt' '/pki/internal/trust-bundle.crt.tmp'
    chmod a+r '/pki/internal/trust-bundle.crt.tmp'
    mv '/pki/internal/trust-bundle.crt.tmp' '/pki/internal/trust-bundle.crt'
  "
  for node in "${ALL_NODES[@]}"; do
    reload_node "$node"
    log_event "$RELOAD_LOG" "trust:${MODE}:reload:${node}"
  done

elif [[ "$ACTION" == "cert" ]]; then
  NAME="${2:?Falta el nombre del contenedor (sin prefijo qbank-)}"
  PROFILE="${3:?Indica perfil de certificado: rsa | mldsa}"
  RELOAD_LOG="${4:-}"
  CONTAINER="qbank-${NAME}"
  CONF="/tmp/nginx-${NAME}.conf"

  # Solo sustituye rutas bajo /pki/internal/, preservando intacto /pki/external/ en pasarelas
  docker exec -i "$CONTAINER" bash -c "
    set -euo pipefail
    cp '${CONF}' '${CONF}.pki.bak'
    sed -E -i \
      -e 's#/pki/internal/(rsa/|mldsa/|slhdsa/)?${NAME}\.crt#/pki/internal/${PROFILE}/${NAME}.crt#g' \
      -e 's#/pki/internal/(rsa/|mldsa/|slhdsa/)?${NAME}\.key#/pki/internal/${PROFILE}/${NAME}.key#g' \
      '${CONF}'
    /opt/nginx/sbin/nginx -t -c '${CONF}' >/dev/null 2>&1
    /opt/nginx/sbin/nginx -s reload -c '${CONF}'
  "
  log_event "$RELOAD_LOG" "cert:${PROFILE}:reload:${NAME}"

elif [[ "$ACTION" == "sync-canonical" ]]; then
  PROFILE="${2:?Indica perfil canónico: rsa | mldsa}"
  docker run --rm -v quantum-safe-crypto-banking_qbank_pki:/pki qbank-referencia:0.1 bash -c "
    set -euo pipefail
    for f in ca.crt ca.key pasarela-a.crt pasarela-a.key pasarela-b.crt pasarela-b.key identidad.crt identidad.key pagos-a.crt pagos-a.key pagos-b.crt pagos-b.key compensacion.crt compensacion.key kms.crt kms.key; do
      cp '/pki/internal/${PROFILE}/'\${f} '/pki/internal/'\${f}'.tmp'
      chmod a+r '/pki/internal/'\${f}'.tmp'
      mv '/pki/internal/'\${f}'.tmp' '/pki/internal/'\${f}
    done
  "
  echo "[pki-vivo] Rutas canónicas /pki/internal/*.{crt,key} sincronizadas con ${PROFILE}."
else
  echo "Acción desconocida: ${ACTION}" >&2
  exit 2
fi
