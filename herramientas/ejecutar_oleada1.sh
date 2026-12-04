#!/usr/bin/env bash
# Orquesta la Oleada 1 (TLS híbrido X25519MLKEM768) bajo carga continua real:
#   1) 01_linea_base       : todo clásico (X25519)
#   2) 02_canario_a        : pasarela-a híbrida (X25519MLKEM768:X25519), pasarela-b clásica
#   3) 03_extension_dual   : ambas pasarelas y los 5 sidecars en transición dual
#   4) 04_interno_estricto : mTLS interno estricto X25519MLKEM768; externo dual para heredado
#   5) 05_vuelta_atras     : reversión completa en caliente a X25519 bajo carga
#   6) 06_despliegue_final : despliegue final validado de Oleada 1
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${REPO_ROOT}/docs/evidencias/2026-12-04-oleada1-tls-hibrido"
CTRL_DIR="/tmp/qbank-oleada1-ctrl"
mkdir -p "$OUT_DIR" "$CTRL_DIR"
rm -f "${CTRL_DIR}/stage" "${CTRL_DIR}/stage.ready"
echo "01_linea_base" > "${CTRL_DIR}/stage"

set_stage() {
  echo "$1" > "${CTRL_DIR}/stage"
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] === ETAPA: $1 ==="
}

apply_tls() {
  "${REPO_ROOT}/herramientas/aplicar_tls_vivo.sh" "$@"
}

probe_tls() {
  local mode="$1"
  local outfile="$2"
  docker run --rm --network quantum-safe-crypto-banking_qbank_net \
    -v "${REPO_ROOT}":/repo:ro \
    -v quantum-safe-crypto-banking_qbank_pki:/pki:ro \
    qbank-servicio:0.1 \
    python3 /repo/herramientas/verificar_negociacion_tls.py "$mode" > "$outfile"
}

# Captura inicial (antes de la ventana)
probe_tls full "${OUT_DIR}/negociacion-antes.json"

# Arrancar el arnés de carga continua en segundo plano
docker run --rm --name qbank-arnes-oleada1 \
  --network quantum-safe-crypto-banking_qbank_net \
  -v "${REPO_ROOT}":/repo:ro \
  -v "${CTRL_DIR}":/ctrl \
  -v "${OUT_DIR}":/out \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro \
  qbank-servicio:0.1 \
  python3 /repo/herramientas/arnes_continuidad.py \
    --control-file /ctrl/stage \
    --out /out/continuidad-oleada1.json \
    --modern-workers 3 \
    --pause-ms 30 &
ARNES_PID=$!

# Esperar a que el arnés cree las cuentas iniciales y empiece a emitir carga
for _ in $(seq 1 120); do
  if [[ -f "${CTRL_DIR}/stage.ready" ]]; then
    break
  fi
  sleep 0.5
done
if [[ ! -f "${CTRL_DIR}/stage.ready" ]]; then
  echo "ERROR: el arnés no arrancó a tiempo" >&2
  kill "$ARNES_PID" 2>/dev/null || true
  exit 1
fi

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Arnés activo (PID=${ARNES_PID}). Ejecutando línea base..."
sleep 8

# 2) CANARIO: pasarela-a híbrida externa+interna, pasarela-b clásica
set_stage "02_canario_a"
for svc in kms identidad compensacion pagos-a pagos-b; do
  apply_tls sidecar "$svc" "X25519MLKEM768:X25519" "X25519"
done
apply_tls gateway pasarela-a "X25519MLKEM768:X25519" "X25519MLKEM768:X25519"
sleep 10
probe_tls external "${OUT_DIR}/negociacion-canario.json"

# 3) EXTENSIÓN DUAL: ambas pasarelas y egress de los 5 sidecars aceptan y prefieren X25519MLKEM768
set_stage "03_extension_dual"
apply_tls gateway pasarela-b "X25519MLKEM768:X25519" "X25519MLKEM768:X25519"
for svc in kms identidad compensacion pagos-a pagos-b; do
  apply_tls sidecar "$svc" "X25519MLKEM768:X25519" "X25519MLKEM768:X25519"
done
sleep 8

# 4) CONTRACCIÓN INTERNA ESTRICTA: mTLS interno solo X25519MLKEM768; externo mantiene dual para cliente heredado
set_stage "04_interno_estricto"
apply_tls gateway pasarela-a "X25519MLKEM768:X25519" "X25519MLKEM768"
apply_tls gateway pasarela-b "X25519MLKEM768:X25519" "X25519MLKEM768"
for svc in kms identidad compensacion pagos-a pagos-b; do
  apply_tls sidecar "$svc" "X25519MLKEM768" "X25519MLKEM768"
done
sleep 10

# 5) VUELTA ATRÁS EN CALIENTE BAJO CARGA (orden inverso: expandir -> revertir clientes -> contraer)
set_stage "05_vuelta_atras"
for svc in kms identidad compensacion pagos-a pagos-b; do
  apply_tls sidecar "$svc" "X25519MLKEM768:X25519" "X25519MLKEM768"
done
sleep 1
apply_tls gateway pasarela-a "X25519" "X25519"
apply_tls gateway pasarela-b "X25519" "X25519"
for svc in kms identidad compensacion pagos-a pagos-b; do
  apply_tls sidecar "$svc" "X25519MLKEM768:X25519" "X25519"
done
sleep 1
for svc in kms identidad compensacion pagos-a pagos-b; do
  apply_tls sidecar "$svc" "X25519" "X25519"
done
sleep 10
probe_tls external "${OUT_DIR}/negociacion-rollback.json"

# 6) DESPLIEGUE FINAL VALIDADO DE OLEADA 1
set_stage "06_despliegue_final"
for svc in kms identidad compensacion pagos-a pagos-b; do
  apply_tls sidecar "$svc" "X25519MLKEM768:X25519" "X25519"
done
sleep 1
apply_tls gateway pasarela-a "X25519MLKEM768:X25519" "X25519MLKEM768:X25519"
apply_tls gateway pasarela-b "X25519MLKEM768:X25519" "X25519MLKEM768:X25519"
for svc in kms identidad compensacion pagos-a pagos-b; do
  apply_tls sidecar "$svc" "X25519MLKEM768:X25519" "X25519MLKEM768:X25519"
done
sleep 1
apply_tls gateway pasarela-a "X25519MLKEM768:X25519" "X25519MLKEM768"
apply_tls gateway pasarela-b "X25519MLKEM768:X25519" "X25519MLKEM768"
for svc in kms identidad compensacion pagos-a pagos-b; do
  apply_tls sidecar "$svc" "X25519MLKEM768" "X25519MLKEM768"
done
sleep 10

# Detener el arnés y esperar cierre CMS + conciliación contable
set_stage "STOP"
wait "$ARNES_PID"
ARNES_RC=$?

# Captura wire-level final (externo + 5 mTLS internos + control estricto negativo)
probe_tls full "${OUT_DIR}/negociacion-despues.json"

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Oleada 1 completada (rc=${ARNES_RC})."
exit "$ARNES_RC"
