#!/usr/bin/env bash
# Orquesta la Oleada 2 (PKI interna ML-DSA-65 en mTLS) bajo carga continua real:
#   0) Prepara almacén dual en /pki/internal (rsa/, mldsa/, rogue/, trust-rsa/dual/mldsa)
#   1) 01_linea_base_oleada1 : PKI interna RSA-2048 + TLS X25519MLKEM768
#   2) 02_expandir_confianza : trust-bundle dual (CA RSA-2048 + CA ML-DSA-65) en los 7 nodos
#   3) 03_canario_a          : pasarela-a y pagos-a con certificados ML-DSA-65; resto RSA-2048
#   4) 04_extension_mldsa    : los 7 nodos con certificados ML-DSA-65 (trust-bundle aún dual)
#   5) 05_contraer_mldsa     : trust-bundle solo CA ML-DSA-65 (retira CA RSA-2048)
#   6) 06_vuelta_atras       : reversión en caliente bajo carga (dual -> hojas RSA -> solo CA RSA)
#   7) 07_despliegue_final   : reaplicación completa a ML-DSA-65 estricto + sincronización canónica
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${REPO_ROOT}/docs/evidencias/2026-12-06-oleada2-pki-interna"
CTRL_DIR="/tmp/qbank-oleada2-ctrl"
RELOAD_LOG="${CTRL_DIR}/reloads.jsonl"
mkdir -p "$OUT_DIR" "$CTRL_DIR"
rm -f "${CTRL_DIR}/stage" "${CTRL_DIR}/stage.ready" "$RELOAD_LOG"
touch "$RELOAD_LOG"
echo "01_linea_base_oleada1" > "${CTRL_DIR}/stage"

set_stage() {
  echo "$1" > "${CTRL_DIR}/stage"
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] === ETAPA: $1 ==="
}

apply_pki() {
  "${REPO_ROOT}/herramientas/aplicar_pki_vivo.sh" "$@"
}

probe_pki() {
  local profile="$1"
  local outfile="$2"
  docker run --rm --network quantum-safe-crypto-banking_qbank_net \
    -v "${REPO_ROOT}":/repo:ro \
    -v quantum-safe-crypto-banking_qbank_pki:/pki:ro \
    qbank-servicio:0.1 \
    python3 /repo/herramientas/verificar_pki_mtls.py "$profile" > "$outfile"
}

# 0) Preparar almacén dual (sin alterar trust-bundle.crt actual ni certs activos)
docker run --rm \
  -v "${REPO_ROOT}/herramientas/preparar_pki_dual.sh":/usr/local/bin/preparar_pki_dual.sh:ro \
  -v quantum-safe-crypto-banking_qbank_pki:/pki \
  qbank-referencia:0.1 \
  bash /usr/local/bin/preparar_pki_dual.sh

# Captura inicial antes de iniciar la ventana (PKI interna RSA-2048 + TLS X25519MLKEM768)
probe_pki rsa "${OUT_DIR}/pki-antes.json"

# Arrancar el arnés reutilizable de carga continua (con trazabilidad in_flight en recargas)
# El cierre del lote ocurre antes de sincronizar las rutas canónicas: usa la hoja ML-DSA-65 ya activa.
docker run --rm --name qbank-arnes-oleada2 \
  -e QBANK_IDENTIDAD_INTERNA=/pki/internal/mldsa/compensacion \
  --network quantum-safe-crypto-banking_qbank_net \
  -v "${REPO_ROOT}":/repo:ro \
  -v "${CTRL_DIR}":/ctrl \
  -v "${OUT_DIR}":/out \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro \
  qbank-servicio:0.1 \
  python3 /repo/herramientas/arnes_continuidad.py \
    --control-file /ctrl/stage \
    --reload-log /ctrl/reloads.jsonl \
    --out /out/continuidad-oleada2.json \
    --modern-workers 3 \
    --pause-ms 25 &
ARNES_PID=$!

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
sleep 6

# 2) EXPANDIR CONFIANZA: trust-bundle dual (CA RSA-2048 + CA ML-DSA-65)
set_stage "02_expandir_confianza"
apply_pki trust dual "$RELOAD_LOG"
sleep 6

# 3) CANARIO EN ENTIDAD A: pasarela-a y pagos-a pasan a ML-DSA-65; resto en RSA-2048
set_stage "03_canario_a"
apply_pki cert pagos-a mldsa "$RELOAD_LOG"
apply_pki cert pasarela-a mldsa "$RELOAD_LOG"
sleep 8
probe_pki canary "${OUT_DIR}/pki-canario.json"

# 4) EXTENSIÓN TOTAL CON CONFIANZA DUAL: resto de servicios y pasarela-b a ML-DSA-65
set_stage "04_extension_mldsa"
for node in kms identidad compensacion pagos-b pasarela-b; do
  apply_pki cert "$node" mldsa "$RELOAD_LOG"
done
sleep 6

# 5) CONTRACCIÓN: retirar CA RSA-2048 del trust-bundle (solo CA ML-DSA-65)
set_stage "05_contraer_mldsa"
sleep 1
apply_pki trust mldsa "$RELOAD_LOG"
sleep 8

# 6) VUELTA ATRÁS EN CALIENTE BAJO CARGA (expandir dual -> hojas RSA -> contraer a solo CA RSA)
set_stage "06_vuelta_atras"
apply_pki trust dual "$RELOAD_LOG"
sleep 1
for node in pasarela-a pasarela-b pagos-a pagos-b compensacion identidad kms; do
  apply_pki cert "$node" rsa "$RELOAD_LOG"
done
sleep 1
apply_pki trust rsa "$RELOAD_LOG"
sleep 8
probe_pki rsa "${OUT_DIR}/pki-rollback.json"

# 7) DESPLIEGUE FINAL VALIDADO (expandir dual -> hojas ML-DSA-65 -> contraer solo CA ML-DSA-65)
set_stage "07_despliegue_final"
apply_pki trust dual "$RELOAD_LOG"
sleep 1
for node in kms identidad compensacion pagos-a pagos-b pasarela-a pasarela-b; do
  apply_pki cert "$node" mldsa "$RELOAD_LOG"
done
sleep 1
apply_pki trust mldsa "$RELOAD_LOG"
sleep 8

# Detener el arnés y esperar cierre CMS + conciliación contable
set_stage "STOP"
wait "$ARNES_PID"
ARNES_RC=$?

# Sincronizar rutas canónicas /pki/internal/*.{crt,key} con ML-DSA-65 para utilidades/benchmarks
apply_pki sync-canonical mldsa

# Captura final completa (openssl x509, mTLS en ambos sentidos, bytes handshake y controles negativos)
probe_pki mldsa "${OUT_DIR}/pki-despues.json"

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Oleada 2 completada (rc=${ARNES_RC})."
exit "$ARNES_RC"
