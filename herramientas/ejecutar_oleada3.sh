#!/usr/bin/env bash
# Orquesta la Oleada 3 (Firmas de negocio y tokens: JWS RFC 9964, pacs.008 y CMS RFC 9882 con ML-DSA-65):
#   Parte A: Continuidad bajo carga continua real (arnes_continuidad.py + trazas in_flight)
#     1) 01_clasico_firmas         : ES256 (JWS/pacs.008) + RSA-2048 (CMS)
#     2) 02_identidad_mldsa        : JWKS dual + identidad emite ML-DSA-65 con cutover_ts
#     3) 03_canario_pagos_a        : pagos-a emite ML-DSA-65, pagos-b sigue ES256 (anti-rebaja en pagos-b para entidad-a)
#     4) 04_extension_pagos_b_cms  : pagos-b y compensacion pasan a ML-DSA-65 (-md sha512)
#     5) 05_politica_estricta      : política anti-rebaja estricta por emisor en ambas entidades
#     6) 06_vuelta_atras           : reversión en caliente a ES256 / RSA-2048 manteniendo verificadores ML-DSA-65
#     7) 07_despliegue_final       : reaplicación completa a ML-DSA-65 con política anti-rebaja activa
#   Parte B: Pruebas criptográficas y de seguridad específicas (verificacion-oleada3.json):
#     - Separación de claves de aplicación frente a certificados mTLS (Oleada 2)
#     - JWS en vuelo pre-corte, nuevo ML-DSA-65, caducado, manipulado, confusión kid/alg y rebaja post-corte
#     - Lote CMS mixto (ES256 + ML-DSA-65 en el mismo lote firmado ML-DSA-65), idempotencia y lote histórico RSA-2048
#     - Prueba negativa anti-rebaja por emisor (403) en pacs.008, orden manipulada (400) y CMS manipulado (400)
#     - Vuelta atrás verificando artefactos ML-DSA-65 previos + restauración final
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${REPO_ROOT}/docs/evidencias/2026-12-06-oleada3-firmas"
CTRL_DIR="/tmp/qbank-oleada3-ctrl"
RELOAD_LOG="${CTRL_DIR}/reloads.jsonl"
mkdir -p "$OUT_DIR" "$CTRL_DIR"
rm -f "${CTRL_DIR}/stage" "${CTRL_DIR}/stage.ready" "$RELOAD_LOG"
touch "$RELOAD_LOG"
echo "01_clasico_firmas" > "${CTRL_DIR}/stage"

set_stage() {
  echo "$1" > "${CTRL_DIR}/stage"
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] === ETAPA: $1 ==="
}

set_pol() {
  "${REPO_ROOT}/herramientas/aplicar_firmas_vivo.sh" "$@"
}

# Asegurar punto de partida clásico de firmas (tras Oleada 2 mTLS ML-DSA-65)
set_pol identidad '{"jws_sign_alg":"ES256","jws_verify_algs":["ES256","ML-DSA-65"],"clear_cutover":true}' "" "init:identidad"
set_pol pagos-a '{"pacs_sign_alg":"ES256","pacs_verify_algs":["ES256","ML-DSA-65"],"pacs_issuer_policy":{},"jws_verify_algs":["ES256","ML-DSA-65"],"cms_verify_algs":["RSA-2048","ML-DSA-65","SLH-DSA-SHA2-128f"],"flush_jwks_cache":true}' "" "init:pagos-a"
set_pol pagos-b '{"pacs_sign_alg":"ES256","pacs_verify_algs":["ES256","ML-DSA-65"],"pacs_issuer_policy":{},"jws_verify_algs":["ES256","ML-DSA-65"],"cms_verify_algs":["RSA-2048","ML-DSA-65","SLH-DSA-SHA2-128f"],"flush_jwks_cache":true}' "" "init:pagos-b"
set_pol compensacion '{"cms_sign_alg":"RSA-2048"}' "" "init:compensacion"

# Liquidar órdenes residuales si hubiera
docker exec qbank-compensacion python3 -c 'import urllib.request, json; h=json.loads(urllib.request.urlopen("http://127.0.0.1:8000/health").read()); h.get("pending_orders",0)>0 and urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8000/api/v1/lotes/cerrar", method="POST"), timeout=60)'

# --- PARTE A: VENTANA DE CONTINUIDAD BAJO CARGA ---
docker run --rm --name qbank-arnes-oleada3 \
  --network quantum-safe-crypto-banking_qbank_net \
  -v "${REPO_ROOT}":/repo:ro \
  -v "${CTRL_DIR}":/ctrl \
  -v "${OUT_DIR}":/out \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro \
  qbank-servicio:0.1 \
  python3 /repo/herramientas/arnes_continuidad.py \
    --control-file /ctrl/stage \
    --reload-log /ctrl/reloads.jsonl \
    --out /out/continuidad-oleada3.json \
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

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Arnés activo (PID=${ARNES_PID}). Ejecutando línea base de firmas..."
sleep 6

# 2) IDENTIDAD a ML-DSA-65 (JWKS dual mantiene ES256 para tokens emitidos antes del cutover_ts)
set_stage "02_identidad_mldsa"
set_pol identidad '{"jws_sign_alg":"ML-DSA-65","jws_verify_algs":["ES256","ML-DSA-65"],"set_cutover_now":true}' "$RELOAD_LOG" "jws:mldsa65:identidad"
sleep 6

# 3) CANARIO en pagos-a (ML-DSA-65) + política anti-rebaja en pagos-b para entidad-a
set_stage "03_canario_pagos_a"
set_pol pagos-a '{"pacs_sign_alg":"ML-DSA-65"}' "$RELOAD_LOG" "pacs:mldsa65:pagos-a"
sleep 1
set_pol pagos-b '{"pacs_issuer_policy":{"entidad-a":["ML-DSA-65"],"entidad-b":["ES256","ML-DSA-65"]}}' "$RELOAD_LOG" "antidowngrade:entidad-a:pagos-b"
sleep 7

# 4) EXTENSIÓN a pagos-b y compensación (CMS ML-DSA-65 con -md sha512)
set_stage "04_extension_pagos_b_cms"
set_pol pagos-b '{"pacs_sign_alg":"ML-DSA-65"}' "$RELOAD_LOG" "pacs:mldsa65:pagos-b"
sleep 1
set_pol compensacion '{"cms_sign_alg":"ML-DSA-65"}' "$RELOAD_LOG" "cms:mldsa65:compensacion"
sleep 6

# 5) POLÍTICA ANTI-REBAJA ESTRICTA por emisor en ambas entidades
set_stage "05_politica_estricta"
set_pol pagos-a '{"pacs_issuer_policy":{"entidad-a":["ML-DSA-65"],"entidad-b":["ML-DSA-65"]}}' "$RELOAD_LOG" "antidowngrade:strict:pagos-a"
set_pol pagos-b '{"pacs_issuer_policy":{"entidad-a":["ML-DSA-65"],"entidad-b":["ML-DSA-65"]}}' "$RELOAD_LOG" "antidowngrade:strict:pagos-b"
sleep 7

# 6) VUELTA ATRÁS EN CALIENTE (orden inverso: relajar política por emisor -> revertir emisores -> mantener verificadores duales)
set_stage "06_vuelta_atras"
set_pol pagos-a '{"pacs_issuer_policy":{}}' "$RELOAD_LOG" "rollback:relax:pagos-a"
set_pol pagos-b '{"pacs_issuer_policy":{}}' "$RELOAD_LOG" "rollback:relax:pagos-b"
sleep 1
set_pol identidad '{"jws_sign_alg":"ES256","jws_verify_algs":["ES256","ML-DSA-65"],"clear_cutover":true}' "$RELOAD_LOG" "rollback:es256:identidad"
set_pol pagos-a '{"pacs_sign_alg":"ES256","flush_jwks_cache":true}' "$RELOAD_LOG" "rollback:es256:pagos-a"
set_pol pagos-b '{"pacs_sign_alg":"ES256","flush_jwks_cache":true}' "$RELOAD_LOG" "rollback:es256:pagos-b"
set_pol compensacion '{"cms_sign_alg":"RSA-2048"}' "$RELOAD_LOG" "rollback:rsa2048:compensacion"
sleep 7

# 7) DESPLIEGUE FINAL VALIDADO (todo en ML-DSA-65, lote final mezclado liquidado en ML-DSA-65)
set_stage "07_despliegue_final"
set_pol identidad '{"jws_sign_alg":"ML-DSA-65","jws_verify_algs":["ES256","ML-DSA-65"],"set_cutover_now":true}' "$RELOAD_LOG" "final:mldsa65:identidad"
set_pol pagos-a '{"pacs_sign_alg":"ML-DSA-65","flush_jwks_cache":true}' "$RELOAD_LOG" "final:mldsa65:pagos-a"
set_pol pagos-b '{"pacs_sign_alg":"ML-DSA-65","flush_jwks_cache":true}' "$RELOAD_LOG" "final:mldsa65:pagos-b"
set_pol compensacion '{"cms_sign_alg":"ML-DSA-65"}' "$RELOAD_LOG" "final:mldsa65:compensacion"
sleep 1
set_pol pagos-a '{"pacs_issuer_policy":{"entidad-a":["ML-DSA-65"],"entidad-b":["ML-DSA-65"]}}' "$RELOAD_LOG" "final:antidowngrade:pagos-a"
set_pol pagos-b '{"pacs_issuer_policy":{"entidad-a":["ML-DSA-65"],"entidad-b":["ML-DSA-65"]}}' "$RELOAD_LOG" "final:antidowngrade:pagos-b"
sleep 7

set_stage "STOP"
wait "$ARNES_PID"
ARNES_RC=$?

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Continuidad Oleada 3 completada (rc=${ARNES_RC})."
exit "$ARNES_RC"
