#!/usr/bin/env bash
# Orquesta la Oleada 4 (KMS ML-KEM-768 con reenvoltura CAS bajo carga continua real):
#   1) 01_linea_base_kms_rsa     : escrituras con KEK RSA-2048
#   2) 02_expandir_mlkem768      : KMS escribe ML-KEM-768, RSA pasa a read_only
#   3) 03_reenvolver_lotes_cas   : proceso por lotes idempotente y reanudable con CAS bajo tráfico
#   4) 04_contraer_custodia_rsa  : 0 sobres RSA restantes -> KEK RSA en custody_disabled
#   5) 05_vuelta_atras           : reactivar RSA desde custodia, escribir RSA leyendo ML-KEM-768
#   6) 06_despliegue_final_mlkem : volver a ML-KEM-768, reenvolver residuales y contraer RSA a custodia
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${REPO_ROOT}/docs/evidencias/2026-12-06-oleada4-kms"
CTRL_DIR="/tmp/qbank-oleada4-ctrl"
RELOAD_LOG="${CTRL_DIR}/reloads.jsonl"
REWRAP_LOG="${OUT_DIR}/rewrap-lotes.json"
mkdir -p "$OUT_DIR" "$CTRL_DIR"
rm -f "${CTRL_DIR}/stage" "${CTRL_DIR}/stage.ready" "$RELOAD_LOG"
touch "$RELOAD_LOG"
echo "01_linea_base_kms_rsa" > "${CTRL_DIR}/stage"

set_stage() {
  echo "$1" > "${CTRL_DIR}/stage"
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] === ETAPA: $1 ==="
}

log_evt() {
  local label="$1"
  local ts_iso ts_epoch
  ts_iso="$(python3 -c 'from datetime import datetime,timezone; print(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]+"Z")')"
  ts_epoch="$(python3 -c 'import time; print(f"{time.time():.6f}")')"
  echo "[${ts_iso}] ${label}"
  printf '{"ts_utc":"%s","ts_epoch":%s,"event":"%s"}\n' "$ts_iso" "$ts_epoch" "$label" >> "$RELOAD_LOG"
}

kms_policy() {
  local payload="$1"
  local label="$2"
  local resp
  resp="$(docker exec -i qbank-kms python3 -c "
import sys, urllib.request
req = urllib.request.Request('http://127.0.0.1:8000/admin/politica', data=sys.stdin.read().encode(), headers={'Content-Type':'application/json'}, method='POST')
print(urllib.request.urlopen(req, timeout=10).read().decode())
" <<< "$payload")"
  log_evt "${label}"
  echo "  -> ${resp}"
}

rewrap_service_all() {
  local svc="$1"
  local batch_limit="${2:-40}"
  local sim_conflict="${3:-false}"
  local round=0
  while true; do
    round=$((round + 1))
    local sim_flag="false"
    if [[ "$sim_conflict" == "true" && "$round" -eq 1 ]]; then
      sim_flag="true"
    fi
    local res
    res="$(docker exec -i "qbank-${svc}" python3 -c "
import json, sys, urllib.request
req = urllib.request.Request('http://127.0.0.1:8000/admin/revolver-sobres', data=sys.stdin.read().encode(), headers={'Content-Type':'application/json'}, method='POST')
print(urllib.request.urlopen(req, timeout=60).read().decode())
" <<< "{\"target_alg\":\"ML-KEM-768\",\"batch_limit\":${batch_limit},\"simulate_cas_conflict_once\":${sim_flag}}")"
    log_evt "rewrap:${svc}:chunk${round}"
    echo "  [${svc} chunk ${round}] ${res}"
    echo "$res" >> "${CTRL_DIR}/rewrap-chunks.jsonl"
    local rem
    rem="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["remaining_non_target"])' "$res")"
    if [[ "$rem" -eq 0 ]]; then
      break
    fi
  done
}

# Inicializar KMS en RSA-2048 activo y limpiar trazas previas de rewrap
rm -f "${CTRL_DIR}/rewrap-chunks.jsonl"
kms_policy '{"rsa_kek_state":"active","active_alg":"RSA-2048"}' "init:kms:rsa2048"

# Arrancar arnés reutilizable de carga continua (con trazas in_flight)
docker run --rm --name qbank-arnes-oleada4 \
  --network quantum-safe-crypto-banking_qbank_net \
  -v "${REPO_ROOT}":/repo:ro \
  -v "${CTRL_DIR}":/ctrl \
  -v "${OUT_DIR}":/out \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro \
  qbank-servicio:0.1 \
  python3 /repo/herramientas/arnes_continuidad.py \
    --control-file /ctrl/stage \
    --reload-log /ctrl/reloads.jsonl \
    --out /out/continuidad-oleada4.json \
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

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Arnés activo (PID=${ARNES_PID}). Generando sobres RSA-2048..."
sleep 7

# 2) EXPANDIR: nuevas escrituras usan ML-KEM-768; RSA-2048 queda en read_only
set_stage "02_expandir_mlkem768"
kms_policy '{"active_alg":"ML-KEM-768","rsa_kek_state":"read_only"}' "kms:expand:mlkem768"
sleep 6

# 3) CONMUTAR (REENVOLVER POR LOTES CON CAS BAJO TRÁFICO ACTIVO)
set_stage "03_reenvolver_lotes_cas"
rewrap_service_all pagos-a 30 true
rewrap_service_all pagos-b 30 false
rewrap_service_all compensacion 30 false
# Comprobación de idempotencia: re-ejecutar cuando quedan 0 sobres RSA
rewrap_service_all pagos-a 30 false
sleep 4

# 4) CONTRAER: verificar 0 sobres RSA y retirar KEK RSA-2048 a custodia reversible (custody_disabled)
set_stage "04_contraer_custodia_rsa"
kms_policy '{"rsa_kek_state":"custody_disabled"}' "kms:contract:rsa_custody_disabled"
sleep 7

# 5) VUELTA ATRÁS CONTROLADA DESDE CUSTODIA: reactivar RSA-2048 para nuevas escrituras leyendo ML-KEM-768
set_stage "05_vuelta_atras"
kms_policy '{"rsa_kek_state":"active","active_alg":"RSA-2048"}' "kms:rollback:rsa2048"
sleep 6

# 6) DESPLIEGUE FINAL VALIDADO: volver a ML-KEM-768, reenvolver residuales del rollback y contraer a custodia
set_stage "06_despliegue_final_mlkem"
kms_policy '{"active_alg":"ML-KEM-768","rsa_kek_state":"read_only"}' "kms:final:mlkem768"
rewrap_service_all pagos-a 50 false
rewrap_service_all pagos-b 50 false
rewrap_service_all compensacion 50 false
kms_policy '{"rsa_kek_state":"custody_disabled"}' "kms:final:rsa_custody_disabled"
sleep 6

set_stage "STOP"
wait "$ARNES_PID"
ARNES_RC=$?

# Consolidar resumen de reenvoltura por lotes en JSON
python3 - "${CTRL_DIR}/rewrap-chunks.jsonl" "$REWRAP_LOG" <<'PY'
import json, statistics, sys
from pathlib import Path
chunks = [json.loads(l) for l in Path(sys.argv[1]).read_text().splitlines() if l.strip()]
total_rewrapped = sum(c["rewrapped"] for c in chunks)
total_conflicts = sum(c.get("cas_conflicts", 0) for c in chunks)
total_retries_ok = sum(c.get("cas_retries_ok", 0) for c in chunks)
total_b_before = sum(c["bytes_before_total"] for c in chunks)
total_b_after = sum(c["bytes_after_total"] for c in chunks)
non_empty = [c for c in chunks if c["rewrapped"] > 0]
idempotent_chunks = [c for c in chunks if c["rewrapped"] == 0 and c["remaining_non_target"] == 0]
summary = {
    "total_chunks_executed": len(chunks),
    "idempotent_zero_op_chunks": len(idempotent_chunks),
    "total_envelopes_rewrapped": total_rewrapped,
    "total_cas_conflicts_detected": total_conflicts,
    "total_cas_retries_succeeded": total_retries_ok,
    "bytes_before_total": total_b_before,
    "bytes_after_total": total_b_after,
    "bytes_avg_before": round(total_b_before / total_rewrapped, 1) if total_rewrapped else 0.0,
    "bytes_avg_after": round(total_b_after / total_rewrapped, 1) if total_rewrapped else 0.0,
    "storage_delta_bytes_per_envelope": round((total_b_after - total_b_before) / total_rewrapped, 1) if total_rewrapped else 0.0,
    "storage_growth_ratio": round(total_b_after / total_b_before, 2) if total_b_before else 0.0,
    "rewrap_ms_median_across_chunks": round(statistics.median([c["rewrap_ms_median"] for c in non_empty]), 2) if non_empty else 0.0,
    "chunks": chunks,
}
Path(sys.argv[2]).write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps({k: v for k, v in summary.items() if k != "chunks"}, indent=2, ensure_ascii=False))
PY

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Oleada 4 continuidad+rewrap completada (rc=${ARNES_RC})."
exit "$ARNES_RC"
