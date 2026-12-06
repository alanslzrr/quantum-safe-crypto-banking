#!/usr/bin/env bash
# Actualiza en caliente (sin reiniciar contenedores ni perder claves en memoria)
# la política de firma/verificación de identidad, pagos-a, pagos-b o compensacion.
#
# Uso:
#   herramientas/aplicar_firmas_vivo.sh <identidad|pagos-a|pagos-b|compensacion> '<JSON_PAYLOAD>' [RELOAD_LOG] [EVENT_LABEL]
set -euo pipefail

SVC="${1:?Falta nombre de servicio (identidad|pagos-a|pagos-b|compensacion)}"
PAYLOAD="${2:?Falta JSON de política}"
RELOAD_LOG="${3:-}"
LABEL="${4:-policy:${SVC}}"

CONTAINER="qbank-${SVC}"
RESP="$(docker exec -i "$CONTAINER" python3 -c "
import sys, urllib.request
data = sys.stdin.read().encode('utf-8')
req = urllib.request.Request('http://127.0.0.1:8000/admin/politica', data=data, headers={'Content-Type': 'application/json'}, method='POST')
with urllib.request.urlopen(req, timeout=10) as r:
    print(r.read().decode('utf-8'))
" <<< "$PAYLOAD")"

TS_ISO="$(python3 -c 'from datetime import datetime,timezone; print(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]+"Z")')"
TS_EPOCH="$(python3 -c 'import time; print(f"{time.time():.6f}")')"
echo "[${TS_ISO}] ${LABEL} -> ${RESP}"
if [[ -n "$RELOAD_LOG" ]]; then
  printf '{"ts_utc":"%s","ts_epoch":%s,"event":"%s"}\n' "$TS_ISO" "$TS_EPOCH" "$LABEL" >> "$RELOAD_LOG"
fi
