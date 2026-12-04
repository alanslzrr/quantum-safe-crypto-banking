#!/usr/bin/env bash
# Aplica un cambio de política de grupos TLS en caliente (nginx -s reload, cero caída)
# sobre cualquier pasarela o sidecar interno en ejecución de QBank.
#
# Uso:
#   herramientas/aplicar_tls_vivo.sh gateway <pasarela-a|pasarela-b> <EXT_GROUPS> <INT_GROUPS>
#   herramientas/aplicar_tls_vivo.sh sidecar <kms|identidad|compensacion|pagos-a|pagos-b> <INGRESS_GROUPS> <EGRESS_GROUPS>
set -euo pipefail

KIND="${1:?Uso: aplicar_tls_vivo.sh <gateway|sidecar> <nombre> <grupos_in> <grupos_out>}"
NAME="${2:?Falta el nombre del servicio/pasarela}"
G_IN="${3:?Faltan los grupos de entrada}"
G_OUT="${4:?Faltan los grupos de salida}"
CONTAINER="qbank-${NAME}"
CONF="/tmp/nginx-${NAME}.conf"

if [[ "$KIND" == "gateway" ]]; then
  docker exec -i "$CONTAINER" bash -c "
    set -euo pipefail
    cp '${CONF}' '${CONF}.bak'
    sed -E -i \
      -e 's|ssl_ecdh_curve [^;]+;|ssl_ecdh_curve ${G_IN};|g' \
      -e 's|proxy_ssl_conf_command Groups [^;]+;|proxy_ssl_conf_command Groups ${G_OUT};|g' \
      -e 's|\"external_groups\":\"[^\"]+\"|\"external_groups\":\"${G_IN}\"|g' \
      -e 's|\"internal_groups\":\"[^\"]+\"|\"internal_groups\":\"${G_OUT}\"|g' \
      '${CONF}'
    /opt/nginx/sbin/nginx -t -c '${CONF}'
    /opt/nginx/sbin/nginx -s reload -c '${CONF}'
  "
elif [[ "$KIND" == "sidecar" ]]; then
  docker exec -i "$CONTAINER" bash -c "
    set -euo pipefail
    cp '${CONF}' '${CONF}.bak'
    sed -E -i \
      -e 's|ssl_ecdh_curve [^;]+;|ssl_ecdh_curve ${G_IN};|g' \
      -e 's|proxy_ssl_conf_command Groups [^;]+;|proxy_ssl_conf_command Groups ${G_OUT};|g' \
      '${CONF}'
    /opt/nginx/sbin/nginx -t -c '${CONF}'
    /opt/nginx/sbin/nginx -s reload -c '${CONF}'
  "
else
  echo "Tipo desconocido: ${KIND} (esperado: gateway o sidecar)" >&2
  exit 2
fi

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Reload OK: ${CONTAINER} (in=${G_IN}, out=${G_OUT})"
