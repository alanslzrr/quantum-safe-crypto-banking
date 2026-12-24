#!/usr/bin/env bash
# Pasarela nginx (OpenSSL 3.6.5) de una entidad (pasarela-a o pasarela-b).
# - Tramo externo (:8443): certificado clásico RSA-2048 para compatibilidad del cliente heredado,
#   grupos configurables vía TLS_EXTERNAL_GROUPS (X25519 en línea base -> X25519MLKEM768:X25519 en Oleada 1).
# - Tramo interno: mTLS hacia identidad, pagos, compensación y kms vía PKI interna y TLS_INTERNAL_GROUPS.
# - Rutas publicadas: /health, /oauth, /.well-known, las operaciones de cliente de /api/v1 y el estado
#   de salud de compensación y KMS. Cualquier otra ruta recibe 404 en la propia pasarela, igual que
#   las que contienen '..' o los caracteres '.', '/' o '\' codificados.
set -euo pipefail

GATEWAY_NAME="${GATEWAY_NAME:?GATEWAY_NAME es obligatorio}"
PAGOS_TARGET="${PAGOS_TARGET:?PAGOS_TARGET es obligatorio}"
TLS_EXTERNAL_GROUPS="${TLS_EXTERNAL_GROUPS:-X25519}"
TLS_INTERNAL_GROUPS="${TLS_INTERNAL_GROUPS:-X25519}"
PKI_EXT="${PKI_EXT:-/pki/external}"
PKI_INT="${PKI_INT:-/pki/internal}"
NGINX_CONF="/tmp/nginx-${GATEWAY_NAME}.conf"

for _ in $(seq 1 60); do
    if [[ -f "${PKI_EXT}/${GATEWAY_NAME}.crt" && -f "${PKI_INT}/${GATEWAY_NAME}.crt" ]]; then
        break
    fi
    sleep 0.5
done

cat > "$NGINX_CONF" <<EOF
worker_processes 1;
pid /tmp/nginx-${GATEWAY_NAME}.pid;
error_log /tmp/nginx-${GATEWAY_NAME}-err.log warn;

events {
    worker_connections 256;
}

http {
    access_log off;
    client_max_body_size 4m;
    large_client_header_buffers 4 16k;
    proxy_buffer_size 16k;
    proxy_buffers 8 16k;
    keepalive_timeout 30;
    resolver 127.0.0.11 valid=5s ipv6=off;

    server {
        listen 0.0.0.0:8443 ssl;
        ssl_certificate ${PKI_EXT}/${GATEWAY_NAME}.crt;
        ssl_certificate_key ${PKI_EXT}/${GATEWAY_NAME}.key;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve ${TLS_EXTERNAL_GROUPS};

        add_header X-QBank-Gateway "${GATEWAY_NAME}" always;
        add_header X-TLS-Curve \$ssl_curve always;
        add_header X-TLS-Protocol \$ssl_protocol always;
        default_type application/json;

        # nginx elige la location con la ruta normalizada, pero a pagos se reenvía \$request_uri tal como
        # llegó. Con '..' o con '.', '/' o '\\' codificados, ambas formas pueden designar rutas distintas.
        if (\$request_uri ~* "^[^?]*(\.\.|%2e|%2f|%5c)") {
            return 404 '{"detail":"Ruta no publicada por la pasarela"}\n';
        }

        location = /health {
            return 200 '{"status":"ok","gateway":"${GATEWAY_NAME}","external_groups":"${TLS_EXTERNAL_GROUPS}","internal_groups":"${TLS_INTERNAL_GROUPS}"}\n';
        }

        location ~ ^/(oauth|\\.well-known)(/.*)$ {
            set \$up_identidad identidad:9443;
            proxy_pass https://\$up_identidad/\$1\$2\$is_args\$args;
            proxy_http_version 1.1;
            proxy_ssl_certificate ${PKI_INT}/${GATEWAY_NAME}.crt;
            proxy_ssl_certificate_key ${PKI_INT}/${GATEWAY_NAME}.key;
            proxy_ssl_trusted_certificate ${PKI_INT}/trust-bundle.crt;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_conf_command Groups ${TLS_INTERNAL_GROUPS};
            proxy_ssl_server_name on;
            proxy_ssl_name identidad;
        }

        # De la cámara y del KMS solo se publica su estado de salud. El registro de órdenes, el cierre
        # de lotes y las operaciones de claves se invocan por la red interna con mTLS (:9443).
        location ~ ^/(compensacion|kms)/health$ {
            set \$up_interno \$1;
            proxy_pass https://\$up_interno:9443/health;
            proxy_http_version 1.1;
            proxy_ssl_certificate ${PKI_INT}/${GATEWAY_NAME}.crt;
            proxy_ssl_certificate_key ${PKI_INT}/${GATEWAY_NAME}.key;
            proxy_ssl_trusted_certificate ${PKI_INT}/trust-bundle.crt;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_conf_command Groups ${TLS_INTERNAL_GROUPS};
            proxy_ssl_server_name on;
            proxy_ssl_name \$up_interno;
        }

        location ~ ^/api/v1/(clientes|cuentas|transferencias|claves|diagnostico)(/|\$) {
            set \$up_pagos ${PAGOS_TARGET}:9443;
            proxy_pass https://\$up_pagos\$request_uri;
            proxy_http_version 1.1;
            proxy_ssl_certificate ${PKI_INT}/${GATEWAY_NAME}.crt;
            proxy_ssl_certificate_key ${PKI_INT}/${GATEWAY_NAME}.key;
            proxy_ssl_trusted_certificate ${PKI_INT}/trust-bundle.crt;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_conf_command Groups ${TLS_INTERNAL_GROUPS};
            proxy_ssl_server_name on;
            proxy_ssl_name ${PAGOS_TARGET};
        }

        # Denegación por defecto: lo que no se publica arriba no llega a ningún servicio interno.
        location / {
            return 404 '{"detail":"Ruta no publicada por la pasarela"}\n';
        }
    }
}
EOF

/opt/nginx/sbin/nginx -t -c "$NGINX_CONF"
echo "[${GATEWAY_NAME}] Pasarela nginx activa en :8443 (ext=${TLS_EXTERNAL_GROUPS}, int=${TLS_INTERNAL_GROUPS})."
exec /opt/nginx/sbin/nginx -c "$NGINX_CONF" -g "daemon off;"
