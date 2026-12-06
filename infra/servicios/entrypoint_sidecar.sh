#!/usr/bin/env bash
# Arranca el sidecar nginx (OpenSSL 3.6.5, mTLS ingress :9443 y egress 127.0.0.1:9080)
# junto con el servicio FastAPI local en 127.0.0.1:8000.
set -euo pipefail

SERVICE_NAME="${SERVICE_NAME:?SERVICE_NAME es obligatorio}"
PKI_DIR="${PKI_DIR:-/pki/internal}"
TLS_INTERNAL_GROUPS="${TLS_INTERNAL_GROUPS:-X25519}"
NGINX_CONF="/tmp/nginx-${SERVICE_NAME}.conf"
NGINX_PID="/tmp/nginx-${SERVICE_NAME}.pid"

for _ in $(seq 1 60); do
    if [[ -f "${PKI_DIR}/${SERVICE_NAME}.crt" && -f "${PKI_DIR}/trust-bundle.crt" ]]; then
        break
    fi
    sleep 0.5
done

cat > "$NGINX_CONF" <<EOF
worker_processes 1;
pid ${NGINX_PID};
error_log /tmp/nginx-${SERVICE_NAME}-err.log warn;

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

    # Ingress mTLS del servicio (puerto 9443 sobre la red Docker)
    server {
        listen 0.0.0.0:9443 ssl;
        ssl_certificate ${PKI_DIR}/${SERVICE_NAME}.crt;
        ssl_certificate_key ${PKI_DIR}/${SERVICE_NAME}.key;
        ssl_client_certificate ${PKI_DIR}/trust-bundle.crt;
        ssl_verify_client on;
        ssl_verify_depth 2;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve ${TLS_INTERNAL_GROUPS};

        location / {
            proxy_pass http://127.0.0.1:8000;
            proxy_http_version 1.1;
            proxy_set_header Host \$host;
            proxy_set_header X-Client-DN \$ssl_client_s_dn;
            proxy_set_header X-TLS-Curve \$ssl_curve;
            proxy_set_header X-TLS-Protocol \$ssl_protocol;
        }
    }

    # Egress mTLS local (solo loopback 127.0.0.1:9080, resolución DNS dinámica)
    server {
        listen 127.0.0.1:9080;

        location ~ ^/to/(identidad|pagos-a|pagos-b|compensacion|kms)(/.*)$ {
            set \$target_host \$1;
            set \$target_path \$2;
            proxy_pass https://\$target_host:9443\$target_path\$is_args\$args;
            proxy_http_version 1.1;
            proxy_set_header Host \$target_host;
            proxy_set_header Connection "";
            proxy_ssl_certificate ${PKI_DIR}/${SERVICE_NAME}.crt;
            proxy_ssl_certificate_key ${PKI_DIR}/${SERVICE_NAME}.key;
            proxy_ssl_trusted_certificate ${PKI_DIR}/trust-bundle.crt;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_conf_command Groups ${TLS_INTERNAL_GROUPS};
            proxy_ssl_server_name on;
            proxy_ssl_name \$target_host;
        }
    }
}
EOF

/opt/nginx/sbin/nginx -t -c "$NGINX_CONF"
/opt/nginx/sbin/nginx -c "$NGINX_CONF"
echo "[${SERVICE_NAME}] Sidecar nginx mTLS activo en :9443 (grupos=${TLS_INTERNAL_GROUPS})."

exec uvicorn app:app --host 127.0.0.1 --port 8000 --log-level warning
