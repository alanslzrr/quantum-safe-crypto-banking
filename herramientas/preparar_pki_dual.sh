#!/usr/bin/env bash
# Prepara el almacén PKI dual (RSA-2048 + ML-DSA-65) en /pki/internal para la
# transición sin interrupción de la Oleada 2 (expandir -> conmutar -> contraer).
#
# Crea en /pki/internal (volumen de ejecución, nunca en Git):
#   - rsa/         : copia intacta de la PKI clásica actual (CA + 7 hojas RSA-2048)
#   - mldsa/       : nueva CA interna ML-DSA-65 + 7 certificados hoja ML-DSA-65
#   - rogue/       : CA no confiable + certificado hoja de laboratorio para control negativo
#   - trust-rsa.crt, trust-dual.crt, trust-mldsa.crt
set -euo pipefail

OPENSSL=/opt/openssl/bin/openssl
BASE="${PKI_OUT_DIR:-/pki}/internal"
SERVICES=(pasarela-a pasarela-b identidad pagos-a pagos-b compensacion kms)

mkdir -p "${BASE}/rsa" "${BASE}/mldsa" "${BASE}/rogue"

# 1) Archivar la PKI RSA-2048 clásica actual si todavía no se había archivado
if [[ ! -f "${BASE}/rsa/ca.crt" ]]; then
    echo "[pki-dual] Archivando PKI RSA-2048 clásica existente en ${BASE}/rsa/..."
    cp "${BASE}/ca.crt" "${BASE}/ca.key" "${BASE}/rsa/"
    for svc in "${SERVICES[@]}"; do
        cp "${BASE}/${svc}.crt" "${BASE}/${svc}.key" "${BASE}/rsa/"
    done
fi

issue_leaf() {
    local ca_crt="$1"
    local ca_key="$2"
    local alg="$3"
    local cn="$4"
    local san="$5"
    local prefix="$6"

    local key_f="${prefix}.key"
    local csr_f="${prefix}.csr"
    local crt_f="${prefix}.crt"
    local ext_f="${prefix}.ext"

    cat > "$ext_f" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=${san}
EOF

    if [[ "$alg" == "RSA-2048" ]]; then
        "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$key_f"
    else
        "$OPENSSL" genpkey -algorithm "$alg" -out "$key_f"
    fi
    "$OPENSSL" req -new -key "$key_f" -subj "/O=QBank/CN=${cn}" -out "$csr_f"
    "$OPENSSL" x509 -req -in "$csr_f" -CA "$ca_crt" -CAkey "$ca_key" -CAcreateserial \
        -days 30 -extfile "$ext_f" -out "$crt_f"
    rm -f "$csr_f" "$ext_f"
}

# 2) Generar CA interna ML-DSA-65 y sus 7 certificados hoja (serverAuth, clientAuth)
if [[ ! -f "${BASE}/mldsa/ca.crt" ]]; then
    echo "[pki-dual] Generando CA interna ML-DSA-65 y 7 certificados hoja en ${BASE}/mldsa/..."
    "$OPENSSL" genpkey -algorithm ML-DSA-65 -out "${BASE}/mldsa/ca.key"
    "$OPENSSL" req -x509 -new -key "${BASE}/mldsa/ca.key" \
        -subj "/O=QBank/CN=QBank-Internal-CA-ML-DSA-65" \
        -days 30 -out "${BASE}/mldsa/ca.crt"

    for svc in "${SERVICES[@]}"; do
        issue_leaf "${BASE}/mldsa/ca.crt" "${BASE}/mldsa/ca.key" "ML-DSA-65" \
            "${svc}.qbank.local" \
            "DNS:${svc},DNS:${svc}.qbank.local,DNS:localhost,IP:127.0.0.1" \
            "${BASE}/mldsa/${svc}"
    done
fi

# 3) Identidad no confiable (CA ajena) para el control negativo de mTLS
if [[ ! -f "${BASE}/rogue/rogue.crt" ]]; then
    echo "[pki-dual] Generando identidad no confiable de laboratorio en ${BASE}/rogue/..."
    "$OPENSSL" genpkey -algorithm ML-DSA-65 -out "${BASE}/rogue/ca.key"
    "$OPENSSL" req -x509 -new -key "${BASE}/rogue/ca.key" \
        -subj "/O=RogueLab/CN=QBank-Rogue-Untrusted-CA" \
        -days 30 -out "${BASE}/rogue/ca.crt"
    issue_leaf "${BASE}/rogue/ca.crt" "${BASE}/rogue/ca.key" "ML-DSA-65" \
        "rogue-client.qbank.local" \
        "DNS:rogue-client,DNS:rogue-client.qbank.local" \
        "${BASE}/rogue/rogue"
fi

# 4) Generar los tres paquetes de confianza para conmutación atómica
cp "${BASE}/rsa/ca.crt" "${BASE}/trust-rsa.crt"
cat "${BASE}/rsa/ca.crt" "${BASE}/mldsa/ca.crt" > "${BASE}/trust-dual.crt"
cp "${BASE}/mldsa/ca.crt" "${BASE}/trust-mldsa.crt"

chmod -R a+r "${BASE}"
echo "[pki-dual] Almacén PKI dual listo:"
ls -lh "${BASE}/trust-rsa.crt" "${BASE}/trust-dual.crt" "${BASE}/trust-mldsa.crt" \
    "${BASE}/rsa/pagos-a.crt" "${BASE}/mldsa/pagos-a.crt"
