#!/usr/bin/env bash
# Genera el material PKI efímero de QBank en el volumen de ejecución (nunca en Git).
# Soporta perfil clásico (RSA-2048), Oleada 2 (ML-DSA-65) y OE5 (CA raíz SLH-DSA-SHA2-128f + hojas ML-DSA-65).
set -euo pipefail

OPENSSL=/opt/openssl/bin/openssl
OUT_DIR="${PKI_OUT_DIR:-/pki}"
# Algoritmo de la PKI interna: RSA-2048 | ML-DSA-65 | SLH-DSA-CA-ML-DSA-LEAF
INTERNAL_PKI_PROFILE="${INTERNAL_PKI_PROFILE:-RSA-2048}"
# También emitimos un conjunto adicional de confianza si estamos en transición/canario
EXTRA_TRUST_CA="${EXTRA_TRUST_CA:-}"

mkdir -p "${OUT_DIR}/external" "${OUT_DIR}/internal" "${OUT_DIR}/cms"

gen_key() {
    local alg="$1"
    local out="$2"
    case "$alg" in
        RSA-2048)
            "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$out"
            ;;
        ML-DSA-65|ML-DSA-44|ML-DSA-87|SLH-DSA-SHA2-128f|SLH-DSA-SHA2-128s)
            "$OPENSSL" genpkey -algorithm "$alg" -out "$out"
            ;;
        *)
            echo "Algoritmo PKI no soportado: $alg" >&2
            exit 1
            ;;
    esac
}

issue_cert() {
    local ca_crt="$1"
    local ca_key="$2"
    local leaf_alg="$3"
    local cn="$4"
    local san="$5"
    local eku="$6"
    local prefix="$7"

    local key_f="${prefix}.key"
    local csr_f="${prefix}.csr"
    local crt_f="${prefix}.crt"
    local ext_f="${prefix}.ext"

    cat > "$ext_f" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=${eku}
subjectAltName=${san}
EOF

    gen_key "$leaf_alg" "$key_f"
    "$OPENSSL" req -new -key "$key_f" -subj "/O=QBank/CN=${cn}" -out "$csr_f"
    "$OPENSSL" x509 -req -in "$csr_f" -CA "$ca_crt" -CAkey "$ca_key" -CAcreateserial \
        -days 30 -extfile "$ext_f" -out "$crt_f"
    rm -f "$csr_f" "$ext_f"
}

echo "[pki] Generando CA externa clásica (RSA-2048) para pasarelas y cliente heredado..."
if [[ ! -f "${OUT_DIR}/external/ca.crt" ]]; then
    gen_key RSA-2048 "${OUT_DIR}/external/ca.key"
    "$OPENSSL" req -x509 -new -key "${OUT_DIR}/external/ca.key" \
        -subj "/O=QBank/CN=QBank-External-Classic-CA" -days 30 -out "${OUT_DIR}/external/ca.crt"
    issue_cert "${OUT_DIR}/external/ca.crt" "${OUT_DIR}/external/ca.key" RSA-2048 \
        "pasarela-a.qbank.local" \
        "DNS:pasarela-a,DNS:pasarela-a.qbank.local,DNS:localhost,IP:127.0.0.1" \
        "serverAuth" "${OUT_DIR}/external/pasarela-a"
    issue_cert "${OUT_DIR}/external/ca.crt" "${OUT_DIR}/external/ca.key" RSA-2048 \
        "pasarela-b.qbank.local" \
        "DNS:pasarela-b,DNS:pasarela-b.qbank.local,DNS:localhost,IP:127.0.0.1" \
        "serverAuth" "${OUT_DIR}/external/pasarela-b"
fi

case "$INTERNAL_PKI_PROFILE" in
    RSA-2048)
        CA_ALG="RSA-2048"
        LEAF_ALG="RSA-2048"
        ;;
    ML-DSA-65)
        CA_ALG="ML-DSA-65"
        LEAF_ALG="ML-DSA-65"
        ;;
    SLH-DSA-CA-ML-DSA-LEAF)
        CA_ALG="SLH-DSA-SHA2-128f"
        LEAF_ALG="ML-DSA-65"
        ;;
    *)
        echo "Perfil INTERNAL_PKI_PROFILE desconocido: ${INTERNAL_PKI_PROFILE}" >&2
        exit 1
        ;;
esac

echo "[pki] Generando PKI interna con perfil ${INTERNAL_PKI_PROFILE} (CA=${CA_ALG}, hojas=${LEAF_ALG})..."
gen_key "$CA_ALG" "${OUT_DIR}/internal/ca.key"
"$OPENSSL" req -x509 -new -key "${OUT_DIR}/internal/ca.key" \
    -subj "/O=QBank/CN=QBank-Internal-CA-${INTERNAL_PKI_PROFILE}" \
    -days 30 -out "${OUT_DIR}/internal/ca.crt"

# Paquete de confianza (permite coexistencia de CA durante transición/canario)
cp "${OUT_DIR}/internal/ca.crt" "${OUT_DIR}/internal/trust-bundle.crt"
if [[ -n "$EXTRA_TRUST_CA" && -f "$EXTRA_TRUST_CA" ]]; then
    cat "$EXTRA_TRUST_CA" >> "${OUT_DIR}/internal/trust-bundle.crt"
fi

SERVICES=(pasarela-a pasarela-b identidad pagos-a pagos-b compensacion kms)
for svc in "${SERVICES[@]}"; do
    issue_cert "${OUT_DIR}/internal/ca.crt" "${OUT_DIR}/internal/ca.key" "$LEAF_ALG" \
        "${svc}.qbank.local" \
        "DNS:${svc},DNS:${svc}.qbank.local,DNS:localhost,IP:127.0.0.1" \
        "serverAuth,clientAuth" \
        "${OUT_DIR}/internal/${svc}"
done

# Credenciales dedicadas para firma CMS de lotes (clásico RSA-2048, Oleada 3 ML-DSA-65, OE5 SLH-DSA)
echo "[pki] Generando credenciales CMS (RSA-2048, ML-DSA-65 y SLH-DSA-SHA2-128f)..."
for cms_alg in RSA-2048 ML-DSA-65 SLH-DSA-SHA2-128f; do
    slug="$(echo "$cms_alg" | tr '[:upper:]' '[:lower:]')"
    gen_key "$cms_alg" "${OUT_DIR}/cms/ca-${slug}.key"
    "$OPENSSL" req -x509 -new -key "${OUT_DIR}/cms/ca-${slug}.key" \
        -subj "/O=QBank/CN=QBank-CMS-CA-${cms_alg}" -days 30 -out "${OUT_DIR}/cms/ca-${slug}.crt"
    issue_cert "${OUT_DIR}/cms/ca-${slug}.crt" "${OUT_DIR}/cms/ca-${slug}.key" "$cms_alg" \
        "compensacion.qbank.local" \
        "DNS:compensacion,DNS:compensacion.qbank.local" \
        "codeSigning,emailProtection" \
        "${OUT_DIR}/cms/compensacion-${slug}"
done

chmod -R a+r "${OUT_DIR}"
echo "[pki] PKI generada correctamente en ${OUT_DIR}."
