# Herramientas CBOM para QBank (Fase 2 · Issue #4 · OE2)
# Extiende qbank-referencia:0.1 (OpenSSL 3.6.5) con cyclonedx-python-lib 11.14.0
# (generación y validación de esquema CycloneDX 1.6) y pqaudit v0.4.0 (sondeo PQC TLS).

FROM qbank-referencia:0.1

ARG CYCLONEDX_LIB_VERSION=11.14.0
ARG PQAUDIT_VERSION=v0.4.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir "cyclonedx-python-lib[json-validation]==${CYCLONEDX_LIB_VERSION}"

RUN ARCH="$(uname -m)" && \
    case "$ARCH" in \
      aarch64|arm64) BIN="pqaudit-linux-aarch64" ;; \
      x86_64|amd64)  BIN="pqaudit-linux-x86_64" ;; \
      *) echo "Arquitectura no soportada: $ARCH" >&2; exit 1 ;; \
    esac && \
    curl -fsSL "https://github.com/YasogaN/pqaudit/releases/download/${PQAUDIT_VERSION}/${BIN}" -o /usr/local/bin/pqaudit && \
    chmod +x /usr/local/bin/pqaudit

WORKDIR /work
