# Contenedor criptográfico de referencia para QBank (Fase 0 · Issue #2)
# Incluye: OpenSSL 3.6.5 nativo, nginx 1.30.8 enlazado a OpenSSL 3.6.5,
# Python 3.12 con pyca/cryptography >= 48, y liboqs + oqs-provider (solo HQC experimental).

FROM python:3.12-slim-bookworm AS builder

ARG OPENSSL_VERSION=3.6.5
ARG NGINX_VERSION=1.30.8
ARG LIBOQS_VERSION=0.16.0
ARG OQS_PROVIDER_VERSION=0.12.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    cmake \
    curl \
    libpcre2-dev \
    ninja-build \
    perl \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# 1. OpenSSL 3.6.x (ML-KEM, ML-DSA, SLH-DSA y TLS 1.3 híbrido nativos)
RUN curl -fsSL "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" -o openssl.tar.gz \
    && tar -xzf openssl.tar.gz \
    && cd "openssl-${OPENSSL_VERSION}" \
    && ./Configure \
        --prefix=/opt/openssl \
        --openssldir=/opt/openssl/ssl \
        --libdir=lib \
        shared \
        '-Wl,-rpath,$(LIBRPATH)' \
    && make -j"$(nproc)" \
    && make install_sw install_ssldirs \
    && rm -rf /src/openssl*

# 2. liboqs (para ensayos experimentales de HQC en OE5)
RUN curl -fsSL "https://github.com/open-quantum-safe/liboqs/archive/refs/tags/${LIBOQS_VERSION}.tar.gz" -o liboqs.tar.gz \
    && tar -xzf liboqs.tar.gz \
    && cmake -S "liboqs-${LIBOQS_VERSION}" -B liboqs-build -GNinja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/opt/oqs \
        -DBUILD_SHARED_LIBS=ON \
        -DOQS_USE_OPENSSL=ON \
        -DOPENSSL_ROOT_DIR=/opt/openssl \
        -DOQS_BUILD_ONLY_LIB=ON \
        -DOQS_ENABLE_KEM_HQC=ON \
    && cmake --build liboqs-build -j"$(nproc)" \
    && cmake --install liboqs-build \
    && rm -rf /src/liboqs*

# 3. oqs-provider (módulo OpenSSL para HQC experimental)
RUN curl -fsSL "https://github.com/open-quantum-safe/oqs-provider/archive/refs/tags/${OQS_PROVIDER_VERSION}.tar.gz" -o oqs-provider.tar.gz \
    && tar -xzf oqs-provider.tar.gz \
    && cmake -S "oqs-provider-${OQS_PROVIDER_VERSION}" -B oqs-provider-build -GNinja \
        -DCMAKE_BUILD_TYPE=Release \
        -DOPENSSL_ROOT_DIR=/opt/openssl \
        -Dliboqs_DIR=/opt/oqs/lib/cmake/liboqs \
        -DCMAKE_INSTALL_RPATH=/opt/oqs/lib:/opt/openssl/lib \
    && cmake --build oqs-provider-build -j"$(nproc)" \
    && cp oqs-provider-build/lib/oqsprovider.so /opt/openssl/lib/ossl-modules/oqsprovider.so \
    && rm -rf /src/oqs-provider*

# 4. nginx compilado y enlazado contra OpenSSL 3.6.x
RUN curl -fsSL "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" -o nginx.tar.gz \
    && tar -xzf nginx.tar.gz \
    && cd "nginx-${NGINX_VERSION}" \
    && ./configure \
        --prefix=/opt/nginx \
        --with-http_ssl_module \
        --with-http_v2_module \
        --with-stream \
        --with-stream_ssl_module \
        --with-cc-opt="-I/opt/openssl/include" \
        --with-ld-opt="-L/opt/openssl/lib -Wl,-rpath,/opt/openssl/lib" \
    && make -j"$(nproc)" \
    && make install \
    && rm -rf /src/nginx*

FROM python:3.12-slim-bookworm AS runtime

ARG CRYPTOGRAPHY_VERSION=51.0.1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libpcre2-8-0 \
    zlib1g \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/openssl /opt/openssl
COPY --from=builder /opt/oqs /opt/oqs
COPY --from=builder /opt/nginx /opt/nginx
COPY infra/referencia/openssl-oqs.cnf /opt/openssl/ssl/openssl-oqs.cnf

RUN echo "/opt/oqs/lib" > /etc/ld.so.conf.d/qbank-oqs.conf && ldconfig

ENV PATH="/opt/openssl/bin:/opt/nginx/sbin:${PATH}"

RUN pip install --no-cache-dir "cryptography==${CRYPTOGRAPHY_VERSION}"

WORKDIR /workspace
CMD ["openssl", "version", "-a"]
