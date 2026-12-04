# Evidencia · Prevalidación del entorno criptográfico y demostración de Shor

| Dato | Registro |
|---|---|
| **Pregunta** | Validar las combinaciones de OpenSSL 3.6.x, nginx, `pyca/cryptography ≥ 48`, `liboqs`/`oqs-provider` y PennyLane exigidas por [la ficha de prevalidación](../../fases/00-prevalidacion.md) (condiciones de partida para OE1, OE3 y OE5). |
| **Procedencia** | 4 de diciembre de 2026 (CET) · rama `prevalidacion-entorno` sobre `1c643d7` · [Issue #2](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/2). Imágenes: `qbank-referencia:0.1` (OpenSSL `3.6.5`, nginx `1.30.8`, `liboqs 0.16.0`, `oqs-provider 0.12.0`, Python `3.12.16`, `pyca/cryptography 51.0.1`) y `qbank-shor:0.1` (PennyLane `0.45.1`). |
| **Condiciones** | Equipo local Apple Silicon (`arm64` / `aarch64`), Docker `29.7.2`, ejecución aislada en contenedor sin claves privadas persistidas en el repositorio. |
| **Reproducción** | 1) `docker build -f infra/referencia/Dockerfile -t qbank-referencia:0.1 .` y `docker run --rm -v "$PWD/experimentos/prevalidacion:/work:ro" -v "$PWD/docs/evidencias/2026-12-04-prevalidacion:/out" qbank-referencia:0.1 python3 /work/validar_entorno.py /out/matriz-capacidades.json`. 2) `docker build -f experimentos/shor/Dockerfile -t qbank-shor:0.1 .` y `docker run --rm -v "$PWD/docs/evidencias/2026-12-04-prevalidacion:/out" qbank-shor:0.1 python3 /workspace/shor_rsa.py /out/shor-pennylane.json`. |
| **Observación** | Todas las capacidades necesarias para las oleadas 1–4 y las variantes de OE5 se verificaron con salidas completas en [matriz-capacidades.json](matriz-capacidades.json) y [shor-pennylane.json](shor-pennylane.json). Se documentan dos límites reales del entorno: el módulo `ssl` de Python 3.12 usa OpenSSL `3.0.22` (obliga a usar *sidecars* nginx para mTLS ML-DSA) y OpenSSL `3.6.5` no admite SLH-DSA como certificado hoja TLS 1.3 (sí en PKI X.509, CMS RFC 9814 y como CA raíz de hojas ML-DSA-65). |
| **Decisión** | **Criterio cumplido.** Fijamos `qbank-referencia:0.1` y el patrón *sidecar-to-sidecar* con nginx para el mTLS interno antes de iniciar la [línea base clásica](../../fases/01-linea-base.md). |

## Matriz de capacidades verificadas

| Superficie | Operación probada | Resultado | Datos clave observados |
|---|---|---|---|
| **TLS 1.3 híbrido y heredado** | nginx `1.30.8` + OpenSSL `3.6.5` (`X25519MLKEM768:X25519`) | **OK** | Cliente moderno negocia `X25519MLKEM768` (HTTP 200); cliente heredado negocia `X25519` (HTTP 200). |
| **PKI y mTLS ML-DSA-65** | Emisión X.509 (RFC 9881), mTLS directo, control de rechazo y *sidecar-to-sidecar* | **OK** | Cert DER `5.584 B` (vs `855 B` RSA-2048); mTLS verificado (`mldsa65`, `X25519MLKEM768`); CA no confiable rechazada; Python→nginx→mTLS→nginx devuelve HTTP 200 (`CN=pagos-a.qbank.local`). |
| **Python stdlib `ssl` directo** | Conexión mTLS ML-DSA-65 sin *sidecar* | **Limitación confirmada** | Python `3.12.16` enlaza OpenSSL `3.0.22` y falla con `SSLError: [SSL: EE_KEY_TOO_SMALL]`. Confirma el uso de *sidecars* nginx para mTLS. |
| **CMS ML-DSA-65 (RFC 9882)** | `openssl cms -sign -md sha512` y `-verify`, control de manipulación | **OK** | Sobre DER `9.440 B` (vs `1.635 B` RSA-2048); manipulación de 1 byte rechazada. |
| **JWS ML-DSA-65 (RFC 9964)** | Firma y verificación JWS (`alg=ML-DSA-65`, JWK `kty=AKP`) con `cryptography 51.0.1` | **OK** | Firma `3.309 B` vs `256 B` RSA-2048 (`12,93×`) y `70 B` ECDSA P-256 DER; clave pública `1.952 B`; JWS compacto `4.685 B`; alteración rechazada. |
| **KMS (cifrado en sobre)** | ML-KEM-768 y ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM en `cryptography 51.0.1` | **OK** | ML-KEM-768: clave pública `1.184 B` vs `32 B` X25519 (`37×`), texto cifrado `1.088 B`. ML-KEM-1024: `1.568 B` / `1.568 B`. Recuperación íntegra de DEK y datos. |
| **OE5 · ML-KEM-1024 en TLS** | nginx `1.30.8` con `SecP384r1MLKEM1024` y `MLKEM1024` | **OK** | Ambos grupos negociados en TLS 1.3 con HTTP 200 y `Verify return code: 0 (ok)`. |
| **OE5 · SLH-DSA-SHA2-128f** | PKI X.509, CMS (RFC 9814, `-md sha256`), hoja TLS 1.3 y CA raíz + hojas ML-DSA-65 | **Parcial (esperado)** | X.509 OK (`17.442 B` DER) y CMS OK (`34.974 B` DER). Hoja TLS 1.3 no soportada en OpenSSL `3.6.5` (`unknown certificate type`). mTLS con CA raíz SLH-DSA y hojas ML-DSA-65: **OK** (`19.366 B` DER). |
| **OE5 · HQC experimental** | nginx `1.30.8` con `oqs-provider 0.12.0` (`OPENSSL_CONF=openssl-oqs.cnf`) | **OK** | Negociados `x25519_hqc1` y `hqc1` en TLS 1.3 con HTTP 200. |

## Demostración docente de Shor en PennyLane (`0.45.1`, `default.qubit`)

Evidencia separada de las mediciones bancarias en [shor-pennylane.json](shor-pennylane.json):

| Caso | Cúbits (est. + obj.) | Fase / fracción medida | Periodo `r` | Factores | Recuperación RSA reducida |
|---|---|---|---|---|---|
| `N = 15`, `a = 7` | `6 + 4 = 10` | `0,25` (`1/4`), `0,75` (`3/4`) | `4` | `3 × 5` | `φ(15) = 8`, `e = 3 → d = 3`, `m = 2 → c = 8 → m' = 2` |
| `N = 21`, `a = 2` | `8 + 5 = 13` | `0,167969` (`1/6`), `0,832031` (`5/6`) | `6` | `3 × 7` | `φ(21) = 12`, `e = 5 → d = 5`, `m = 2 → c = 11 → m' = 2` |
