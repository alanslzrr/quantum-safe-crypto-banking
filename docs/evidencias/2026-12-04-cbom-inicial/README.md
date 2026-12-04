# Evidencia · Inventario criptográfico CBOM inicial y priorización (OE2)

| Dato | Registro |
|---|---|
| **Pregunta** | Generar un CBOM CycloneDX 1.6 automático de código, configuración y tráfico sobre la línea base clásica, medir su precisión y exhaustividad frente al inventario manual congelado (exigiendo 100 % en prioridad alta) y priorizar la migración con Europol (2026) y la desigualdad de Mosca ([ficha de inventario](../../fases/02-inventario.md)). |
| **Procedencia** | 4 de diciembre de 2026 (CET) · rama `inventario-cbom` sobre `e077533` · [Issue #4](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/4). Herramientas: `cyclonedx-python-lib 11.14.0` (esquema CycloneDX 1.6 estricto), `CBOMkit-theia` (`ghcr.io/cbomkit/cbomkit-theia:latest`), `pqaudit 0.4.0` (perfil NIST IR 8547), `OpenSSL 3.6.5`, `docker inspect` y análisis AST en Python `3.12.16`. |
| **Condiciones** | Banco clásico completo en ejecución (`compose.yaml`, `apache/fineract:1.12.1`, 9 contenedores). **Control metodológico:** el inventario manual de Nivel 1 ([inventario-manual.cdx.json](inventario-manual.cdx.json)) se congeló en el commit `2f12303` *antes* de lanzar cualquier escáner automático. |
| **Reproducción** | 1) Nivel 1: `herramientas/cbom_manual.py` -> [inventario-manual.cdx.json](inventario-manual.cdx.json). 2) Nivel 2: `cbomkit-theia` sobre volumen `/pki`, imagen `qbank-servicio:0.1` y `java.security` de Fineract; `pqaudit --full-scan --compliance nist` sobre `pasarela-a:8443` y `pasarela-b:8443`; `docker inspect` y sondas `openssl s_client` mTLS en los 7 *endpoints*. 3) Nivel 3 y cotejo: `herramientas/cbom_descubrimiento.py` -> [cbom-inicial.cdx.json](cbom-inicial.cdx.json) y [cotejo-oe2.json](cotejo-oe2.json). |
| **Observación** | Sobre 18 activos de referencia (8 de prioridad alta, 1 media, 5 baja/conservados, 4 excepciones): la unión automática detectó **17/18 (`94,44 %` exhaustividad global)** y **`8/8` (`100,0 %`) en prioridad alta**. Precisión bruta de la unión: **`73,91 %`** (`17 TP`, `6 FP`: 4 primitivas PQC dormantes en código por cripto-agilidad y 2 suites TLS no negociadas en `pqaudit`); correlacionada con el perfil activo: **`100,0 %`** (`17 TP`, `0 FP`, `1 FN`). El único `FN` es la criptografía interna de Fineract (excepción declarada en ADR 0001). `pqaudit` puntuó ambas pasarelas en **`30 / 100`** frente a NIST IR 8547. |
| **Decisión** | **Criterio cumplido (OE2).** Conservamos [cbom-inicial.cdx.json](cbom-inicial.cdx.json) como referencia de partida para contrastarlo con el CBOM final tras la Oleada 4 e iniciamos la [Oleada 1 · TLS híbrido](../../fases/03-tls-hibrido.md). |

## Precisión y exhaustividad por capa (OE2)

| Capa automática | TP | FP | FN | Precisión | Exhaustividad | Alcance y límites observados |
|---|---:|---:|---:|---:|---:|---|
| `CBOMkit-theia` solo (`/pki` + imágenes) | 4 | 0 | 14 | 100,0 % | 22,22 % | Detecta los 14 certificados RSA-2048 en `/pki` y `openssl.cnf`. No parsea certificados X.509 PQC (`unknown algorithm`), no inspecciona tráfico ni env vars, y en `apache/fineract:1.12.1` falla por un ciclo de enlace simbólico `jre/jre/...`; su plugin `javasecurity` exige `occurrences` de `sonar-cryptography`. |
| `pqaudit 0.4.0` solo (pasarelas externas) | 4 | 2 | 14 | 66,67 % | 22,22 % | Puntúa `pasarela-a/b` (`30/100` NIST IR 8547), detecta `X25519` clásico, cert `RSA-2048` y TLS 1.3; añade 2 *cipher suites* soportadas no negociadas (`FP = 2`) y no cubre mTLS interno ni aplicación. |
| Análisis AST de código Python solo | 7 | 4 | 11 | 63,64 % | 38,89 % | Detecta `pyca/cryptography`, `openssl cms` y `cliente_heredado`; reporta 4 primitivas PQC dormantes presentes por cripto-agilidad (`FP = 4`). |
| Configuración + tráfico en vivo (`docker inspect` + `s_client` + APIs) | 13 | 0 | 5 | 100,0 % | 72,22 % | Distingue configurado frente a negociado en los 7 *endpoints* TLS/mTLS y 4 APIs, y detecta el JDBC sin TLS de Fineract. |
| **Unión automática bruta** | **17** | **6** | **1** | **73,91 %** | **94,44 %** | Combina las 4 capas sin filtrar primitivas dormantes ni suites no negociadas. |
| **Unión correlacionada con perfil activo** | **17** | **0** | **1** | **100,0 %** | **94,44 %** | Filtra las primitivas inactivas y suites no negociadas frente al tráfico/perfil real. |
| **Activos de prioridad ALTA (meta OE2)** | **8** | — | **0** | — | **100,0 %** | **8 de 8 activos críticos detectados automáticamente.** |

## Priorización Europol (2026) y desigualdad de Mosca

Supuestos explícitos de Mosca (`X + Y > Z`): horizonte cuántico `Z = 10` años (referencia 2026–2035 alineada con NIST IR 8547 y hoja de ruta UE); tiempo de migración realista en un banco `Y = 2–3` años; vida útil de confidencialidad o retención probatoria `X = 10` años para tráfico bancario, PII en KMS y lotes CMS, `7` años para órdenes `pacs.008`, `5` años para la CA interna y `0` años para tokens de sesión de 1 hora.

| Activo (`bom-ref`) | Tipo | Servicios | Prioridad | Mosca (`X+Y>Z`) | Destino / Oleada | Detectado por |
|---|---|---|---|---|---|---|
| `qbank-ext-tls-x25519` | `algorithm` | `pasarela-a/b` | **Alta** | Sí (`10+2>10`) | **Oleada 1** (`X25519MLKEM768`) | `pqaudit`, `docker-config`, `tls-traffic` |
| `qbank-int-tls-x25519` | `algorithm` | Todos los *sidecars* | **Alta** | Sí (`10+2>10`) | **Oleada 1** (`X25519MLKEM768`) | `docker-config`, `tls-traffic` |
| `qbank-int-pki-rsa2048` | `algorithm` | `pki-init` + malla | **Alta** | No (`5+3≤10`, crítico por dependencia mTLS) | **Oleada 2** (`ML-DSA-65`) | `cbomkit-theia`, `docker-config`, `tls-traffic` |
| `qbank-int-pki-cert-rsa2048` | `certificate` | Malla interna | **Alta** | — | **Oleada 2** (`X.509 ML-DSA-65`) | `cbomkit-theia`, `tls-traffic` |
| `qbank-pacs008-es256` | `algorithm` | `pagos-a/b` | **Alta** | Límite (`7+3=10`) | **Oleada 3** (`ML-DSA-65`) | `codigo-ast`, `docker-config`, `api-runtime` |
| `qbank-cms-rsa2048` | `algorithm` | `compensacion`, `pagos` | **Alta** | Sí (`10+3>10`) | **Oleada 3** (`ML-DSA-65` RFC 9882) | `codigo-ast`, `docker-config`, `api-runtime` |
| `qbank-cms-cert-rsa2048` | `certificate` | `compensacion`, `pagos` | **Alta** | — | **Oleada 3** (`X.509 ML-DSA-65`) | `cbomkit-theia` |
| `qbank-kms-kek-rsa2048` | `algorithm` | `kms`, `pagos`, `compensacion` | **Alta** | Sí (`10+3>10`, máximo HNDL) | **Oleada 4** (`ML-KEM-768`) | `codigo-ast`, `docker-config`, `api-runtime` |
| `qbank-jws-es256` | `algorithm` | `identidad`, `pagos` | **Media** | No (`0+2≤10`, sesión 1 h) | **Oleada 3** (`ML-DSA-65` RFC 9964) | `codigo-ast`, `docker-config`, `api-runtime` |
| `qbank-ext-tls-protocol` | `protocol` | `pasarela-a/b` | Baja | — | Conservado (TLS 1.3) | `pqaudit`, `tls-traffic` |
| `qbank-int-mtls-protocol` | `protocol` | Malla interna | Baja | — | Conservado (TLS 1.3 mTLS) | `tls-traffic` |
| `qbank-tls-aead-aes256gcm` | `algorithm` | Pasarelas y *sidecars* | Baja | — | Conservado (Grover-seguro) | `pqaudit`, `tls-traffic` |
| `qbank-kms-dek-aes256gcm` | `algorithm` | `kms` | Baja | — | Conservado (Grover-seguro) | `codigo-ast` |
| `qbank-kms-hash-sha256` | `algorithm` | Servicios propios | Baja | — | Conservado | `codigo-ast` |
| `qbank-ext-tls-cert-rsa2048` | `certificate` | `pasarela-a/b` | **Excepción** | — | Fuera de alcance + cliente heredado | `cbomkit-theia`, `pqaudit`, `tls-traffic` |
| `qbank-legacy-client-tls-x25519` | `algorithm` | `cliente-heredado` | **Excepción** | — | Continuidad cliente clásico (OE3) | `codigo-ast` |
| `qbank-fineract-internal-crypto` | `related-crypto-material` | `fineract` | **Excepción** | — | Núcleo oficial sin modificar (ADR 0001) | *FN (no detectado sin análisis Java)* |
| `qbank-fineract-db-connection` | `protocol` | `fineract`, `postgres` | **Excepción** | — | Frontera de confianza `core_net` (ADR 0001) | `docker-config` |
