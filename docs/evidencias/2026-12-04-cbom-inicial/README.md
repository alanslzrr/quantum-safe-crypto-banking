# Evidencia · Inventario criptográfico CBOM inicial y priorización (OE2)

| Dato | Registro |
|---|---|
| **Pregunta** | Generar un CBOM CycloneDX 1.6 automático de código, configuración y tráfico sobre la línea base clásica, medir su precisión y exhaustividad frente al inventario manual congelado (exigiendo 100 % en prioridad alta) y priorizar la migración con Europol (2026) y la desigualdad de Mosca ([ficha de inventario](../../fases/02-inventario.md)). |
| **Procedencia** | 4 de diciembre de 2026 (CET) · rama `inventario-cbom` sobre `246b8e9` · [Issue #4](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/4). Herramientas: `cyclonedx-python-lib 11.14.0` (esquema CycloneDX 1.6 estricto), `CBOMkit-theia v1.1.2` (`ghcr.io/cbomkit/cbomkit-theia:latest`), `pqaudit 0.4.0` (perfil NIST IR 8547), `OpenSSL 3.6.5`, `docker inspect` y análisis AST en Python `3.12.16`. |
| **Condiciones** | Banco clásico completo en ejecución (`compose.yaml`, `apache/fineract:1.12.1`, 9 contenedores). **Control metodológico:** el inventario manual de Nivel 1 ([inventario-manual.cdx.json](inventario-manual.cdx.json), 18 activos) se congeló en el commit `ba694c4` *antes* de ejecutar ningún escáner automático. |
| **Reproducción** | 1) Nivel 1: `herramientas/cbom_manual.py` -> [inventario-manual.cdx.json](inventario-manual.cdx.json). 2) Nivel 2: `cbomkit-theia` sobre volumen `/pki`, imagen `qbank-servicio:0.1` y `java.security` de Fineract; `pqaudit --full-scan --compliance nist` sobre `pasarela-a:8443` y `pasarela-b:8443`; `docker inspect` y sondas `openssl s_client` mTLS en los 7 *endpoints*. 3) Nivel 3 y cotejo: `herramientas/cbom_descubrimiento.py` -> [cbom-inicial.cdx.json](cbom-inicial.cdx.json) (22 componentes: 18 activos + 4 latentes) y [cotejo-oe2.json](cotejo-oe2.json). |
| **Observación** | Sobre 18 activos de referencia (8 de prioridad alta, 1 media, 5 baja/conservados, 4 excepciones): la unión automática detectó **17/18 (`94,44 %` exhaustividad global)** y **`8/8` (`100,0 %`) en prioridad alta**. **Métrica principal (precisión bruta estricta):** **`73,91 %`** (`17 TP`, `6 FP`, `1 FN`); **separando los 4 activos PQC latentes como categoría propia:** **`89,47 %`** (`17 TP`, `2 FP` por suites TLS no negociadas en `pqaudit`, `1 FN`, más `4` latentes). Las herramientas de terceros solas (`theia ∪ pqaudit`) alcanzan solo **`38,89 %`** global y **`50,0 %`** en prioridad alta (`4/8`). El único `FN` es la criptografía interna de Fineract (excepción ADR 0001). `pqaudit` puntuó ambas pasarelas en **`30 / 100`** frente a NIST IR 8547. |
| **Decisión** | **Criterio cumplido (OE2).** Conservamos [cbom-inicial.cdx.json](cbom-inicial.cdx.json) como referencia de partida para contrastarlo con el CBOM final tras la Oleada 4 e iniciamos la [Oleada 1 · TLS híbrido](../../fases/03-tls-hibrido.md). |

## Precisión y exhaustividad: herramientas de terceros frente a scripts propios (OE2)

Para evitar cualquier circularidad con el conocimiento previo de la configuración, **reportamos la precisión bruta (`73,91 %` estricta y `89,47 %` separando activos latentes) como métrica principal**. La cifra de `100,0 %` tras aplicar una regla de filtrado en tiempo de ejecución aparece únicamente como indicador operativo secundario, con la regla fijada explícitamente antes de aplicarla (*descartar suites TLS anunciadas pero no negociadas en tráfico real y reclasificar las primitivas PQC inactivas del código como «activos latentes»*).

| Capa automática | Grupo | TP | FP | FN | Precisión | Exhaustividad global | Prioridad alta (`x/8`) | Alcance y límites observados |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `CBOMkit-theia v1.1.2` | Terceros | 4 | 0 | 14 | 100,0 % | 22,22 % | 3/8 (`37,5 %`) | Detecta los 14 certs RSA-2048 en `/pki` y `openssl.cnf`. Falla con `unknown algorithm` ante certs X.509 PQC, no inspecciona tráfico ni env vars, y en `apache/fineract:1.12.1` aborta por un ciclo de enlace simbólico `jre/jre/...`; `javasecurity` exige `occurrences` de `sonar-cryptography`. |
| `pqaudit 0.4.0` | Terceros | 4 | 2 | 14 | 66,67 % | 22,22 % | 1/8 (`12,5 %`) | Puntúa `pasarela-a/b` (`30/100` NIST IR 8547), detecta `X25519`, cert `RSA-2048` y TLS 1.3; reporta 2 *cipher suites* anunciadas pero no negociadas (`FP = 2`) y no cubre mTLS interno ni capa de aplicación. |
| **Unión herramientas de terceros (`theia ∪ pqaudit`)** | **Terceros** | **7** | **2** | **11** | **77,78 %** | **38,89 %** | **4/8 (`50,0 %`)** | **Las herramientas listas para usar cubren menos de la mitad del inventario y solo la mitad de los activos críticos.** |
| Análisis AST de código Python | Scripts propios | 7 | 4* | 11 | 63,64 % | 38,89 % | 3/8 (`37,5 %`) | Detecta `pyca/cryptography`, `openssl cms` y `cliente_heredado`; encuentra `4` primitivas PQC dormantes (`ML-DSA-65`, `SLH-DSA`, `ML-KEM-768`, `ML-KEM-1024`) presentes por cripto-agilidad. |
| Configuración + tráfico (`docker inspect` + `s_client` + APIs) | Scripts propios | 13 | 0 | 5 | 100,0 % | 72,22 % | 7/8 (`87,5 %`) | Distingue lo configurado frente a lo negociado en los 7 *endpoints* TLS/mTLS y 4 APIs, y detecta el JDBC sin cifrado TLS de Fineract. |
| **Unión scripts propios** | **Scripts propios** | **16** | **4*** | **2** | **80,00 %** | **88,89 %** | **7/8 (`87,5 %`)** | Solo omite `qbank-cms-cert-rsa2048` (detectado por `theia`) y la criptografía interna de Fineract (`FN`). |
| **Unión completa — métrica principal (bruta estricta)** | **Combinada** | **17** | **6** | **1** | **73,91 %** | **94,44 %** | **8/8 (`100,0 %`)** | Cuenta como `FP` tanto los 4 activos PQC latentes del código como las 2 suites no negociadas de `pqaudit`. |
| **Unión completa — métrica principal (separando 4 latentes)** | **Combinada** | **17** | **2** | **1** | **89,47 %** | **94,44 %** | **8/8 (`100,0 %`)** | Trata los 4 activos PQC dormantes como categoría propia (**activos latentes**) y mantiene como `FP` las 2 suites no negociadas. |
| *Indicador secundario (regla prefijada de correlación)* | *Operativo* | *17* | *0* | *1* | *100,0 %* | *94,44 %* | *8/8 (`100,0 %`)* | *Métrica secundaria no exenta de conocimiento del perfil activo; sirve solo como vista operativa del despliegue clásico.* |

### Activos latentes y superficie de la cripto-agilidad

Los 4 hallazgos adicionales del AST (`ML-DSA-65`, `SLH-DSA`, `ML-KEM-768` y `ML-KEM-1024`) no son errores de detección: existen realmente en el código de `kms`, `identidad`, `pagos` y `compensacion` para permitir conmutar de algoritmo por configuración sin reescribir la lógica de negocio (OE5). Los incorporamos a [cbom-inicial.cdx.json](cbom-inicial.cdx.json) (22 componentes en total) con la propiedad `qbank:state = latente`. Este resultado ilustra una tensión real de la migración bancaria: **la cripto-agilidad amplía la superficie inventariable**, por lo que un CBOM estático necesita distinguir explícitamente entre activos *en ejecución* y activos *latentes* preparados en el binario.

## Priorización Europol (2026) y análisis de sensibilidad de Mosca

Aplicamos la desigualdad de Mosca **`X + Y > Z`** con la misma notación que la memoria:
- **`X`**: tiempo que los datos deben seguir protegidos (confidencialidad o validez probatoria, en años).
- **`Y`**: tiempo necesario para completar la migración en una entidad bancaria real (en años; `2` años en transporte/sesión y `3` años en PKI, pagos interbancarios, liquidación y KMS).
- **`Z`**: horizonte estimado hasta un ordenador cuántico criptográficamente relevante (CRQC, en años).

Evaluamos tres escenarios de `Z` para comprobar la sensibilidad de la prioridad frente a la incertidumbre del horizonte cuántico:
- **`Z = 5` años (acelerado, 2031):** recoge la presión de calendarios industriales y de transición temprana —Project Quantum Leap de Cloudflare (meta 2027), recomendación inmediata de la NSA (2026) y plazo de la UE para sistemas de alto riesgo (2030).
- **`Z = 10` años (escenario alineado con el calendario regulatorio de NIST IR 8547):** toma como referencia operativa los plazos regulatorios de NIST IR 8547 (desaprobación tras 2030 y exclusión tras 2035) —sin atribuir a NIST una predicción de llegada del CRQC— y la franja de 10 años recogida en la encuesta a expertos del *Quantum Threat Timeline Report* (Mosca y Piani, Global Risk Institute, 2024).
- **`Z = 15` años (conservador, 2041):** horizonte más amplio donde la mayoría de los expertos encuestados por el Global Risk Institute (2024) estima probable la aparición de un CRQC.

### Sensibilidad de los 7 algoritmos asimétricos en alcance

| Activo (`bom-ref`) | `X` (años) | `Y` (años) | `X + Y` | `Z = 5` (acelerado) | `Z = 10` (referencia) | `Z = 15` (conservador) | Lectura de prioridad |
|---|---:|---:|---:|---|---|---|---|
| `qbank-kms-kek-rsa2048` | 10 | 3 | 13 | **Urgente** (`13>5`) | **Urgente** (`13>10`) | No urgente (`13≤15`) | Máxima exposición HNDL (datos en reposo); pasa a Oleada 4 tras cerrar transporte y firmas. |
| `qbank-cms-rsa2048` | 10 | 3 | 13 | **Urgente** (`13>5`) | **Urgente** (`13>10`) | No urgente (`13≤15`) | Lotes de liquidación con retención probatoria larga; Oleada 3. |
| `qbank-ext-tls-x25519` | 10 | 2 | 12 | **Urgente** (`12>5`) | **Urgente** (`12>10`) | No urgente (`12≤15`) | Tráfico bancario externo capturable hoy (HNDL); **Oleada 1**. |
| `qbank-int-tls-x25519` | 10 | 2 | 12 | **Urgente** (`12>5`) | **Urgente** (`12>10`) | No urgente (`12≤15`) | Tráfico inter-servicio con PII y órdenes; **Oleada 1**. |
| `qbank-pacs008-es256` | 7 | 3 | 10 | **Urgente** (`10>5`) | **Límite** (`10=10`) | No urgente (`10≤15`) | Cambia de estado entre `Z=5` y `Z=10`; se mantiene en prioridad alta (Oleada 3). |
| `qbank-int-pki-rsa2048` | 5 | 3 | 8 | **Urgente** (`8>5`) | No urgente (`8≤10`) | No urgente (`8≤15`) | Sensible a `Z=5`; en `Z=10` sigue en prioridad alta por dependencia operativa mTLS (Oleada 2). |
| `qbank-jws-es256` | 0 | 2 | 2 | No urgente (`2≤5`) | No urgente (`2≤10`) | No urgente (`2≤15`) | Tokens efímeros (1 h): sin riesgo HNDL en ningún escenario; prioridad **Media** (Oleada 3). |

En `Z = 5` son urgentes **6 de 7** algoritmos (solo quedan fuera los tokens JWS de 1 hora); en `Z = 10` son estrictamente urgentes **4 de 7** más `pacs.008` en el límite exacto (`7 + 3 = 10`); en `Z = 15` ninguno supera el umbral con `X ≤ 10`, aunque KMS y CMS quedarían a solo 2 años de superarlo si la retención normativa se extendiera a 15 años. La ordenación en cuatro oleadas (ADR 0002) se mantiene estable bajo `Z = 5` y `Z = 10`.

### Inventario completo de los 18 activos de referencia y su asignación

| Activo (`bom-ref`) | Tipo | Servicios | Prioridad | Destino / Oleada | Detectado por |
|---|---|---|---|---|---|
| `qbank-ext-tls-x25519` | `algorithm` | `pasarela-a/b` | **Alta** | **Oleada 1** (`X25519MLKEM768`) | `pqaudit`, `docker-config`, `tls-traffic` |
| `qbank-int-tls-x25519` | `algorithm` | Todos los *sidecars* | **Alta** | **Oleada 1** (`X25519MLKEM768`) | `docker-config`, `tls-traffic` |
| `qbank-int-pki-rsa2048` | `algorithm` | `pki-init` + malla | **Alta** | **Oleada 2** (`ML-DSA-65`) | `cbomkit-theia`, `docker-config`, `tls-traffic` |
| `qbank-int-pki-cert-rsa2048` | `certificate` | Malla interna | **Alta** | **Oleada 2** (`X.509 ML-DSA-65`) | `cbomkit-theia`, `tls-traffic` |
| `qbank-pacs008-es256` | `algorithm` | `pagos-a/b` | **Alta** | **Oleada 3** (`ML-DSA-65`) | `codigo-ast`, `docker-config`, `api-runtime` |
| `qbank-cms-rsa2048` | `algorithm` | `compensacion`, `pagos` | **Alta** | **Oleada 3** (`ML-DSA-65` RFC 9882) | `codigo-ast`, `docker-config`, `api-runtime` |
| `qbank-cms-cert-rsa2048` | `certificate` | `compensacion`, `pagos` | **Alta** | **Oleada 3** (`X.509 ML-DSA-65`) | `cbomkit-theia` |
| `qbank-kms-kek-rsa2048` | `algorithm` | `kms`, `pagos`, `compensacion` | **Alta** | **Oleada 4** (`ML-KEM-768`) | `codigo-ast`, `docker-config`, `api-runtime` |
| `qbank-jws-es256` | `algorithm` | `identidad`, `pagos` | **Media** | **Oleada 3** (`ML-DSA-65` RFC 9964) | `codigo-ast`, `docker-config`, `api-runtime` |
| `qbank-ext-tls-protocol` | `protocol` | `pasarela-a/b` | Baja | Conservado (TLS 1.3) | `pqaudit`, `tls-traffic` |
| `qbank-int-mtls-protocol` | `protocol` | Malla interna | Baja | Conservado (TLS 1.3 mTLS) | `tls-traffic` |
| `qbank-tls-aead-aes256gcm` | `algorithm` | Pasarelas y *sidecars* | Baja | Conservado (Grover-seguro) | `pqaudit`, `tls-traffic` |
| `qbank-kms-dek-aes256gcm` | `algorithm` | `kms` | Baja | Conservado (Grover-seguro) | `codigo-ast` |
| `qbank-kms-hash-sha256` | `algorithm` | Servicios propios | Baja | Conservado | `codigo-ast` |
| `qbank-ext-tls-cert-rsa2048` | `certificate` | `pasarela-a/b` | **Excepción** | Fuera de alcance + cliente heredado | `cbomkit-theia`, `pqaudit`, `tls-traffic` |
| `qbank-legacy-client-tls-x25519` | `algorithm` | `cliente-heredado` | **Excepción** | Continuidad cliente clásico (OE3) | `codigo-ast` |
| `qbank-fineract-internal-crypto` | `related-crypto-material` | `fineract` | **Excepción** | Criptografía clásica interna sin modificar (ADR 0001) | *FN (no detectado sin análisis Java)* |
| `qbank-fineract-db-connection` | `protocol` | `fineract`, `postgres` | **Excepción** | **Sin cifrado TLS (JDBC en claro)**; protección basada solo en aislamiento de red `core_net` (ADR 0001) | `docker-config` |

## Previsión para el CBOM posterior (tras la Oleada 4)

El escaneo de `/pki` demostró una limitación relevante del ecosistema actual: `CBOMkit-theia v1.1.2` rechaza con `x.509 certificate has unknown algorithm` los certificados X.509 con ML-DSA y SLH-DSA. Por tanto, cuando las oleadas 2 y 3 sustituyan los certificados RSA-2048 internos y de CMS por ML-DSA-65, **la exhaustividad de `CBOMkit-theia` caerá de forma medible**. Para el CBOM final (tras la Oleada 4) aplicaremos tres medidas previstas desde ahora:

1. **Volver a ejecutar `CBOMkit-theia` y reportar esa caída como hallazgo empírico:** documenta que las herramientas de inventario de mercado aún van por detrás de los estándares X.509 poscuánticos.
2. **Complementar el inventario de certificados con un extractor basado en `OpenSSL 3.6.5` (`openssl x509 -text`):** acreditará los OID, algoritmos de firma y cadenas X.509 ML-DSA/SLH-DSA en el CBOM CycloneDX 1.6 final.
3. **Repetir `pqaudit 0.4.0` tras cada oleada:** registrará la progresión cuantitativa de las pasarelas desde la línea base (`30/100` NIST IR 8547, `key_exchange: 0/50`) hasta la configuración híbrida final.
