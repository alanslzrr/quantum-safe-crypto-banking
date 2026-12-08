# Evidencia · Oleada 1 · Establecimiento de claves híbrido `X25519MLKEM768` en TLS 1.3 (OE3)

| Dato | Registro |
|---|---|
| **Pregunta** | Introducir `X25519MLKEM768` en el establecimiento de claves de TLS 1.3 (pasarelas externas y malla mTLS interna) manteniendo continuidad del cliente heredado, **cero transacciones fallidas** bajo carga controlada durante canario, extensión y vuelta atrás, y acreditando el grupo seleccionado por el servidor a nivel de cable ([ficha de Oleada 1](../../fases/03-tls-hibrido.md)). |
| **Procedencia** | 4 de diciembre de 2026, `17:59:28–18:00:34 UTC` (`18:59–19:00 CET`) · rama `oleada-1-tls-hibrido` sobre `cd453ea` · [Issue #5](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/5). Imágenes: `qbank-referencia:0.1` (`OpenSSL 3.6.5`, `nginx 1.30.8`), `qbank-servicio:0.1`, `qbank-cbom:0.1` (`pqaudit 0.4.0`), `apache/fineract:1.12.1`. |
| **Condiciones** | Pila QBank completa (9 contenedores) sometida a carga continua con **3 *workers* modernos** (`X25519MLKEM768:X25519`, *handshake* nuevo en cada petición) y **1 *worker* heredado** (`X25519`), ejecutando recargas en caliente sin reinicio (`nginx -s reload`) en patrón **expandir → conmutar → contraer** ([aplicar_tls_vivo.sh](../../../herramientas/aplicar_tls_vivo.sh)). |
| **Reproducción** | 1) Transición bajo carga + capturas `ServerHello`: `./herramientas/ejecutar_oleada1.sh` -> [continuidad-oleada1.json](continuidad-oleada1.json), [negociacion-antes.json](negociacion-antes.json), [negociacion-canario.json](negociacion-canario.json), [negociacion-rollback.json](negociacion-rollback.json), [negociacion-despues.json](negociacion-despues.json). 2) Pruebas funcionales + cliente heredado real (`OpenSSL 3.0.22`): `pruebas/test_flujos_linea_base.py` -> [flujos-despues.json](flujos-despues.json). 3) Auditoría externa: `pqaudit --full-scan --compliance nist` -> [pqaudit-despues.json](pqaudit-despues.json). 4) Microbenchmark de *handshakes* (`2 × 1.000`): `herramientas/medir_tls_handshakes.py` -> [handshakes-oleada1.json](handshakes-oleada1.json). |
| **Observación** | **`1.825` operaciones intentadas, `1.825` completadas, `0` fallidas (`0,000 %` error)** a lo largo de las 6 etapas (línea base, canario en `pasarela-a`, extensión dual, mTLS interno estricto, vuelta atrás en caliente y despliegue final). Liquidación CMS final de **`426` órdenes interbancarias** (`entidad-a: -68,00 EUR`, `entidad-b: +68,00 EUR`) con **discrepancia contable exacta de `0,00 EUR`** en las 11 cuentas de Fineract. Los 5 flujos y `cliente_heredado.py` superan **6/6 (`OK`)**. `pqaudit` sube de **`30/100` a `80/100`** (`key_exchange: 0/50 → 50/50`). |
| **Decisión** | **Criterio cumplido (OE3 · Oleada 1).** Fijamos `TLS_EXTERNAL_GROUPS=X25519MLKEM768:X25519` y `TLS_INTERNAL_GROUPS=X25519MLKEM768` como política vigente en `compose.yaml` y avanzamos a la [Oleada 2 · PKI interna ML-DSA](../../fases/04-pki-interna.md). |

## Continuidad operativa por ventana de transición

Cada petición abrió una conexión TLS 1.3 nueva (`Connection: close`, sin *tickets* ni reanudación de sesión) y registró la cabecera `X-TLS-Curve` emitida por el servidor nginx:

| Etapa de la ventana | Intentadas | Fallidas | Moderno (`pasarela-a`) | Moderno (`pasarela-b`) | Heredado (`pasarela-a`) | p50 / p95 moderno (ms) |
|---|---:|---:|---|---|---|---:|
| `01_linea_base` (clásica) | 247 | **0** | `X25519: 126` | `X25519: 69` | `X25519: 52` | 79,93 / 219,46 |
| `02_canario_a` (solo `pasarela-a` híbrida) | 302 | **0** | `X25519: 9 → X25519MLKEM768: 145` | `X25519: 79` (aislada) | `X25519: 69` | 88,68 / 223,35 |
| `03_extension_dual` (extensión a `pasarela-b` y malla) | 250 | **0** | `X25519MLKEM768: 133` | `X25519: 3 → X25519MLKEM768: 61` | `X25519: 53` | 80,33 / 208,90 |
| `04_interno_estricto` (mTLS interno solo híbrido) | 300 | **0** | `X25519MLKEM768: 157` | `X25519MLKEM768: 78` | `X25519: 65` | 86,44 / 209,25 |
| `05_vuelta_atras` (reversión completa a `X25519`) | 361 | **0** | `X25519MLKEM768: 25 → X25519: 158` | `X25519MLKEM768: 10 → X25519: 88` | `X25519: 80` | 92,07 / 247,75 |
| `06_despliegue_final` (reaplicación validada) | 365 | **0** | `X25519: 22 → X25519MLKEM768: 177` | `X25519: 11 → X25519MLKEM768: 79` | `X25519: 76` | 99,92 / 213,33 |
| **Total ventana continua** | **1.825** | **0** | **100 % completadas** | **100 % completadas** | **395 ops clásicas OK** | **Discrepancia: `0,00 EUR`** |

## Acreditación a nivel de cable (`ServerHello` `key_share`)

Inspeccionamos el mensaje `ServerHello` real (extensión `0x0033` *key_share*) devuelto por cada servidor ([verificar_negociacion_tls.py](../../../herramientas/verificar_negociacion_tls.py)), acreditando el grupo seleccionado por el servidor y no solo el anunciado por el cliente:

| Extremo y cliente | Estado | Grupo `ServerHello` (`id`) | `key_exchange` (B) | `ServerHello` (B) | `HRR` | `X-TLS-Curve` |
|---|---|---|---:|---:|---:|---|
| `pasarela-a:8443` · cliente moderno | Antes (`01`) | `X25519` (`0x001d`) | 32 | 122 | 1 | `X25519` |
| `pasarela-a:8443` · cliente moderno | Canario (`02`) y Final (`06`) | **`X25519MLKEM768` (`0x11ec`)** | **1.120** | **1.210** | **0** | **`X25519MLKEM768`** |
| `pasarela-b:8443` · cliente moderno | Canario (`02`, control) | `X25519` (`0x001d`) | 32 | 122 | 1 | `X25519` |
| `pasarela-b:8443` · cliente moderno | Final (`06`) | **`X25519MLKEM768` (`0x11ec`)** | **1.120** | **1.210** | **0** | **`X25519MLKEM768`** |
| `pasarela-a/b:8443` · cliente heredado (`X25519`) | Todas las etapas | **`X25519` (`0x001d`)** | **32** | **122** | **0** | **`X25519`** |
| `pasarela-a/b:8443` · cliente moderno | Vuelta atrás (`05`) | `X25519` (`0x001d`) | 32 | 122 | 1 | `X25519` |
| 5 *sidecars* mTLS (`:9443`) · interno híbrido | Final (`06`) | **`X25519MLKEM768` (`0x11ec`)** | **1.120** | **1.210** | **0** | — (mTLS verificado) |
| `pagos-a:9443` · cliente interno solo `X25519` | Control negativo (`06`) | **Rechazado (`handshake_ok: false`)** | — | — | 0 | Confirma política interna estricta |

La eliminación del `HelloRetryRequest` (`HRR: 1 → 0`) al pasar a `X25519MLKEM768` demuestra que el servidor acepta el *key_share* híbrido en el primer viaje (*1-RTT*), pasando el `ServerHello` de `122 B` (`32 B` X25519) a `1.210 B` (`1.120 B` = `1.088 B` texto cifrado ML-KEM-768 + `32 B` clave pública X25519).

## Progresión `pqaudit 0.4.0` (NIST IR 8547) e impacto en *handshakes*

| Indicador (`pasarela-a:8443` y `pasarela-b:8443`) | Línea base clásica | Tras Oleada 1 | Variación / lectura |
|---|---:|---:|---|
| Puntuación total `pqaudit` (NIST IR 8547) | `30 / 100` | **`80 / 100`** | **`+50` puntos** |
| Intercambio de claves (`key_exchange`) | `0 / 50` | **`50 / 50`** | Migrado a `X25519MLKEM768` |
| Versión TLS (`tls_version`) y cifrado (`cipher_suite`) | `15/15` + `15/15` | `15/15` + `15/15` | Conservados (`TLS 1.3`, `AES-256-GCM`) |
| Cadena de certificados (`cert_chain`) | `0 / 15` | `0 / 15` | **Excepción CBOM `qbank-ext-tls-cert-rsa2048`** (cert externo RSA-2048 + cliente heredado) |
| Postura ante degradación (`downgrade_posture`) | `0 / 5` | `0 / 5` | **Excepción CBOM `qbank-legacy-client-tls-x25519`** (*fallback* `X25519` intencionado en borde; bloqueado en mTLS interno) |
| *Handshake* externo nuevo (`1.000` muestras, p50 / p95) | `0,612 / 0,796 ms` | **`0,694 / 0,871 ms`** | **`+0,082 ms` (`+13,4 %`)** · `1.372,6 hs/s`, `0` errores |
| *Handshake* mTLS interno nuevo (`1.000` muestras, p50 / p95) | `0,982 / 1,143 ms` | **`1,079 / 1,266 ms`** | **`+0,097 ms` (`+9,9 %`)** · `893,9 hs/s`, `0` errores |
