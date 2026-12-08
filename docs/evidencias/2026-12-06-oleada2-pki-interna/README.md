# Evidencia · Oleada 2 · PKI interna `ML-DSA-65` en mTLS y medición OE4 del modo híbrido

| Dato | Registro |
|---|---|
| **Pregunta** | Migrar la PKI interna y la autenticación mutua mTLS de los 7 nodos internos de `RSA-2048` a `ML-DSA-65` sin interrupción bajo carga (canario, extensión, retirada de la CA clásica y vuelta atrás), acreditar la cadena de confianza en ambos sentidos junto con controles negativos, preservar el certificado clásico en las pasarelas externas y medir el **modo híbrido** (tras Oleadas 1+2) con la misma carga OE4 de la línea base ([ficha de Oleada 2](../../fases/04-pki-interna.md)). |
| **Procedencia** | 6 de diciembre de 2026, `11:12:05–11:19:43 UTC` (`12:12–12:19 CET`) · rama `oleada-2-pki-interna` sobre `bdead27` · [Issue #6](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/6). Imágenes: `qbank-referencia:0.1` (`OpenSSL 3.6.5`, `nginx 1.30.8`), `qbank-servicio:0.1` (`Python 3.12.16`, `pyca/cryptography 51.0.1`), `apache/fineract:1.12.1`, `postgres:16-alpine`. |
| **Condiciones** | Pila QBank completa (9 contenedores) partiendo del estado de Oleada 1 (`X25519MLKEM768`). Rotación en caliente (`nginx -s reload`) con almacén de confianza dual (`CA RSA-2048 + CA ML-DSA-65`) durante toda la transición y retirada de la CA RSA solo al final (**expandir → conmutar → contraer**). Carga continua con 3 *workers* modernos (`X25519MLKEM768`) + 1 *worker* heredado (`X25519`) y seguimiento exacto de peticiones `in_flight` en cada recarga. |
| **Reproducción** | 1) Rotación PKI bajo carga + trazas `in_flight` + sondas `openssl x509`/`s_client`: `./herramientas/ejecutar_oleada2.sh` -> [continuidad-oleada2.json](continuidad-oleada2.json), [pki-antes.json](pki-antes.json), [pki-canario.json](pki-canario.json), [pki-rollback.json](pki-rollback.json), [pki-despues.json](pki-despues.json). 2) Los 5 flujos + cliente heredado real (`OpenSSL 3.0.22`): `pruebas/test_flujos_linea_base.py` -> [flujos-despues.json](flujos-despues.json). 3) Medición OE4 del modo híbrido (`5 × 1.000` ops, `--client-groups X25519MLKEM768`, `30` CMS, `2 × 1.000` *handshakes*): `herramientas/medir_linea_base.py --mode hibrido` -> [medicion-hibrida.json](medicion-hibrida.json). |
| **Observación** | **Continuidad OE3:** **`2.119 / 2.119` operaciones completadas (`0` fallidas, `0,000 %` error)** en las 7 etapas; **`62/63` recargas `nginx -s reload` ocurrieron con tráfico activo simultáneo (`in_flight` hasta `4/4` *workers*, `0` fallos)**; `499` órdenes liquidadas en CMS con **discrepancia contable de `0,00 EUR`**. **Autenticación mutua:** `8/8` sondas bidireccionales `OK` (`mldsa65` + `X25519MLKEM768`), **ambos controles negativos rechazados** (`rogue CA` y certificado `RSA-2048` retirado), `6/6` flujos + cliente heredado `OK`. **Coste OE4 híbrido:** el certificado hoja pasa de `938 B` a `5.668 B` DER (`6,04×`), el *handshake* mTLS de `6.135 B` a `26.433 B` sin *tickets* (`4,31×`; `38.323 B` con *NewSessionTicket*), el *handshake* mTLS nuevo de `0,982 ms` a **`1,615 ms` (`+64,5 %`)**, mientras que la carga bancaria completa (`5 × 1.000` ops, `0` errores) pasa de `19,37` a **`18,48 TPS` (`-4,6 %`)** y `p50` de `102,26` a **`108,19 ms` (`+5,8 %`)**. |
| **Decisión** | **Criterios cumplidos (OE3 · Oleada 2 y medición OE4 híbrida).** Fijamos `INTERNAL_PKI_PROFILE=ML-DSA-65` como política vigente en `compose.yaml` y avanzamos a la [Oleada 3 · Firmas de negocio y tokens](../../fases/05-firmas.md). |

> **Nota sobre `pqaudit`:** `pqaudit 0.4.0` audita únicamente las pasarelas externas (`pasarela-a/b:8443`), cuyo certificado hoja sigue siendo `RSA-2048` por diseño (`qbank-ext-tls-cert-rsa2048`, continuidad del cliente heredado). Comprobamos como control de regresión que mantiene exactamente `80 / 100` en ambas pasarelas; la acreditación de la Oleada 2 procede de `openssl x509`, `openssl verify` y los mensajes TLS 1.3 de `openssl s_client -msg` sobre la malla interna.

## Continuidad operativa y tráfico simultáneo en recargas (`in_flight`)

| Etapa de la ventana | Intentadas | Fallidas | Moderno (`X25519MLKEM768`) | Heredado (`X25519`) | Recargas aplicadas |
|---|---:|---:|---:|---:|---|
| `01_linea_base_oleada1` (PKI interna `RSA-2048`) | 188 | **0** | 146 | 42 | — |
| `02_expandir_confianza` (`trust-bundle` dual RSA + ML-DSA) | 224 | **0** | 174 | 50 | 7 recargas (`trust:dual`) |
| `03_canario_a` (`pagos-a` y `pasarela-a` en `ML-DSA-65`) | 257 | **0** | 200 | 57 | 2 recargas (`cert:mldsa`) |
| `04_extension_mldsa` (resto de nodos a `ML-DSA-65`) | 215 | **0** | 170 | 45 | 5 recargas (`cert:mldsa`) |
| `05_contraer_mldsa` (retirar CA RSA; solo CA `ML-DSA-65`) | 291 | **0** | 228 | 63 | 7 recargas (`trust:mldsa`) |
| `06_vuelta_atras` (dual → hojas `RSA-2048` → solo CA RSA) | 486 | **0** | 382 | 104 | 21 recargas |
| `07_despliegue_final` (dual → hojas `ML-DSA-65` → solo CA ML-DSA) | 458 | **0** | 366 | 92 | 21 recargas |
| **Total ventana continua** | **2.119** | **0** | **1.666** | **453** | **63 recargas (`62/63` con tráfico `in_flight`, máx. `4/4` *workers*, `0` fallos)** |

Muestra de marcas de recarga en [continuidad-oleada2.json](continuidad-oleada2.json) acreditando peticiones activas en el instante exacto de cada cambio:

| Instante UTC | Evento de recarga | `in_flight` total (mod / her) | Ops en ventana `±0,5 s` | Fallos en ventana |
|---|---|---:|---:|---:|
| `11:12:12.736Z` | `trust:dual:reload:kms` | **4** (`3 / 1`) | 25 | **0** |
| `11:12:13.884Z` | `trust:dual:reload:pagos-a` | **4** (`3 / 1`) | 25 | **0** |
| `11:12:40.754Z` | `trust:mldsa:reload:kms` | **4** (`3 / 1`) | 26 | **0** |
| `11:12:41.772Z` | `trust:mldsa:reload:pagos-a` | **3** (`3 / 0`) | 31 | **0** |
| `11:13:17.731Z` | `trust:mldsa:reload:pagos-b` | **4** (`3 / 1`) | 26 | **0** |
| `11:13:18.057Z` | `trust:mldsa:reload:pasarela-a` | **3** (`3 / 0`) | 28 | **0** |

## Cadena de confianza, tamaños de certificado y bytes del *handshake* mTLS

Inspección directa de los certificados (`openssl x509`) y de cada mensaje TLS 1.3 en cable (`openssl s_client -msg`, tramo `pasarela-a → pagos-a:9443` con `X25519MLKEM768`, [pki-antes.json](pki-antes.json) y [pki-despues.json](pki-despues.json)):

| Artefacto / mensaje TLS 1.3 (mTLS interno) | Antes (`RSA-2048`) | Después (`ML-DSA-65`) | Factor |
|---|---:|---:|---:|
| Certificado CA interna (DER) | `847 B` | **`5.578 B`** | `6,59×` |
| Certificado hoja `pagos-a` (DER) | `938 B` | **`5.668 B`** | `6,04×` |
| Certificado externo `pasarela-a` (DER, excepción clásica) | `936 B` | `936 B` | `1,00×` (sin cambio) |
| `ClientHello` (`X25519MLKEM768`) | `1.404 B` | `1.404 B` | `1,00×` |
| `ServerHello` (`X25519MLKEM768`, `0x11ec`) | `1.210 B` | `1.210 B` | `1,00×` |
| `Server Certificate` + `CertificateVerify` | `951 + 264 B` | **`5.681 + 3.317 B`** | `7,41×` |
| `Client Certificate` + `CertificateVerify` | `1.812 + 264 B` | **`11.273 + 3.317 B`** | `7,03×` |
| **Total *handshake* mTLS (sin *tickets*)** | **`6.135 B`** | **`26.433 B`** | **`4,31×`** (`+20.298 B`) |
| `server_NewSessionTicket` (2 *tickets* nginx con cert cliente) | `2.418 B` | **`11.890 B`** | `4,92×` |
| **Total mensajes *Handshake* en cable (con *tickets*)** | **`8.553 B`** | **`38.323 B`** | **`4,48×`** (`+29.770 B`) |

**Controles bidireccionales y negativos (fuera del tráfico de negocio, [pki-despues.json](pki-despues.json)):**
- **8/8 sondas mTLS bidireccionales `OK`:** `pasarela-a → {identidad, pagos-a, pagos-b, compensacion, kms}`, `pagos-b → pagos-a`, `pagos-a → pagos-b` y `pagos-a → kms`; todas negocian `X25519MLKEM768` (`0x11ec`, `HRR = 0`), `Peer signature type: mldsa65` y `Verify return code: 0 (ok)`.
- **Canario mixto ([pki-canario.json](pki-canario.json)):** bajo `trust-dual.crt`, `pasarela-a [ML-DSA-65]` autenticó simultáneamente con `pagos-a [ML-DSA-65]` (`mldsa65`, `OK`) y con `identidad [RSA-2048]` (`rsa_pss_rsae_sha256`, `OK`).
- **Control negativo 1 (identidad no confiable `QBank-Rogue-Untrusted-CA`):** **rechazado** (`HTTP 400 Bad Request`, `handshake_and_mtls_ok: false`).
- **Control negativo 2 (certificado `RSA-2048` retirado tras contraer a `trust-mldsa.crt`):** **rechazado** (`HTTP 400 Bad Request`, `handshake_and_mtls_ok: false`).
- **Flujos funcionales y cliente heredado ([flujos-despues.json](flujos-despues.json)):** **6/6 `OK`** (incluyendo `cliente_heredado.py` con OpenSSL `3.0.22`).

## Medición OE4 · Modo híbrido (tras Oleadas 1 y 2) frente a línea base clásica

Mismas condiciones exactas que [medicion-clasica.json](../2026-12-04-linea-base/medicion-clasica.json): `5 × 1.000` operaciones (`100` de calentamiento descartadas por ejecución), `4` *workers*, semilla `20261204`, `30` lotes CMS de `10` órdenes y `2 × 1.000` *handshakes* nuevos sin reanudación (`--client-groups X25519MLKEM768` verificado en `tls_curve_client_observed: X25519MLKEM768`, [medicion-hibrida.json](medicion-hibrida.json)):

| Métrica OE4 | Línea base clásica | Modo híbrido (Oleadas 1+2) | Diferencia |
|---|---:|---:|---:|
| Errores totales (`5.000` ops + `30` CMS + `2.000` hs) | `0` | **`0`** | `0` |
| **Transferencias/s (TPS · media ± DE muestral, `n = 5`)** | `19,48 ± 0,41` | **`18,18 ± 0,64`** | **`−6,6 %`** (mediana `19,37` → `18,48`, `−4,6 %`) |
| **Operaciones/s (media ± DE muestral, `n = 5`)** | `32,46 ± 0,69` | **`30,31 ± 1,07`** | **`−6,6 %`** (mediana `32,29` → `30,80`, `−4,6 %`) |
| **Latencia global acumulada (`5.000` ops · p50 / p95)** | `102,26 / 256,83 ms` | **`108,19 / 275,72 ms`** | **`+5,8 %` / `+7,4 %`** |
| `consulta_saldo` (`2.000` ops · p50 / p95) | `76,70 / 116,19 ms` | `83,35 / 121,61 ms` | `+8,7 %` / `+4,7 %` |
| `transferencia_interna` (`1.500` ops · p50 / p95) | `100,59 / 141,77 ms` | `106,71 / 153,81 ms` | `+6,1 %` / `+8,5 %` |
| `transferencia_interbancaria` (`1.500` ops · p50 / p95) | `190,27 / 298,63 ms` | `201,84 / 322,87 ms` | `+6,1 %` / `+8,1 %` |
| Cierre de lote CMS (`30 × 10` órdenes · p50 / p95, aún RSA) | `593,81 / 1.038,53 ms` | `637,45 / 1.144,10 ms` | `+7,3 %` / `+10,2 %` |
| *Handshake* TLS externo nuevo (`1.000` · p50 / p95 · hs/s) | `0,612 / 0,796 ms` · `1.542,8` | `0,663 / 0,755 ms` · `1.466,4` | `+8,3 %` p50 (`X25519` vs `X25519MLKEM768`) |
| ***Handshake* mTLS interno nuevo (`1.000` · p50 / p95 · hs/s)** | `0,982 / 1,143 ms` · `991,2` | **`1,615 / 2,732 ms` · `569,7`** | **`+64,5 %` p50 / `+139,0 %` p95 (`-42,5 %` hs/s)** |

En el tramo mTLS aislado, añadir autenticación mutua `ML-DSA-65` sobre `X25519MLKEM768` multiplica los bytes del *handshake* por **`4,31×`** (sin *tickets*) y eleva su mediana un **`+64,5 %`** (`0,982 → 1,615 ms`); sin embargo, al integrarlo en la operación bancaria completa dominada por Fineract y PostgreSQL, el impacto en la mediana global se limita a **`+5,93 ms` (`+5,8 %`)** y **`-4,6 %` en TPS**, confirmando la viabilidad operativa del modo híbrido.
