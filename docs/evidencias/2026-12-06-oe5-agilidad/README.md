# Evidencia · Fase 7 · Cripto-agilidad (OE5): sustitución de algoritmos por configuración

| Dato | Registro |
|---|---|
| **Pregunta** | Comprobar qué parámetros y familias criptográficas podemos sustituir en QBank sin modificar una sola línea de lógica de negocio (`servicios/`), midiendo el alcance operativo, la ventana de cambio, el algoritmo observado en el cable o en el objeto, la conservación de los flujos bancarios y la vuelta al estado de referencia ([ficha de cripto-agilidad](../../fases/07-agilidad.md)). |
| **Procedencia** | 6 de diciembre de 2026, `20:44:39–20:46:17 UTC` (`21:44–21:46 CET`) · rama `fase-7-cripto-agilidad` sobre `9c55673` · [Issue #9](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/9). Revisión congelada de `servicios/`: `9c5567363d100ee8421881f424e09057fb787905` (`git diff 9c55673 -- servicios/` = **`0` líneas modificadas**). |
| **Condiciones** | Pila QBank migrada tras las 4 oleadas (`X25519MLKEM768`, PKI mTLS `ML-DSA-65`, JWS/`pacs.008`/CMS `ML-DSA-65`, KMS `ML-KEM-768` con `rsa_kek_state = custody_disabled`). Tras cada ensayo recuperamos y verificamos el estado de referencia antes de iniciar el siguiente. |
| **Reproducción** | 1) Ensayos 1, 2, 3a y 3b sobre la pila viva: `python3 herramientas/ejecutar_oe5_agilidad.py` -> [ensayos-oe5-qbank.json](ensayos-oe5-qbank.json) y ficheros `flujos-oe5-*.json`. 2) Ensayo 4 (`HQC` experimental con `oqs-provider 0.12.0` en par *sidecar-to-sidecar* mTLS aislado): `python3 herramientas/ensayar_hqc_aislado.py` -> [ensayo-oe5-4-hqc-oqs.json](ensayo-oe5-4-hqc-oqs.json). |
| **Observación** | **`0` líneas modificadas en `servicios/`** en los 4 ensayos. **1 · TLS `ML-KEM-1024` (`SecP384r1MLKEM1024`):** aplicado en `0,305 s` (`7` recargas nginx), `key_share 0x11ed` (`1.665 B`, `HRR = 0`), `6/6` flujos + heredado `X25519` `OK`. **2 · KMS `ML-KEM-1024`:** aplicado en `0,071 s`, `kem_ct 1.088 → 1.568 B`, lectura cruzada y reenvoltura `768 → 1024` sin recifrar datos, `6/6` flujos `OK`. **3a · CMS `SLH-DSA-SHA2-128f` (RFC 9814):** aplicado en `0,074 s`, lote `35.606 B` DER verificado con OpenSSL (`SHA-256`), JWS intacto en `ML-DSA-65`, `6/6` flujos `OK` y lote histórico verificable tras revertir. **3b · PKI mTLS con CA raíz `SLH-DSA-SHA2-128f` + hojas `ML-DSA-65`:** emisión `0,334 s` + rotación dual (`21` recargas) en `1,710 s`, hoja DER `5.656 → 19.448 B` (`3,44×`), mTLS `65.895 B` (`p50 = 2,348 ms`), `6/6` flujos `OK`; documentado empíricamente el límite de OpenSSL `3.6.5` para hojas TLS 1.3 `SLH-DSA` (`unknown certificate type`). **4 · `HQC` experimental (`x25519_hqc1` / `hqc1` vía `oqs-provider 0.12.0`):** *sidecar-to-sidecar* mTLS `ML-DSA-65` `OK` (`HTTP 200`, `key_share 0xfe35` `4.465 B`, `p50 = 5,471 ms`, `3,16×` vs `X25519MLKEM768`), demostrando además que sin `OPENSSL_CONF` nginx rechaza el grupo (requiere reinicio rodante del *sidecar*). |
| **Decisión** | **Criterios de OE5 cumplidos.** Queda demostrada la cripto-agilidad por configuración (niveles de seguridad y cambio de familia: retículos → *hashes* y retículos → códigos) con `0` líneas de negocio modificadas y límites operativos medidos. Avanzamos a la [Fase 8 · Evaluación integral y memoria final](../../fases/08-evaluacion-cierre.md). |

## Taxonomía operativa de los 4 ensayos OE5 (`0` líneas de negocio modificadas)

Verificación automatizada antes y después de la batería completa ([ensayos-oe5-qbank.json](ensayos-oe5-qbank.json)): `git diff 9c55673 594990b -- servicios/` = **`0` líneas** (`git diff 9c5567363d100ee8421881f424e09057fb787905 -- servicios/` = `0` líneas, `servicios_working_tree_clean = true`).

| Ensayo OE5 | Sustitución y familia | Configuración / artefactos cambiados | Ventana de aplicación | Ventana total ensayo | Restauración | Flujos (`5` + heredado) | Líneas `servicios/` |
|---|---|---|---:|---:|---:|---:|---:|
| **1 · TLS `ML-KEM-1024`** | `X25519MLKEM768` → `SecP384r1MLKEM1024` (retículos N3 → N5) | `7` *reloads* nginx (`nginx -s reload`), `0` reinicios | **`0,305 s`** | `5,424 s` | `0,315 s` | **`6 / 6 OK`** | **`0`** |
| **2 · KMS `ML-KEM-1024`** | `ML-KEM-768` → `ML-KEM-1024` (retículos N3 → N5) | `POST /admin/politica` en KMS, `0` reinicios | **`0,071 s`** | `2,020 s` | `0,089 s` | **`6 / 6 OK`** | **`0`** |
| **3a · CMS `SLH-DSA`** | `ML-DSA-65` → `SLH-DSA-SHA2-128f` (retículos → *hashes*, FIPS 205) | `POST /admin/politica` en `compensacion` + cert `/pki/cms/`, `0` reinicios; JWS queda en `ML-DSA-65` | **`0,074 s`** | `1,786 s` | `0,071 s` | **`6 / 6 OK`** | **`0`** |
| **3b · PKI `SLH-DSA` raíz** | CA `ML-DSA-65` → CA `SLH-DSA-SHA2-128f` + hojas `ML-DSA-65` | Emisión CA + 7 hojas (`0,334 s`) + rotación dual (`21` *reloads* nginx), `0` reinicios | **`2,044 s`** (`0,334 + 1,710`) | `5,539 s` | `1,666 s` | **`6 / 6 OK`** | **`0`** |
| **4 · TLS `HQC` (aislado)** | `X25519MLKEM768` → `x25519_hqc1` / `hqc1` (retículos → códigos, experimental) | Política nginx **+ `OPENSSL_CONF=openssl-oqs.cnf`** (requiere reinicio rodante del *sidecar*) | **`0,363 s`** (arranque par) | `4,516 s` | N/A (aislado) | Par mTLS `200 OK` | **`0`** |

## Detalle por ensayo y medidas observadas

### 1. `ML-KEM-768` → `ML-KEM-1024` (`SecP384r1MLKEM1024`) en TLS externo e interno

- **Ventana UTC:** `2026-12-06T20:44:39.152Z` → `2026-12-06T20:44:44.576Z` (`0,305 s` de aplicación en los 7 nodos mediante `herramientas/aplicar_tls_vivo.sh`).
- **Observación en el cable (`7/7` extremos verificados, `HRR = 0`):**
  - Pasarelas externas (`SecP384r1MLKEM1024:X25519`): cliente moderno negocia `SecP384r1MLKEM1024` (`key_share 0x11ed`, `1.665 B` = `97 B` P-384 + `1.568 B` ML-KEM-1024), `ClientHello` `1.407 → 1.856 B`, `ServerHello` `1.210 → 1.755 B`, *handshake* total sin *tickets* `3.944 → 4.938 B` (`+994 B`). El cliente heredado sigue negociando `X25519` (`0x001d`, `32 B`).
  - *Sidecars* mTLS internos (`SecP384r1MLKEM1024` estricto): *handshake* mTLS `26.417 → 27.411 B` (`+994 B`); un cliente que solo ofrece `X25519MLKEM768` es **rechazado (`rc = 1`)**.
- **Latencia de `200` *handshakes* frescos (OpenSSL `3.6.5` sin reanudación):**
  - TLS externo: `X25519MLKEM768` `p50 = 0,612 ms` (`p95 = 0,680 ms`) → `SecP384r1MLKEM1024` **`p50 = 2,620 ms`** (`p95 = 3,147 ms`).
  - mTLS interno: `X25519MLKEM768` `p50 = 1,458 ms` (`p95 = 2,406 ms`) → `SecP384r1MLKEM1024` **`p50 = 3,089 ms`** (`p95 = 4,159 ms`).
  - **Diagnóstico técnico:** el salto de `~1,6–2,0 ms` en `SecP384r1MLKEM1024` no procede de `ML-KEM-1024` (como acredita el microbenchmark del Ensayo 2, `ML-KEM-1024` solo añade `+0,006 ms` sobre `ML-KEM-768`), sino del componente clásico **`P-384` (`SecP384r1`)** frente a `X25519`.
- **Evidencia funcional:** [flujos-oe5-1-tls-mlkem1024.json](flujos-oe5-1-tls-mlkem1024.json) (`6/6 OK`, JWS `ML-DSA-65`).

### 2. `ML-KEM-768` → `ML-KEM-1024` en el KMS

- **Ventana UTC:** `2026-12-06T20:44:45.419Z` → `2026-12-06T20:44:47.438Z` (`0,071 s` de conmutación en caliente).
- **Tamaños y microbenchmark en proceso (`1.000` iter.):**
  - `kem_ct`: `1.088 B` (`ML-KEM-768`) → **`1.568 B`** (`ML-KEM-1024`, `+480 B`).
  - Sobre JSON completo (muestra de control): `1.980 B` → **`2.623 B`** (`+643 B`, **`1,32×`**).
  - Envoltura / desenvoltura (mediana): `ML-KEM-768` `0,0099 / 0,0136 ms` → `ML-KEM-1024` **`0,0123 / 0,0174 ms`** (`+0,0024 / +0,0038 ms`).
- **Interoperabilidad y restauración verificadas:** lectura simultánea de sobres previos `ML-KEM-768` y nuevos `ML-KEM-1024`, reenvoltura `ML-KEM-768 → ML-KEM-1024` con `ciphertext_b64` y `data_nonce_b64` idénticos byte a byte, `6/6` flujos `OK` ([flujos-oe5-2-kms-mlkem1024.json](flujos-oe5-2-kms-mlkem1024.json), creando `11` sobres `ML-KEM-1024` en BD: `6` en `pagos-a`, `3` en `pagos-b`, `2` en `compensacion`), lectura íntegra de sobres `ML-KEM-1024` tras revertir a `ML-KEM-768` y reenvoltura CAS de vuelta a `ML-KEM-768` (`0` sobres `ML-KEM-1024` remanentes).

### 3. `ML-DSA-65` → `SLH-DSA-SHA2-128f` (FIPS 205) en CMS y en PKI interna (JWS conservado en `ML-DSA-65`)

#### 3a. CMS de liquidación (`compensacion` + `pagos-a/b`)

- **Ventana UTC:** `2026-12-06T20:45:49.183Z` → `2026-12-06T20:45:50.968Z` (`0,074 s` vía `POST /admin/politica`).
- **Lote observado (`LOTE-1796589949-497d6efb`):** `cms_alg = SLH-DSA-SHA2-128f`, **`35.606 B` DER** (frente a `~10–11,7 KB` con `ML-DSA-65` y `~3,8 KB` con `RSA-2048`), algoritmos internos acreditados con `openssl cms -cmsout -print`: `['SLH-DSA-SHA2-128f', 'sha256']` (RFC 9814), verificación `CMS Verification successful`, alteración de 1 byte rechazada, **JWS conservado en `ML-DSA-65`**, y `6/6` flujos `OK` ([flujos-oe5-3a-cms-slhdsa.json](flujos-oe5-3a-cms-slhdsa.json)).
- **Microbenchmark CMS aislado (`15` iter. `openssl cms`):**

| Perfil CMS | Compendio | Tamaño DER | Firma (mediana) | Verificación (mediana) |
|---|---|---:|---:|---:|
| `RSA-2048` | `sha256` | `1.903 B` | `2,39 ms` | `1,50 ms` |
| `ML-DSA-65` (RFC 9882) | `sha512` | `9.718 B` | `2,27 ms` | `1,67 ms` |
| **`SLH-DSA-SHA2-128f` (RFC 9814)** | `sha256` | **`35.335 B`** (`3,64×` vs ML-DSA) | **`8,96 ms`** (`3,95×`) | **`2,53 ms`** (`1,51×`) |

- **Restauración verificada:** tras devolver `CMS_SIGN_ALG = ML-DSA-65` (`0,071 s`), el lote histórico `LOTE-1796589949-497d6efb` firmado con `SLH-DSA-SHA2-128f` siguió verificándose criptográficamente en `pagos-a` (`200 OK`, `already_settled = true`).

#### 3b. PKI interna mTLS (CA raíz `SLH-DSA-SHA2-128f` + hojas `ML-DSA-65` y límite de hoja TLS 1.3)

- **Límite real documentado (hoja TLS 1.3 `SLH-DSA`):** OpenSSL `3.6.5` emite el certificado X.509 hoja con clave pública `SLH-DSA-SHA2-128f`, pero al cargarlo en TLS 1.3 (`openssl s_server -tls1_3`) falla con `rc = 1`: `SSL routines:ssl_set_cert:unknown certificate type`. Por tanto, la variante **hoja TLS 1.3 `SLH-DSA` no es ejecutable en OpenSSL `3.6.5`**.
- **Variante ejecutable validada (CA raíz `SLH-DSA-SHA2-128f` + 7 hojas `ML-DSA-65`):**
  - **Ventana UTC:** `2026-12-06T20:45:51.389Z` → `2026-12-06T20:45:56.929Z` (`0,334 s` de emisión + `1,710 s` de rotación dual con `21` recargas `nginx -s reload` sin corte).
  - **Tamaños DER X.509:** CA raíz `5.578 B` (`ML-DSA-65`) → **`17.459 B`** (`SLH-DSA-SHA2-128f`, `3,13×`); hoja `kms.crt` `5.656 B` (firmada por CA `ML-DSA-65`) → **`19.448 B`** (clave `ML-DSA-65` firmada por CA `SLH-DSA-SHA2-128f`, **`3,44×`**).
  - **Canal mTLS (`5/5` *sidecars* verificados `0 (ok)`):** *handshake* total sin *tickets* `26.417 B` → **`65.895 B`** (**`2,49×`**, al intercambiar dos hojas de `~19,4 KB` en mTLS bidireccional); `200` *handshakes* frescos `p50 = 2,348 ms` (`p95 = 3,493 ms`, `402,35 hs/s`).
  - **Control negativo:** un cliente con certificado antiguo de la CA `ML-DSA-65` retirada es rechazado al cerrar el canal sin respuesta HTTP.
  - **Funcionalidad y restauración:** `6/6` flujos `OK` con JWS intacto en `ML-DSA-65` ([flujos-oe5-3b-pki-slhdsa.json](flujos-oe5-3b-pki-slhdsa.json)); restauración dual de vuelta a CA `ML-DSA-65` en `1,666 s` y verificación final `6/6 OK` ([flujos-oe5-restaurado.json](flujos-oe5-restaurado.json)).

### 4. `ML-KEM` → `HQC` experimental (`x25519_hqc1` y `hqc1`) vía `oqs-provider 0.12.0`

Ensayo ejecutado en entorno aislado con la propia imagen `qbank-referencia:0.1` y los certificados reales `ML-DSA-65` de QBank (`/pki/internal/mldsa/`, [ensayo-oe5-4-hqc-oqs.json](ensayo-oe5-4-hqc-oqs.json)):

- **Control negativo de proveedor (hallazgo operativo clave):** sin `OPENSSL_CONF=/opt/openssl/ssl/openssl-oqs.cnf`, OpenSSL `3.6.5` (proveedor `default`) **no expone `HQC`** y `nginx -t` rechaza la configuración con `SSL_CTX_set1_curves_list("x25519_hqc1") failed`. Esto acredita que, a diferencia de `ML-KEM-1024` y `SLH-DSA`, conmutar a `HQC` requiere habilitar `oqs-provider 0.12.0` en el entorno del proceso (reinicio rodante del *sidecar*, no basta `nginx -s reload`), manteniendo aun así **`0` cambios en `servicios/`**.
- **Par *sidecar-to-sidecar* mTLS `ML-DSA-65` (`egress :19080 → ingress :19443`):** tanto `x25519_hqc1` como `hqc1` puro negociaron `TLSv1.3` (`TLS_AES_256_GCM_SHA384`) sobre certificados `ML-DSA-65` devolviendo `HTTP 200` con `client_dn = CN=pagos-a.qbank.local,O=QBank`.
- **Comparativa controlada de 4 KEM sobre mTLS `ML-DSA-65` en el mismo contenedor aislado (`200` *handshakes* frescos c/u):**

| Grupo TLS 1.3 (proveedor) | `key_share` | `ClientHello` | `ServerHello` | *Handshake* sin *tickets* | Latencia p50 / p95 (`200` hs) | Ratio p50 vs `ML-KEM-768` |
|---|---|---:|---:|---:|---:|---:|
| `X25519MLKEM768` (`default`) | `0x11ec` (`1.120 B`) | `1.486 B` | `1.210 B` | `26.594 B` | `1,734 / 2,935 ms` | `1,00×` |
| `SecP384r1MLKEM1024` (`default`) | `0x11ed` (`1.665 B`) | `1.935 B` | `1.755 B` | `27.588 B` | `2,885 / 3,774 ms` | `1,66×` |
| **`x25519_hqc1` (`oqsprovider`)** | **`0xfe35` (`4.465 B`)** | **`2.543 B`** | **`4.555 B`** | **`30.982 B`** | **`5,471 / 6,535 ms`** | **`3,16×`** |
| **`hqc1` (`oqsprovider`)** | **`0xfe33` (`4.433 B`)** | **`2.511 B`** | **`4.523 B`** | **`30.932 B`** | **`5,187 / 5,962 ms`** | **`2,99×`** |

Los datos cuantifican por qué `HQC` (basado en códigos) actúa como **respaldo de diversidad matemática ante un eventual compromiso de retículos**, asumiendo `3,99×` más bytes en `key_share` y `~3,0–3,2×` mayor latencia de *handshake* que `X25519MLKEM768`.
