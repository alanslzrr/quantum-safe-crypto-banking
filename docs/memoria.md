# Memoria de QBank

**Migración de un sistema bancario multientidad a criptografía poscuántica basada en retículos**

**Computación Cuántica y Natural · Diciembre de 2026**
**Autores:** Alan Salazar, Yago Ramos Sanchez y Alvaro Iglesias González
**Profesor:** Yago González Rozas · **Entrega:** 11 de diciembre de 2026

---

## 1 Introducción

Las entidades financieras protegen la banca en línea, la mensajería interbancaria, los tokens de sesión y las claves de cifrado de datos con RSA y criptografía de curva elíptica (ECC). El algoritmo de Shor rompe ambos esquemas en tiempo polinómico sobre un ordenador cuántico criptográficamente relevante (CRQC), mientras que el algoritmo de Grover solo reduce cuadráticamente la búsqueda sobre cifrado simétrico sin invalidar AES-256. Debido al modelo de ataque «guardar ahora, descifrar después» (*Harvest Now, Decrypt Later*, HNDL) y a la vida útil prolongada de los datos bancarios, el riesgo ya es vigente hoy, tal como reflejan la hoja de ruta europea para 2030 (NIS Cooperation Group, 2025), el calendario regulatorio de NIST IR 8547 (desaprobación en 2030 y exclusión en 2035; Moody et al., 2026) y la guía de priorización de Europol (2026).

**Problema de ingeniería abordado.** Cómo migrar la criptografía de clave pública de un sistema bancario multientidad a los estándares poscuánticos del NIST (`ML-KEM` en FIPS 203 y `ML-DSA` en FIPS 204) manteniendo la operación en vivo durante las ventanas de cambio, preservando la compatibilidad con clientes clásicos heredados y sin poder modificar el código fuente del núcleo bancario (*core banking*).

Para responderlo construimos **QBank** sobre la imagen oficial sin modificar de `apache/fineract:1.12.1` (dos entidades aisladas: `entidad_a` y `entidad_b`), rodeada de pasarelas y *sidecars* `nginx 1.30.8` con `OpenSSL 3.6.5` y cuatro microservicios propios en Python (`identidad`, `pagos-a/b`, `compensacion` y `kms`). Completamos los cinco objetivos específicos planteados en la [propuesta académica](resumen.md): línea base clásica operativa (**OE1**), inventario CBOM CycloneDX 1.6 y priorización Europol/Mosca (**OE2**), migración en cuatro oleadas con cero transacciones fallidas (**OE3**), cuantificación estadística del coste en los modos clásico, híbrido y poscuántico (**OE4**) y demostración de cripto-agilidad por configuración con cero líneas de negocio modificadas (**OE5**).

---

## 2 Alcance y limitaciones

### 2.1 Alcance ejecutado

- **Demostración docente del ataque (separada de las métricas bancarias):** simulación de Shor en `PennyLane 0.45.1` (`default.qubit`) factorizando `N = 15` (`10` cúbits) y `N = 21` (`13` cúbits) y recuperando la clave privada de una instancia RSA reducida ([evidencia de prevalidación](evidencias/2026-12-04-prevalidacion/README.md)).
- **Banco de referencia multientidad:** despliegue reproducible en Docker Compose (`9` contenedores: `postgres`, `fineract`, `kms`, `identidad`, `compensacion`, `pagos-a`, `pagos-b`, `pasarela-a`, `pasarela-b`) con los cinco flujos bancarios y un cliente heredado restringido a `OpenSSL 3.0.22` (`X25519`).
- **Inventario CBOM y priorización:** inventario manual congelado en Git (`2f12303`) antes del descubrimiento automático, CBOM inicial y CBOM final validados estrictamente en CycloneDX 1.6, priorización con la matriz riesgo–tiempo de Europol y sensibilidad de Mosca (`Z = 5, 10, 15`).
- **Migración por oleadas y evaluación:** cuatro oleadas ejecutadas en caliente (`expandir → conmutar → contraer`) con despliegue canario, puertas de verificación, conciliación contable y vuelta atrás probada bajo carga; mediciones comparables OE4 en tres modos (`3 × 5.000` ops) y cuatro ensayos de cripto-agilidad OE5 (`ML-KEM-1024`, `SLH-DSA-SHA2-128f` y `HQC`).

### 2.2 Exclusiones y limitaciones declaradas

1. **Frontera de confianza de Apache Fineract ([ADR 0001](decisiones/0001-frontera-fineract.md)):** desplegamos la imagen oficial de Fineract sin modificar su código Java. Su criptografía interna y su conexión JDBC en claro con PostgreSQL dentro de la red aislada `core_net` permanecen como excepciones justificadas y declaradas en ambos CBOM.
2. **Entorno experimental local:** todos los contenedores se ejecutaron en un único equipo Apple Silicon (`arm64`) sobre red Docker local, sin latencia WAN ni tráfico de Internet. Las cifras absolutas solo son válidas en este laboratorio y no deben extrapolarse directamente a producción sin nuevas mediciones.
3. **Ausencia de HSM físico:** quedan fuera los HSM certificados, los certificados públicos de cara a clientes finales y las redes de tarjetas EMV/TPV. En el prototipo, las claves privadas KEK del KMS residen únicamente en memoria volátil del proceso (nunca en disco ni en Git); en un entorno bancario real deben custodiarse en un HSM FIPS 140-3 nivel 3 con soporte FIPS 203.
4. **HQC en estado experimental:** `HQC` está en proceso de estandarización por el NIST como respaldo basado en códigos. Se ensaya de forma aislada vía `oqs-provider 0.12.0` (`liboqs 0.16.0`) y no se activa en la configuración estable de QBank.
5. **Alcance de la continuidad:** la ausencia de errores (`0` fallos en `7.081` ops) se acredita bajo la carga controlada del laboratorio durante cada ventana de cambio, y no constituye una prueba de alta disponibilidad general.

---

## 3 Planificación: calendario previsto frente al efectivo

Conservamos el calendario inicial acordado y consignamos las fechas efectivas y las revisiones cerradas en GitHub. Al adelantar la automatización de pruebas y disponer del arnés reutilizable desde la Oleada 1, completamos todas las fases técnicas con margen para reforzar la muestra estadística de OE4 (`5 × 1.000` operaciones por modo con calentamiento descartado) y auditar integralmente el repositorio antes del cierre.

| Hito | Previsto (dic. 2026) | Efectivo (dic. 2026) | Issue / PR | Evidencia |
|---|---|---|---|---|
| Propuesta y arquitectura documental | Hasta 3–4 | 4 | #1 / PR #11 | [Propuesta](resumen.md) · [Arquitectura](arquitectura/README.md) |
| Fase 0 · Prevalidación y Shor | 4–5 | 4 | #2 / PR #12 | [Prevalidación](evidencias/2026-12-04-prevalidacion/README.md) |
| Fase 1 · Línea base clásica y OE4 clásico reforzado | 4–7 | 4 (refuerzo 6) | #3 / PR #13–#14 | [Línea base clásica](evidencias/2026-12-04-linea-base/README.md) |
| Fase 2 · CBOM inicial y priorización (OE2) | 6–7 | 4 | #4 / PR #15 | [CBOM inicial](evidencias/2026-12-04-cbom-inicial/README.md) |
| Fase 3 · Oleada 1 · TLS híbrido (`X25519MLKEM768`) | 8 | 4 | #5 / PR #16 | [Oleada 1](evidencias/2026-12-04-oleada1-tls-hibrido/README.md) |
| Fase 4 · Oleada 2 · PKI interna (`ML-DSA-65`) + OE4 híbrido | 8 | 6 | #6 / PR #17 | [Oleada 2 y modo híbrido](evidencias/2026-12-06-oleada2-pki-interna/README.md) |
| Fase 5 · Oleada 3 · Firmas app (`JWS`, `pacs.008`, `CMS`) | 9 | 6 | #7 / PR #18 | [Oleada 3](evidencias/2026-12-06-oleada3-firmas/README.md) |
| Fase 6 · Oleada 4 · KMS (`ML-KEM-768`), CBOM final + OE4 PQ | 9 | 6 | #8 / PR #19 | [Oleada 4, CBOM final y OE4](evidencias/2026-12-06-oleada4-kms/README.md) |
| Fase 7 · Cripto-agilidad por configuración (OE5) + auditoría | 10 | 6 (auditoría 8) | #9 / PR #20 | [Cripto-agilidad OE5](evidencias/2026-12-06-oe5-agilidad/README.md) |
| Fase 8 · Evaluación, panel, memoria y guion de demo | 10–11 | 8 | #10 / PR #21 | [Memoria](memoria.md) · [Panel (`panel/`)](../panel/package.json) · [Guion demo](presentacion/guion-demo.md) |

---

## 4 Metodología y enfoque técnico

Seguimos el ciclo recomendado por NSA (2026) y Europol (2026): **inventariar → evaluar el riesgo → priorizar → implementar por oleadas → verificar**. Cada oleada sigue un orden fijo ([ADR 0002](decisiones/0002-secuencia-oleadas.md)) y aplica el patrón **expandir → conmutar → contraer** con despliegue canario en Entidad A, puerta de verificación funcional y de continuidad, conciliación contable y ensayo explícito de vuelta atrás bajo tráfico activo.

### 4.1 Pila tecnológica efectiva

| Capa | Versiones efectivas verificadas en el repositorio |
|---|---|
| Núcleo bancario y BD | `apache/fineract:1.12.1` (Java 21, multientidad `entidad_a` y `entidad_b`), `postgres:16-alpine` |
| Transporte y PKI | `qbank-referencia:0.1`: `OpenSSL 3.6.5`, `nginx 1.30.8` compilado contra OpenSSL 3.6.5, `liboqs 0.16.0`, `oqs-provider 0.12.0` |
| Servicios de negocio | `qbank-servicio:0.1`: `Python 3.12.16`, `FastAPI`, `uvicorn`, `pyca/cryptography 51.0.1` (FIPS 203/204), SQLite local para metadatos/sobres |
| CBOM y auditoría TLS | `qbank-cbom:0.1`: `cyclonedx-python-lib 11.14.0` (validador estricto CycloneDX 1.6), `pqaudit 0.4.0`, `ghcr.io/cbomkit/cbomkit-theia:latest` (`v1.1.2`) |
| Simulación cuántica | `qbank-shor:0.1`: `PennyLane 0.45.1` (`default.qubit`) |

### 4.2 Desviaciones justificadas respecto a la propuesta inicial

Durante la prevalidación y la ejecución ajustamos tres aspectos instrumentales respecto a lo previsto en [docs/resumen.md](resumen.md), documentando cada cambio con evidencia:

1. **Patrón *sidecar-to-sidecar* nginx para mTLS interno:** en Fase 0 comprobamos que el módulo `ssl` de la biblioteca estándar de Python `3.12.16` enlaza contra el OpenSSL `3.0.22` del sistema y rechaza certificados `ML-DSA-65` (`SSLError: [SSL: EE_KEY_TOO_SMALL]`). Por ello delegamos todo el mTLS interno en *sidecars* `nginx 1.30.8` enlazados con `OpenSSL 3.6.5` (puerto `:9443` de entrada y loopback `127.0.0.1:9080` de salida), manteniendo a los microservicios FastAPI desacoplados del plano TLS.
2. **Arnés de carga y continuidad propio en Python (`OpenSSL 3.6.5` vía `ctypes`) en lugar de `k6`/`Locust`:** `Locust` hereda el `ssl` de OpenSSL `3.0.22` sin soporte de `X25519MLKEM768` y `k6` no permitía combinar fácilmente en un mismo proceso *workers* modernos (`X25519MLKEM768`), un *worker* heredado real (`OpenSSL 3.0.22` / `X25519`), registro preciso de peticiones `in_flight` durante cada recarga y conciliación automática de saldos en Fineract cuenta por cuenta. Construimos [herramientas/medir_linea_base.py](../herramientas/medir_linea_base.py) y [herramientas/arnes_continuidad.py](../herramientas/arnes_continuidad.py) con semilla determinista (`20261204`) y calentamiento descartado (`100` ops/corrida).
3. **Verificación de cable TLS 1.3 automatizada (`openssl s_client -msg` + `pqaudit`) en lugar de Wireshark GUI:** en lugar de capturas manuales en interfaz gráfica, [herramientas/verificar_negociacion_tls.py](../herramientas/verificar_negociacion_tls.py) decodifica directamente los octetos del `ClientHello`, del `ServerHello` y de la extensión `0x0033 key_share`, detecta `HelloRetryRequest` (HRR) y contabiliza los bytes totales del *handshake* con y sin `NewSessionTicket`, logrando trazabilidad exacta y reproducible en JSON.

---

## 5 Arquitectura desplegada

La topología desplegada en [compose.yaml](../compose.yaml) (revisión base de negocio congelada `4bc318a`, consolidada en `main` tras la PR #20) separa estrictamente el plano de transporte (pasarelas y *sidecars* nginx), la lógica de negocio (microservicios FastAPI) y el núcleo bancario dentro de su frontera de confianza (`core_net`).

```mermaid
flowchart LR
    CM["Cliente moderno<br/>(OpenSSL 3.6.5 · X25519MLKEM768)"] --> GA["pasarela-a :8443<br/>(TLS 1.3 dual + cert RSA ext)"]
    CH["Cliente heredado<br/>(OpenSSL 3.0.22 · X25519)"] --> GA
    CM --> GB["pasarela-b :8443<br/>(TLS 1.3 dual + cert RSA ext)"]

    subgraph QNET["Red interna qbank_net · mTLS estricto X25519MLKEM768 + PKI ML-DSA-65"]
        GA --> ID["identidad :9443<br/>(JWS RFC 9964 · ML-DSA-65)"]
        GA --> PA["pagos-a :9443<br/>(pacs.008 ML-DSA-65)"]
        GB --> PB["pagos-b :9443<br/>(pacs.008 ML-DSA-65)"]
        PA <--> PB
        PA --> CC["compensacion :9443<br/>(CMS RFC 9882 · ML-DSA-65)"]
        PB --> CC
        PA --> KMS["kms :9443<br/>(ML-KEM-768 + HKDF + AES-GCM)"]
        PB --> KMS
        CC --> KMS
    end

    subgraph CNET["Frontera de confianza core_net (excepción ADR 0001)"]
        FIN["Apache Fineract 1.12.1<br/>(entidad_a / entidad_b)"] --> PG["PostgreSQL 16"]
    end

    PA --> FIN
    PB --> FIN
```

**Principios clave de diseño verificados:**
- **Separación de planos criptográficos:** las claves de firma de negocio (`JWS` en `identidad`, `pacs.008` en `pagos-a/b` y certificados dedicados `/pki/cms/` en `compensacion`) son completamente independientes de los certificados de identidad de transporte mTLS (`/pki/internal/`), verificado en [verificacion-oleada3.json](evidencias/2026-12-06-oleada3-firmas/verificacion-oleada3.json).
- **Control por configuración:** todas las políticas (`TLS_EXTERNAL_GROUPS`, `TLS_INTERNAL_GROUPS`, `INTERNAL_PKI_PROFILE`, `JWS_SIGN_ALG`, `PACS_SIGN_ALG`, `CMS_SIGN_ALG`, `KMS_ACTIVE_ALG`, `KMS_RSA_KEK_STATE`) se gobiernan por variables de entorno o endpoints administrativos de loopback, permitiendo las cuatro oleadas y los cuatro ensayos OE5 sin tocar la lógica de negocio.

---

## 6 Implementación de la transición

Cada fase dejó código ejecutable, pruebas automatizadas y procedimientos operativos validados en el [manual de operación](operacion/README.md):

| Etapa | Implementación clave y controles de seguridad incorporados | Referencia |
|---|---|---|
| **Preparación y línea base (Fases 0–1)** | Contenedor `qbank-referencia:0.1`, despliegue multientidad de Fineract (`bootstrap_tenants.sh`), 5 flujos bancarios (`pruebas/test_flujos_linea_base.py`) y cliente heredado (`pruebas/cliente_heredado.py`). | [Fase 0](fases/00-prevalidacion.md) · [Fase 1](fases/01-linea-base.md) |
| **Inventario y priorización (Fase 2)** | Inventario manual congelado en Git (`2f12303`) antes del descubrimiento; combinación de `CBOMkit-theia v1.1.2`, `pqaudit 0.4.0`, análisis AST y sondas en vivo; validación estricta CycloneDX 1.6 y priorización Europol/Mosca. | [Fase 2](fases/02-inventario.md) |
| **Oleada 1 · TLS híbrido (Fase 3)** | `herramientas/aplicar_tls_vivo.sh` (`nginx -t && nginx -s reload`, cero reinicios) con patrón expandir → canario `pasarela-a` → extensión → contracción mTLS a `X25519MLKEM768` estricto y borde externo dual `X25519MLKEM768:X25519`. | [Fase 3](fases/03-tls-hibrido.md) |
| **Oleada 2 · PKI interna mTLS (Fase 4)** | `herramientas/preparar_pki_dual.sh` y `aplicar_pki_vivo.sh`: sustitución atómica de `trust-bundle.crt` (`CA RSA + CA ML-DSA-65`), rotación canario Entidad A, extensión a los 7 nodos y retirada de la CA RSA con control de rechazo de CA retirada y CA no confiable. | [Fase 4](fases/04-pki-interna.md) |
| **Oleada 3 · Firmas de negocio (Fase 5)** | Migración en vivo de JWS (RFC 9964), `pacs.008` y CMS (RFC 9882 `-md sha512` con `signedAttrs`). Incorporó aumento preventivo de cabeceras HTTP (`large_client_header_buffers 4 16k`), política anti-rebaja por emisor (`PACS_ISSUER_POLICY` → `403`, `cutover_ts` JWS → `401`) y coexistencia de lotes mixtos e históricos RSA. | [Fase 5](fases/05-firmas.md) |
| **Oleada 4 · KMS y reenvoltura (Fase 6)** | Sobre v2 `ML-KEM-768 (1.088 B) + HKDF-SHA256 + AES-256-GCM (48 B)` con **AAD contextual** (`qbank-kms|v2|alg|key_id|record_id`), `POST /api/v1/rewrap` sin recifrar datos `AES-256-GCM`, reenvoltura por lotes reanudable e idempotente con **CAS** (`WHERE pk=? AND version=?`) y ciclo de vida explícito de la KEK RSA (`active → read_only → custody_disabled → destroyed`, documentando el punto de no retorno irreversible). | [Fase 6](fases/06-proteccion-claves.md) |
| **Cripto-agilidad (Fase 7)** | `herramientas/ejecutar_oe5_agilidad.py` y `ensayar_hqc_aislado.py`: ejecución secuencial de las cuatro sustituciones con `0` líneas tocadas en `servicios/` y vuelta verificada al estado de referencia tras cada ensayo. | [Fase 7](fases/07-agilidad.md) |

---

## 7 Resultados y evaluación integral (OE1–OE5)

### 7.1 Demostración docente de Shor (PennyLane)

Como validación didáctica separada de las métricas de QBank ([shor-pennylane.json](evidencias/2026-12-04-prevalidacion/shor-pennylane.json)), el circuito cuántico de estimación de fase (QPE) factorizó `N = 15` (`a = 7`, `10` cúbits, periodo `r = 4`, factores `3 × 5`) y `N = 21` (`a = 2`, `13` cúbits, periodo `r = 6`, factores `3 × 7`), permitiendo recuperar en ambos casos la clave privada `d` y descifrar el mensaje en una instancia RSA reducida.

### 7.2 OE1 · Banco operativo con línea base clásica

El despliegue multientidad de `apache/fineract:1.12.1` superó el **`100 %` (`6/6`)** de las pruebas funcionales ([pruebas-funcionales.json](evidencias/2026-12-04-linea-base/pruebas-funcionales.json)): alta de clientes con PII cifrada en el KMS, consulta de saldo con verificación JWS, transferencia interna exacta, transferencias interbancarias `pacs.008` (`100 EUR` A→B y `30 EUR` B→A), liquidación por lotes CMS con posición neta exacta (`-70,00 EUR` / `+70,00 EUR`) e idempotencia, y continuidad del cliente heredado (`OpenSSL 3.0.22`, `X25519`). Esta misma batería volvió a superar el `6/6` tras cada una de las cuatro oleadas y durante cada ensayo OE5 en vivo.

### 7.3 OE2 · Inventario CBOM (CycloneDX 1.6), priorización y madurez de herramientas

Partiendo del inventario manual congelado antes de ejecutar ninguna herramienta ([inventario-manual.cdx.json](evidencias/2026-12-04-cbom-inicial/inventario-manual.cdx.json), `18` activos reales: `8` de prioridad alta, `1` media, `5` baja/simétricos y `4` excepciones), evaluamos por capas la cobertura del descubrimiento automático ([cotejo-oe2.json](evidencias/2026-12-04-cbom-inicial/cotejo-oe2.json)):

| Fuente de descubrimiento | TP / FP / FN | Precisión | Exhaustividad global | Prioridad alta (`8` activos) |
|---|---:|---:|---:|---:|
| Terceros: `CBOMkit-theia v1.1.2` | `4 / 0 / 14` | `100,00 %` | `22,22 %` | `37,5 %` (`3/8`) |
| Terceros: `pqaudit 0.4.0` | `4 / 2 / 14` | `66,67 %` | `22,22 %` | `12,5 %` (`1/8`) |
| **Unión herramientas de terceros (`theia ∪ pqaudit`)** | **`7 / 2 / 11`** | **`77,78 %`** | **`38,89 %`** | **`50,0 %` (`4/8`)** |
| Scripts propios (AST + configuración + tráfico vivo) | `16 / 4 / 2` | `80,00 %` | `88,89 %` | `87,5 %` (`7/8`) |
| **Unión completa (métrica principal bruta)** | **`17 / 6 / 1`** | **`73,91 %`** | **`94,44 %`** | **`100,0 %` (`8/8`)** |
| Unión completa (separando `4` activos PQC latentes reales) | `17 / 2 / 1` | `89,47 %` | `94,44 %` | `100,0 %` (`8/8`) |

- **Hallazgo metodológico 1 (insuficiencia de terceros por sí solos):** las herramientas comerciales/abiertas de terceros juntas solo detectaron `4/8` (`50 %`) activos de prioridad alta y el `38,89 %` global; el único falso negativo global (`1/18`) fue la criptografía interna de la imagen opaca de Fineract (confirmando honestamente el límite de inspección sobre cajas negras).
- **Hallazgo metodológico 2 (obsolescencia de escáneres ante X.509 PQC tras migrar):** al re-escanear `/pki` después de las cuatro oleadas ([comparativa-cbom.json](evidencias/2026-12-06-oleada4-kms/comparativa-cbom.json)), `CBOMkit-theia v1.1.2` arrojó **`25` errores `x.509 certificate has unknown algorithm`** y detectó **`0 / 10` certificados PQC** (solo parseó los `15` RSA-2048 externos y archivados), mientras que nuestro extractor sobre `OpenSSL 3.6.5` acreditó los **`10 / 10`** activos (`8` mTLS internos + `2` CMS). Por su parte, `pqaudit 0.4.0` elevó la puntuación NIST IR 8547 de ambas pasarelas de **`30 / 100` a `80 / 100`** (los `20` puntos restantes corresponden al certificado hoja externo RSA-2048, conservado como excepción por compatibilidad con el cliente heredado).
- **Priorización y estado final del CBOM:** el análisis de sensibilidad de Mosca (`Z = 5`, `Z = 10` escenario alineado con el calendario regulatorio de NIST IR 8547 y contrastado con Global Risk Institute, 2024, y `Z = 15`) confirmó en todos los escenarios que el TLS, la PKI mTLS, las firmas interbancarias/CMS y la KEK del KMS requieren migración prioritaria. En el [CBOM final](evidencias/2026-12-06-oleada4-kms/cbom-final.cdx.json) validado estrictamente en CycloneDX 1.6 figuran **`9 / 9` (`100 %`) activos priorizados migrados**, `5` activos simétricos/protocolo conservados, `4` excepciones justificadas y `3` activos latentes para OE5 (`ML-KEM-1024`, `SLH-DSA-SHA2-128f` y `HQC-128` experimental vía `oqs-provider`).

### 7.4 OE3 · Migración por oleadas y continuidad de servicio

Las cuatro oleadas se ejecutaron bajo tráfico continuo (`3` *workers* modernos + `1` cliente heredado real `OpenSSL 3.0.22`) incluyendo despliegue canario, extensión, contracción y vuelta atrás verificada en caliente:

| Oleada | Operaciones (intentadas / fallidas) | Eventos con tráfico `in_flight` | Órdenes CMS liquidadas | Discrepancia contable | Controles de seguridad y verificación |
|---|---:|---:|---:|---:|---|
| **Oleada 1 · TLS híbrido** | `1.825 / 0` (`0,000 %`) | `6` etapas continuas | `426` (`RSA-2048`) | `0,00 EUR` | `ServerHello 0x11ec` (`1.120 B`), `HRR: 1 → 0`, `pqaudit 30→80/100`, heredado `0x001d` |
| **Oleada 2 · PKI `ML-DSA-65`** | `2.119 / 0` (`0,000 %`) | `62 / 63` recargas (máx. `4/4`) | `499` (`RSA-2048`) | `0,00 EUR` | `8/8` mTLS bidireccional `OK`, `2/2` negativas (CA falsa y CA RSA retirada) |
| **Oleada 3 · Firmas app** | `1.730 / 0` (`0,000 %`) | `19 / 19` cambios (máx. `4/4`) | `411` (`ML-DSA-65`) | `0,00 EUR` | `7/7` negativas anti-rebaja (`403`/`401`), lote mixto + histórico RSA, cabeceras `4 16k` |
| **Oleada 4 · KMS `ML-KEM-768`** | `1.407 / 0` (`0,000 %`) | `15 / 16` eventos (`15 / 15` en ventana) | `327` (`ML-DSA-65`) | `0,00 EUR` | `275` sobres reenvueltos (`1/1` conflicto CAS resuelto, `0` RSA restantes sobre `992` en `ML-KEM-768`), `5/5` negativas AAD/custodia (`403`/`400`/`410`) |
| **Total acumulado OE3** | **`7.081 / 0` (`0,000 %`)** | **100 % sin caída** | **`1.663` órdenes** | **`0,00 EUR`** | **`14 / 14` controles negativos rechazados · cliente heredado `100 %` operativo** |

Un hallazgo práctico adicional de la Oleada 1 merece mención expresa: antes de migrar, los clientes modernos que ya ofrecen `X25519MLKEM768` sufrían un viaje extra `HelloRetryRequest` (`HRR = 1`) frente al servidor clásico; al activar el grupo híbrido el `HRR` bajó a `0`, eliminando una penalización que ya padecían dichos clientes.

### 7.5 OE4 · Coste de la migración en los tres modos

Los tres estados se midieron bajo idénticas condiciones (`5 × 1.000` ops, `100` de calentamiento descartadas/corrida, `4` *workers*, mezcla `40 %` saldo / `30 %` interna / `30 %` interbancaria, semilla `20261204`, `30` lotes CMS de `10` órdenes y `2 × 1.000` *handshakes* frescos sin reanudación):

| Métrica OE4 | Clásico (Fase 1) | Híbrido (Oleadas 1+2) | Poscuántico (Oleadas 1–4) | Poscuántico vs. Clásico |
|---|---:|---:|---:|---:|
| Errores totales (`5.000` ops + `30` CMS + `2.000` hs) | `0` | `0` | **`0`** | `0` |
| **TPS (mediana ± DE de 5 corridas)** | `19,37 ± 0,41` | `18,48 ± 0,64` | **`19,08 ± 0,32`** | **`-1,5 %`** (hipótesis `< 20 %` cumplida) |
| **TPS (media · IC 95 %)** | `19,48` · `[18,96, 19,99]` | `18,18` · `[17,39, 18,98]` | `19,02` · `[18,62, 19,41]` | Welch `t = +1,98`, **`p = 0,085`** (n. s.) |
| **Latencia global acumulada (p50 / p95)** | `102,26 / 256,83 ms` | `108,19 / 275,72 ms` | **`101,94 / 261,41 ms`** | Welch p50 **`p = 0,557`**, p95 **`p = 0,304`** (n. s.) |
| `consulta_saldo` (p50 / p95) | `76,70 / 116,19 ms` | `83,35 / 121,61 ms` | `78,35 / 117,51 ms` | `+2,2 %` / `+1,1 %` |
| `transferencia_interna` (p50 / p95) | `100,59 / 141,77 ms` | `106,71 / 153,81 ms` | `99,70 / 142,99 ms` | `-0,9 %` / `+0,9 %` |
| `transferencia_interbancaria` (p50 / p95) | `190,27 / 298,63 ms` | `201,84 / 322,87 ms` | `198,79 / 307,37 ms` | `+4,5 %` / `+2,9 %` |
| Cierre lote CMS (`30 × 10` · p50 / p95 · DER) | `593,81 / 1.038,53 ms` · `3.793 B` | `637,45 / 1.144,10 ms` · `3.803 B` | **`592,21 / 889,18 ms` · `11.658 B`** | `-0,3 %` p50 · **`3,07×` DER** |
| *Handshake* TLS externo (`1.000` · p50 · hs/s) | `0,612 ms` · `1.542,8` | `0,663 ms` · `1.466,4` | `0,680 ms` · `1.404,9` | `+11,1 %` p50 (`+0,068 ms`) |
| ***Handshake* mTLS interno (`1.000` · p50 / p95 · hs/s)** | `0,982 / 1,143 ms` · `991,2` | `1,615 / 2,732 ms` · `569,7` | **`1,624 / 2,743 ms` · `566,1`** | **`+65,4 %` p50 / `+140,0 %` p95** |

**Evaluación de la hipótesis de rendimiento (`< 20 %`) y contraste estadístico:** aplicando la fórmula de la propuesta `100 × (TPS_clásico − TPS_medido) / TPS_clásico`, la variación nominal es del **`4,6 %`** en híbrido y del **`1,5 %`** en poscuántico, muy por debajo del umbral del `20 %`. Más aún, la prueba *t* de Welch bilateral sobre las 5 repeticiones de cada modo acredita que entre el estado clásico y el poscuántico los intervalos de confianza al 95 % se solapan y **no existe impacto extremo a extremo medible por encima de la variabilidad del sistema** (`p = 0,085` en TPS, `p = 0,557` en p50 y `p = 0,304` en p95). La ligera caída puntual observada en la sesión híbrida (`18,18 TPS`, `DE = 0,64`) responde a variabilidad entre sesiones de **Fineract y PostgreSQL**, que dominan cada operación (`~100 ms`) frente a deltas criptográficos de décimas de milisegundo (como confirman los microbenchmarks aislados: `ML-DSA-65` firma más rápido que `RSA-2048` —`0,169` vs `0,334 ms`— pero verifica más despacio —`0,046` vs `0,0105 ms`—, y el delta aislado de CMS es solo `+0,41 ms`).

**Dónde se concentra realmente el coste (tamaños y establecimiento mTLS):**

| Elemento (primitiva u objeto compuesto) | Clásico | Poscuántico | Ratio observado | Referencia propuesta |
|---|---:|---:|---:|---|
| Firma aislada `RSA-2048` → `ML-DSA-65` | `256 B` | `3.309 B` | **`12,93×`** | Exacto (`3.309 / 256 B`, `≥ 10×`) |
| Clave pública aislada `X25519` → `ML-KEM-768` | `32 B` | `1.184 B` | **`37,00×`** | Exacto (`1.184 / 32 B`, `≥ 10×`) |
| Firma de negocio `ES256` → `ML-DSA-65` (`JWS`, `pacs.008`) | `64 B` | `3.309 B` | **`51,70×`** | Exige ampliar cabeceras nginx (`4 16k`) |
| Certificado hoja X.509 mTLS (DER) | `938 B` | `5.668 B` | **`6,04×`** | Cadena mTLS bidireccional |
| *Handshake* TLS externo (`ServerHello key_share`) | `32 B` (`122 B` SH) | `1.120 B` (`1.210 B` SH) | **`9,92×` SH** | `0x11ec` (`HRR = 0`) |
| *Handshake* mTLS interno sin *tickets* | `6.135 B` | `26.433 B` | **`4,31×`** | `+65,4 %` latencia sin *keep-alive* |
| Lote CMS de `10` órdenes (DER) | `3.793 B` | `11.658 B` | **`3,07×`** | RFC 9882 (`-md sha512`) |
| Sobre JSON del KMS (`RSA-2048` → `ML-KEM-768`) | `976,6 B` | `2.166,6 B` | **`2,22×`** | `+1.190 B/sobre` (`kem_ct 1.088 B`) |

**Contraste con Project Leap (BIS Innovation Hub, 2025):** Project Leap fase 2 midió una verificación poscuántica media de **`209,9 ms` frente a `28,1 ms`** en clásico sobre pagos mayoristas T2 (TARGET2). La comparación exige distinguir qué mide cada estudio: Project Leap evaluó un sistema de pagos de gran importe distribuido con mensajería real, red externa y verificación sobre su pila de producción/piloto, donde el coste de firma/verificación y el tamaño en red impactan directamente en la ventana de verificación; en QBank, en cambio, operamos sobre contenedores en un solo equipo sin WAN ni HSM, con `pyca/cryptography 51.0.1` y `OpenSSL 3.6.5` en C nativo optimizado sobre ARM64, de modo que las operaciones criptográficas aisladas son submilisegundo (`0,046 ms` verificar `ML-DSA-65`, `1,624 ms` un *handshake* mTLS completo) y quedan absorbidas por los `~100 ms` de Fineract y PostgreSQL. Ambos trabajos coinciden en el diagnóstico estructural: la migración es viable sin reescribir el núcleo bancario, pero obliga a dimensionar búferes HTTP, ancho de banda de red y almacenamiento para artefactos entre `2×` y `52×` mayores.

### 7.6 OE5 · Cripto-agilidad demostrada por configuración

Partiendo de la revisión congelada `4bc318a`, ejecutamos las cuatro sustituciones previstas verificando **`git diff 4bc318a -- servicios/` = `0` líneas modificadas** y restaurando el estado poscuántico de referencia tras cada ensayo ([ensayos-oe5-qbank.json](evidencias/2026-12-06-oe5-agilidad/ensayos-oe5-qbank.json), [ensayo-oe5-4-hqc-oqs.json](evidencias/2026-12-06-oe5-agilidad/ensayo-oe5-4-hqc-oqs.json)):

| Ensayo OE5 | Sustitución | Alcance operativo | Ventana aplicación | Observación verificada | Flujos | Líneas `servicios/` |
|---|---|---|---:|---|---:|---:|
| **1 · TLS `ML-KEM-1024`** | `X25519MLKEM768` → `SecP384r1MLKEM1024` | `7` *reloads* `nginx -s reload` (`0` reinicios) | `0,305 s` | `0x11ed` (`1.665 B`, `HRR=0`), mTLS `27.411 B` (`p50 = 3,089 ms`, salto atribuible a `P-384` clásico), heredado sigue `X25519` | `6/6 OK` | **`0`** |
| **2 · KMS `ML-KEM-1024`** | `ML-KEM-768` → `ML-KEM-1024` | `POST /admin/politica` (`0` reinicios) | `0,071 s` | `kem_ct 1.088 → 1.568 B`, sobre `1.980 → 2.623 B` (`1,32×`), lectura cruzada y `rewrap` sin recifrar datos | `6/6 OK` | **`0`** |
| **3a · CMS `SLH-DSA`** | `ML-DSA-65` → `SLH-DSA-SHA2-128f` (FIPS 205) | `POST /admin/politica` + cert `/pki/cms/` | `0,074 s` | Lote `35.606 B` DER (`sha256`, RFC 9814), JWS intacto en `ML-DSA-65`, lote verificable tras revertir | `6/6 OK` | **`0`** |
| **3b · PKI `SLH-DSA` raíz** | CA `SLH-DSA-SHA2-128f` + `7` hojas `ML-DSA-65` | Emisión + `21` *reloads* duales (`0` reinicios) | `2,044 s` | Hoja `19.448 B`, mTLS `65.895 B` (`p50 = 2,348 ms`); **hoja TLS 1.3 `SLH-DSA` no ejecutable en OpenSSL `3.6.5`** (`unknown certificate type`) | `6/6 OK` | **`0`** |
| **4 · TLS `HQC` (aislado)** | `x25519_hqc1` / `hqc1` vía `oqs-provider 0.12.0` | Política nginx **+ `OPENSSL_CONF`** (requiere reinicio rodante del *sidecar*) | `0,363 s` | Sin `OPENSSL_CONF` `nginx -t` rechaza `x25519_hqc1`; con `oqs-provider`, mTLS `ML-DSA-65` devuelve `200 OK`, `0xfe35` (`4.465 B`, `3,99×`), `p50 = 5,471 ms` (`3,16×`) | Par mTLS `200 OK` | **`0`** |

La taxonomía resultante muestra un matiz de ingeniería relevante: la cripto-agilidad dentro de los algoritmos nativos de OpenSSL `3.6.5` (`ML-KEM-1024`, `SLH-DSA` en CMS/CA raíz) se resuelve en **décimas de segundo mediante recarga en caliente**, mientras que introducir una familia alternativa mediante proveedor externo (`HQC` en `oqs-provider`) requiere un **reinicio rodante del *sidecar*** con `OPENSSL_CONF`, aun conservando `0` modificaciones en la lógica bancaria.

### 7.7 Conclusiones y líneas de trabajo futuro

QBank acredita que es viable migrar una arquitectura bancaria multientidad a criptografía poscuántica basada en retículos sin tocar el núcleo bancario, sin interrumpir operaciones controladas (`7.081/7.081`, `0` fallos, `0,00 EUR` de discrepancia), manteniendo a clientes heredados y preservando la capacidad de cambiar de nivel o familia criptográfica por configuración (`0` líneas en `servicios/`). Al mismo tiempo, las pruebas exponen tres retos reales que deben planificarse en producción: la inmadurez actual de los escáneres CBOM ante certificados X.509 PQC (`0/10` en `CBOMkit-theia`), el crecimiento de artefactos (`2,2×` a `51,7×`, con impacto en búferes HTTP y ancho de banda mTLS) y la necesidad de un HSM certificado para la custodia de KEK. Como trabajo futuro inmediato destacan la integración con un HSM FIPS 140-3/203, el cifrado TLS en la conexión Fineract–PostgreSQL, pruebas sobre red WAN real y la reevaluación de `HQC` cuando concluya su estandarización NIST.

---

## 8 Bibliografía (ordenada por influencia efectiva)

Las referencias se ordenan por su influencia efectiva en las decisiones de diseño, implementación y evaluación de QBank; el registro detallado con los apartados consultados y los descartes justificados se mantiene en [docs/referencias/README.md](referencias/README.md).

1. **National Institute of Standards and Technology.** (2024). *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (FIPS 203) y *Module-Lattice-Based Digital Signature Standard* (FIPS 204). https://doi.org/10.6028/NIST.FIPS.203 · https://doi.org/10.6028/NIST.FIPS.204
2. **Apache Software Foundation.** (s. f.). *apache/fineract* (v1.12.1) [Repositorio de software]. https://github.com/apache/fineract
3. **Europol.** (2026). *Prioritising post-quantum cryptography migration activities in financial services*. Oficina de Publicaciones de la Unión Europea. https://www.europol.europa.eu/cms/sites/default/files/documents/Post-quantum-cryptography-report.pdf
4. **OpenSSL Project.** (2025). *OpenSSL 3.5 Final Release* (soporte nativo FIPS 203/204/205 continuado en 3.6.5). https://openssl-library.org/post/2025-04-08-openssl-35-final-release
5. **Challande, A.** (2026, 30 de junio). *Shipping post-quantum cryptography to Python* (`pyca/cryptography ≥ 48`). Trail of Bits. https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/
6. **IETF.** (2025–2026). *ML-DSA in X.509* (RFC 9881, https://www.rfc-editor.org/info/rfc9881), *ML-DSA in CMS* (RFC 9882, https://www.rfc-editor.org/info/rfc9882/), *ML-DSA for JOSE and COSE* (RFC 9964, Prorock & Steele, https://datatracker.ietf.org/doc/rfc9964/) y *SLH-DSA in CMS* (RFC 9814, https://www.rfc-editor.org/info/rfc9814).
7. **OWASP CycloneDX & IBM CBOMkit.** *Authoritative Guide to CBOM* (CycloneDX 1.6, https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf) y *IBM/cbomkit* (https://github.com/IBM/cbomkit).
8. **Bank for International Settlements Innovation Hub.** (2025, 11 de diciembre). *Project Leap phase 2: Quantum-proofing payment systems*. https://www.bis.org/publ/othp107.htm
9. **National Institute of Standards and Technology.** (2024). *Stateless Hash-Based Digital Signature Standard* (FIPS 205, https://doi.org/10.6028/NIST.FIPS.205) y **Open Quantum Safe** (`liboqs` / `oqs-provider`, https://openquantumsafe.org/).
10. **Moody, D., Perlner, R., Regenscheid, A., Robinson, A., & Cooper, D.** (2026). *Transition to post-quantum cryptography standards* (NIST IR 8547). https://doi.org/10.6028/NIST.IR.8547
11. **Global Risk Institute.** (2024). *Quantum Threat Timeline Report* (encuesta a expertos sobre horizontes de CRQC empleada para fundamentar el análisis de sensibilidad de Mosca `Z = 5, 10, 15`). https://globalriskinstitute.org/publication/2024-quantum-threat-timeline-report/
12. **NIS Cooperation Group.** (2025). *A coordinated implementation roadmap for the transition to post-quantum cryptography*. Comisión Europea. https://ec.europa.eu/newsroom/dae/redirection/document/117507
13. **National Security Agency.** (2026, 2 de diciembre). *NSA advises immediate transition to post-quantum cryptography to protect national security systems*. https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
14. **Aumasson, J. P., Galicer, M., Patton, C., & Westerbaan, B.** (2026). *Post-quantum cryptography is still safe* (https://blog.cloudflare.com/pq-is-still-safe/); **Aumasson et al.** (2026), *Project Quantum Leap* (https://blog.cloudflare.com/project-quantum-leap/); y **Amazon et al.** (2026), *Joint statement on transition to post-quantum cryptography* (https://www.anthropic.com/news/joint-statement-post-quantum-cryptography).
15. **Referencias arquitectónicas consultadas sin reutilización de código (descartada su incorporación por ausencia de licencia):** **Jeevannyk** (s. f.), *PQ-Bridge* (https://github.com/Jeevannyk/pq-bridge); y **tanvirn014-lang** (s. f.), *Hybrid post-quantum banking migration platform* (https://github.com/tanvirn014-lang/Post-Quantum-migration).
