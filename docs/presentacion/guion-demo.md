# Guion de presentación y demostración en vivo · QBank

**Asignatura:** Computación Cuántica y Natural · **Entrega:** 11 de diciembre de 2026
**Autores:** Alan Salazar, Yago Ramos Sanchez y Alvaro Iglesias González · **Duración objetivo:** `10–12` minutos (`7` min exposición + `4` min demo en vivo)

---

## 1. Estructura de la presentación (diapositivas / bloques)

| Bloque | Tiempo | Mensaje clave y datos de respaldo |
|---|---:|---|
| **1. Problema y amenaza cuántica** | `1,5 min` | Shor rompe RSA/ECC (demostración docente en PennyLane: `N = 15, 21`), Grover no invalida AES-256; HNDL + Mosca + UE 2030 / NIST IR 8547 (2030/2035). Reto: migrar un banco sin parar pagos ni modificar el *core banking* (`apache/fineract:1.12.1`). |
| **2. Arquitectura y CBOM (OE1–OE2)** | `1,5 min` | Topología de `9` contenedores con *sidecars* `nginx 1.30.8` + `OpenSSL 3.6.5` y frontera `core_net`. Inventario manual congelado (`2f12303`), terceros solos (`38,89 %` global / `50 %` alta) vs unión (`94,44 %` / `100 %` alta), caída empírica de `CBOMkit-theia` tras migrar (`0/10` certs PQC vs `10/10` OpenSSL `3.6.5`) y `pqaudit 30 → 80/100`. |
| **3. Migración en 4 oleadas (OE3)** | `1,5 min` | Patrón *expandir → conmutar → contraer* con canario y vuelta atrás en vivo: `7.081 / 7.081` ops (`0` fallos, `0,00 EUR` discrepancia), `9/9` activos migrados + `4` excepciones, cliente heredado siempre operativo, `14/14` pruebas negativas rechazadas (anti-rebaja por emisor, AAD contextual, custodia RSA y punto de no retorno). |
| **4. Coste OE4 y cripto-agilidad OE5** | `2,0 min` | `3 × 5.000` ops (`0` errores): `19,37` / `18,48` / `19,08 TPS` (Welch `p = 0,085`, sin impacto extremo a extremo medible frente a Fineract/PostgreSQL `~100 ms`). El coste real son los tamaños (`2,2×`–`51,7×`) y mTLS (`+65,4 %`). OE5: `ML-KEM-1024`, `SLH-DSA-SHA2-128f` (CMS y CA raíz) y `HQC` (`oqs-provider`) con `0` líneas tocadas en `servicios/`. |
| **5. Demostración en vivo** | `4,0 min` | Recorrido completo en terminal + panel de control (ver pasos abajo). |
| **6. Conclusiones y limitaciones** | `1,0 min` | Viable sin tocar el núcleo; límites honestos (sin HSM ni WAN, JDBC interno en claro, madurez CBOM) y próximos pasos. |

---

## 2. Guion paso a paso de la demostración en vivo (4 minutos)

### Preparación previa (antes de empezar la charla)

```bash
docker compose up -d
./infra/fineract/bootstrap_tenants.sh
```

### Paso 1 · Mostrar el estado poscuántico vivo y el grupo TLS negociado en el cable (`45 s`)

```bash
# 1. Salud del banco y política activa en pasarela-a, JWKS, compensación y KMS
docker run --rm --network quantum-safe-crypto-banking_qbank_net \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro qbank-referencia:0.1 \
  /opt/openssl/bin/openssl s_client -connect pasarela-a:8443 -servername pasarela-a \
    -tls1_3 -groups X25519MLKEM768 -CAfile /pki/external/ca.crt -brief <<< "Q"
```

*Qué señalar:* `Negotiated TLS1.3 group: X25519MLKEM768` (`0x11ec`, `HRR = 0`), TLS 1.3, `TLS_AES_256_GCM_SHA384`.

### Paso 2 · Ejecutar los 5 flujos bancarios + cliente heredado en vivo (`1 min 15 s`)

```bash
docker run --rm --network quantum-safe-crypto-banking_qbank_net \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro -v "$PWD:/work:ro" \
  qbank-servicio:0.1 python3 /work/pruebas/test_flujos_linea_base.py
```

*Qué señalar en la salida JSON:*
- `summary.passed = 6 / 6` (`100 %`),
- `token_alg = "ML-DSA-65"` (`token_signature_bytes = 3309`),
- `flujo_5_liquidacion_lotes.observed`: `cms_alg = "ML-DSA-65"`, posiciones netas exactas `-70.00 / +70.00 EUR`, `replay_already_settled = true`,
- `cliente_heredado`: `OpenSSL 3.0.22` negocia `X25519` y completa su operación sin error.

### Paso 3 · Demostrar cripto-agilidad OE5 en vivo (`0` líneas de código tocadas, `1 min 15 s`)

```bash
# Verificar que servicios/ sigue intacto respecto a la revisión congelada 4bc318a
git diff --stat 4bc318a -- servicios/

# Conmutar el KMS en caliente de ML-KEM-768 a ML-KEM-1024 (sin reiniciar contenedores)
docker exec qbank-kms python3 -c '
import urllib.request
req = urllib.request.Request(
    "http://127.0.0.1:8000/admin/politica",
    data=b"{\"active_alg\":\"ML-KEM-1024\"}",
    headers={"Content-Type": "application/json"},
    method="POST",
)
print(urllib.request.urlopen(req).read().decode())
'

# Restaurar a ML-KEM-768 en menos de 100 ms
docker exec qbank-kms python3 -c '
import urllib.request
req = urllib.request.Request(
    "http://127.0.0.1:8000/admin/politica",
    data=b"{\"active_alg\":\"ML-KEM-768\"}",
    headers={"Content-Type": "application/json"},
    method="POST",
)
print(urllib.request.urlopen(req).read().decode())
'
```

*Qué señalar:* `active_key_id` cambia en caliente de `kek-mlkem768-v1` a `kek-mlkem1024-v1` y vuelve a `kek-mlkem768-v1` manteniendo legibles ambas generaciones y con `0` líneas modificadas en `servicios/`.

### Paso 4 · Recorrido por el panel de control (`45 s`)

Arrancar en local (`cd panel && npm run dev` o `npm run build && npm run start`) y recorrer las cuatro pestañas del [panel de control](../../panel/package.json), alimentado directamente desde [docs/evidencias/](../evidencias/README.md):
1. **Rendimiento (OE4)**: comparativa por tanda (`TPS | p50 | p95`, Welch `p = 0,085`), latencia antes/después por flujo, multiplicadores de tamaño (`2,22×` a `51,70×`) y latencias TLS/mTLS (`Interna PQ 1,62 ms`).
2. **Transición (OE3)**: `7.081 / 0` fallos y `0,00 EUR` de discrepancia en las 4 oleadas, `14 / 14` controles negativos rechazados y desglose del reenvoltura KMS (`717` nativos + `275` reenvueltos = `992` en `ML-KEM-768`, `0` RSA).
3. **Seguridad (OE2)**: inventario filtrable de `21` activos (`9` migrados, `5` seguros, `4` excepciones, `3` respaldos OE5), índice NIST `30 → 80 / 100` y cobertura por capa (`CBOMkit-theia` `0/10` PQC vs. `10/10` con OpenSSL `3.6.5`).
4. **Flexibilidad (OE5)**: `0` líneas tocadas en `servicios/` a lo largo de los `5` ensayos por configuración, comparativa de latencia y tamaño en red (`ML-KEM-768`, `ML-KEM-1024`, `x25519_hqc1`, `hqc1`) y tabla de ventanas de cambio (`0,071–2,044 s`).

---

## 3. Plan de contingencia (sin Docker / sin conexión)

Si Docker no estuviera disponible durante la defensa, toda la evidencia bruta auditable reside en [docs/evidencias/](../evidencias/README.md) (`50` artefactos JSON/Markdown verificados) y el panel en `panel/` funciona íntegramente en local sin conexión a Internet ni contenedores activos (lee los JSON del repositorio en tiempo de ejecución).
