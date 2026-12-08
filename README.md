# QBank

**Migración de un sistema bancario multientidad a criptografía poscuántica basada en retículos (ML-KEM y ML-DSA)**

Estudiamos cómo migrar de forma gradual y sin interrupción de servicio la criptografía de clave pública de un banco de referencia construido sobre `apache/fineract:1.12.1` (dos entidades, sin modificar su núcleo Java), manteniendo operativo a un cliente heredado clásico y demostrando cripto-agilidad por configuración.

**Estado actual · 8 de diciembre de 2026 (Fases 0–8 completadas).** Hemos ejecutado y verificado las cuatro oleadas de migración, los inventarios CBOM CycloneDX 1.6 (inicial y final), las mediciones OE4 de los tres modos (`clásico`, `híbrido` y `poscuántico`), las cuatro sustituciones de cripto-agilidad (OE5 con `0` líneas modificadas en `servicios/`), el panel de control y la memoria final.

## Resultados principales (OE1–OE5)

| Objetivo | Resultado verificado | Evidencia |
|---|---|---|
| **Prevalidación + Shor** | Imagen `qbank-referencia:0.1` (`OpenSSL 3.6.5`, `nginx 1.30.8`, `pyca/cryptography 51.0.1`, `oqs-provider 0.12.0`) y simulación de Shor en PennyLane (`N = 15, 21`). | [Fase 0](docs/evidencias/2026-12-04-prevalidacion/README.md) |
| **OE1 · Línea base clásica** | `6/6` (`100 %`) flujos bancarios + cliente heredado sobre Fineract multientidad (`entidad_a` y `entidad_b`). | [Fase 1](docs/evidencias/2026-12-04-linea-base/README.md) |
| **OE2 · CBOM y priorización** | CycloneDX 1.6 estricto (`100 %` exhaustividad en alta `8/8`, `94,44 %` global; terceros solos `38,89 %`), priorización Europol/Mosca (`Z = 5, 10, 15`), `pqaudit` `30 → 80/100`. | [CBOM inicial](docs/evidencias/2026-12-04-cbom-inicial/README.md) · [CBOM final](docs/evidencias/2026-12-06-oleada4-kms/README.md) |
| **OE3 · Migración en 4 oleadas** | **`9/9` (`100 %`)** activos priorizados migrados + `4` excepciones justificadas; **`7.081 / 7.081` ops (`0` fallos)** bajo carga con `0,00 EUR` de discrepancia y cliente heredado operativo. | [O1](docs/evidencias/2026-12-04-oleada1-tls-hibrido/README.md) · [O2](docs/evidencias/2026-12-06-oleada2-pki-interna/README.md) · [O3](docs/evidencias/2026-12-06-oleada3-firmas/README.md) · [O4](docs/evidencias/2026-12-06-oleada4-kms/README.md) |
| **OE4 · Coste en 3 modos** | `3 × 5.000` ops (`0` errores): `19,37` (clásico), `18,48` (híbrido) y `19,08` TPS (poscuántico; Welch `p = 0,085`, sin impacto extremo a extremo medible). El coste real está en tamaños (`2,22×`–`51,70×`) y establecimiento mTLS (`+65,4 %`). | [Comparativa OE4](docs/evidencias/2026-12-06-oleada4-kms/README.md) |
| **OE5 · Cripto-agilidad** | `ML-KEM-1024` (TLS y KMS), `SLH-DSA-SHA2-128f` (CMS y CA raíz PKI) y `HQC` (`x25519_hqc1`/`hqc1` vía `oqs-provider`) con **`0` líneas modificadas en `servicios/`** y ventanas de `0,07–2,04 s`. | [Fase 7](docs/evidencias/2026-12-06-oe5-agilidad/README.md) |

## Reproducción rápida

```bash
# 1. Construir imágenes locales (OpenSSL 3.6.5 + nginx 1.30.8 + Python 3.12 + pyca/cryptography 51.0.1)
docker build -f infra/referencia/Dockerfile -t qbank-referencia:0.1 .
docker build -f infra/servicios/Dockerfile -t qbank-servicio:0.1 .

# 2. Arrancar la pila completa en estado poscuántico (o con variables para clásico)
docker compose up -d
./infra/fineract/bootstrap_tenants.sh

# 3. Verificar los 5 flujos bancarios + cliente heredado (OpenSSL 3.0.22)
docker run --rm --network quantum-safe-crypto-banking_qbank_net \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro -v "$PWD:/work:ro" \
  qbank-servicio:0.1 python3 /work/pruebas/test_flujos_linea_base.py
# 4. Iniciar el panel de control interactivo (lee directamente docs/evidencias/)
cd panel && npm install && npm run dev
```

## Mapa de documentación y entregables

| Si queremos… | Consultamos… |
|---|---|
| Leer la memoria académica completa (8 apartados y bibliografía) | [Memoria de QBank](docs/memoria.md) |
| Abrir el panel de control interactivo (`Rendimiento`, `Transición`, `Seguridad`, `Flexibilidad`) | [Panel de control (`panel/`)](panel/package.json) |
| Preparar la defensa y demostración en vivo | [Guion de presentación y demo](docs/presentacion/guion-demo.md) |
| Entender la propuesta original, los cinco objetivos y el glosario | [Propuesta de la asignatura](docs/resumen.md) |
| Ubicar los servicios, la frontera de Fineract y una orden interbancaria | [Arquitectura](docs/arquitectura/README.md) y [recorrido de un pago](docs/arquitectura/flujo-pagos.md) |
| Revisar las decisiones de arquitectura y las fuentes bibliográficas | [Decisiones (ADR)](docs/decisiones/README.md) y [referencias](docs/referencias/README.md) |
| Consultar el *runbook* validado de despliegue, reversión y OE5 | [Manual de operación](docs/operacion/README.md) |
| Inspeccionar todos los artefactos brutos y la trazabilidad por hito | [Registro de evidencias](docs/evidencias/README.md), [plan de fases](docs/fases/README.md) y [bitácora](docs/seguimiento/README.md) |
| Contribuir o revisar las normas del repositorio | [Guía de contribución](CONTRIBUTING.md) |
