# Bitácora de QBank

Anotamos los hitos que cambian el estado del proyecto. Para reconstruir una prueba enlazamos su evidencia y la revisión probada. Para seguir el trabajo en curso consultamos la issue de su fase.

| Fecha | Avance observado | Registro | Próximo paso |
|---|---|---|---|
| 4 de diciembre de 2026 | Incorporamos la propuesta académica al historial de la rama principal y abrimos el seguimiento de las fases en GitHub. Cerramos la arquitectura documental, las fichas y la memoria inicial. | [Propuesta](../resumen.md) · [Issue documental #1](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/1) | Verificaremos la imagen de referencia en la [fase de prevalidación](../fases/00-prevalidacion.md). |
| 4 de diciembre de 2026 | Validamos el contenedor de referencia (`OpenSSL 3.6.5`, `nginx 1.30.8`, `pyca/cryptography 51.0.1`, `oqs-provider 0.12.0`), el mTLS *sidecar-to-sidecar* con ML-DSA-65, las variantes de OE5 (`SecP384r1MLKEM1024`, SLH-DSA en X.509/CMS/CA raíz y `x25519_hqc1`) y Shor en PennyLane (`N = 15`, `N = 21`). | [Evidencia de prevalidación](../evidencias/2026-12-04-prevalidacion/README.md) · [Issue #2](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/2) | Construiremos la [línea base clásica](../fases/01-linea-base.md) en la [issue #3](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/3). |

Al cerrar un hito añadiremos la fecha efectiva, qué hemos observado y qué decisión tomamos a partir de ese resultado. Si repetimos una prueba, relacionaremos ambas ejecuciones. La [planificación](../fases/README.md) conserva las fechas previstas para que podamos explicar las desviaciones en la memoria.
