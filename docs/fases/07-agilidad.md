# Sustitución de algoritmos por configuración

[Seguimiento de esta fase · issue #9](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/9)

**Estado actual · completada el 6 de diciembre de 2026** (previsto 10 de diciembre · OE5). Hemos verificado las 4 sustituciones de algoritmo por configuración con **`0` líneas de código de negocio modificadas** (`git diff 4bc318a -- servicios/` vacío), ventana cronometrada y vuelta verificada al estado de referencia tras cada ensayo: `ML-KEM-1024` en TLS (`SecP384r1MLKEM1024`, `0,305 s`, `6/6` flujos), `ML-KEM-1024` en el KMS (`0,071 s`, lectura cruzada y reenvoltura sin recifrar datos, `6/6` flujos), `SLH-DSA-SHA2-128f` en CMS (`0,074 s`, `35.606 B` DER, JWS en `ML-DSA-65`, `6/6` flujos) y como CA raíz PKI mTLS + hojas `ML-DSA-65` (`2,044 s`, `21` recargas duales, `65.895 B` mTLS, `6/6` flujos; documentado el límite de hoja TLS 1.3 en OpenSSL `3.6.5`), y `HQC` experimental (`x25519_hqc1` / `hqc1`) en par *sidecar-to-sidecar* mTLS `ML-DSA-65` vía `oqs-provider 0.12.0` (`key_share 4.465 B`, `p50 = 5,471 ms`). [Evidencia de cripto-agilidad (OE5)](../evidencias/2026-12-06-oe5-agilidad/README.md)

| Cambio previsto | Qué comprobaremos |
|---|---|
| ML-KEM-768 a ML-KEM-1024 en TLS | Negociaremos el grupo validado en la prevalidación y recogeremos el intercambio observado entre los dos extremos. |
| ML-KEM-768 a ML-KEM-1024 en el KMS | Probaremos una envoltura nueva y recuperaremos datos protegidos con la generación anterior. |
| ML-DSA a SLH-DSA en PKI y CMS | Si las herramientas lo permiten, verificaremos por separado la autenticación mutua con la nueva cadena y un lote firmado con el nuevo algoritmo. Conservaremos ML-DSA para los tokens JWS. |
| ML-KEM a HQC en TLS interno | Ensayaremos la variante experimental entre extremos del laboratorio y documentaremos el grupo y proveedor efectivos o la incompatibilidad observada. |

## Evidencia y criterio de evaluación

Registraremos por cambio la configuración previa y posterior, el inicio y fin de la ventana, las pruebas funcionales y la revisión del código de negocio. Consideraremos demostrada la sustitución correspondiente cuando observemos el algoritmo nuevo, conservemos la operativa y podamos acreditar cero líneas de lógica de negocio modificadas y una ventana de cambio. Una variante cuyo soporte no podamos verificar figurará como pendiente o no ejecutable en ese entorno.

Al finalizar cada ensayo recuperaremos el estado de referencia antes de comenzar el siguiente. Verificaremos la vigencia de las identidades necesarias, la lectura de los datos y la validación de los objetos generados durante el ensayo según corresponda.
