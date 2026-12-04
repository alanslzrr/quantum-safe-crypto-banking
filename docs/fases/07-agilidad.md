# Sustitución de algoritmos por configuración

[Seguimiento de esta fase · issue #9](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/9)

**Estado previsto · 10 de diciembre · OE5.** Partiremos del banco migrado. Para cada sustitución conservaremos la revisión del código de negocio, anotaremos las políticas, claves y certificados que debamos distribuir y mediremos una ventana de cambio. Contrastaremos la configuración declarada con el algoritmo que observemos en el canal o en el objeto.

| Cambio previsto | Qué comprobaremos |
|---|---|
| ML-KEM-768 a ML-KEM-1024 en TLS | Negociaremos el grupo validado en la prevalidación y recogeremos el intercambio observado entre los dos extremos. |
| ML-KEM-768 a ML-KEM-1024 en el KMS | Probaremos una envoltura nueva y recuperaremos datos protegidos con la generación anterior. |
| ML-DSA a SLH-DSA en PKI y CMS | Si las herramientas lo permiten, verificaremos por separado la autenticación mutua con la nueva cadena y un lote firmado con el nuevo algoritmo. Conservaremos ML-DSA para los tokens JWS. |
| ML-KEM a HQC en TLS interno | Ensayaremos la variante experimental entre extremos del laboratorio y documentaremos el grupo y proveedor efectivos o la incompatibilidad observada. |

## Evidencia y criterio de evaluación

Registraremos por cambio la configuración previa y posterior, el inicio y fin de la ventana, las pruebas funcionales y la revisión del código de negocio. Consideraremos demostrada la sustitución correspondiente cuando observemos el algoritmo nuevo, conservemos la operativa y podamos acreditar cero líneas de lógica de negocio modificadas y una ventana de cambio. Una variante cuyo soporte no podamos verificar figurará como pendiente o no ejecutable en ese entorno.

Al finalizar cada ensayo recuperaremos el estado de referencia antes de comenzar el siguiente. Verificaremos la vigencia de las identidades necesarias, la lectura de los datos y la validación de los objetos generados durante el ensayo según corresponda.
