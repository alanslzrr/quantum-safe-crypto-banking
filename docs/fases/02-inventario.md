# Inventario criptográfico y prioridad de migración

[Seguimiento de esta fase · issue #4](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/4)

**Estado actual · completada el 4 de diciembre de 2026** (previsto 6–7 de diciembre · OE2). Hemos congelado el inventario manual de referencia en CycloneDX 1.6 (18 activos), ejecutado el descubrimiento multi-capa desglosando herramientas de terceros (`CBOMkit-theia`, `pqaudit 0.4.0`) frente a scripts propios (`docker inspect`, tráfico TLS/mTLS real y AST Python), medido precisión principal (`73,91 %` bruta / `89,47 %` separando 4 activos PQC latentes) y exhaustividad (`100 %` en los 8 activos de prioridad alta), y evaluado la prioridad con Europol (2026) y sensibilidad Mosca (`Z = 5, 10, 15` años). [Evidencia y CBOM inicial](../evidencias/2026-12-04-cbom-inicial/README.md)

## Cómo cotejaremos el CBOM

1. Levantaremos un inventario manual con el servicio, la función del activo, el algoritmo y la ubicación o conexión donde se usa. Esta lista será nuestra referencia para evaluar la detección.
2. Contrastaremos el código y la configuración con el tráfico de los cinco flujos. Consolidaremos los hallazgos en un CBOM CycloneDX y distinguiremos los algoritmos configurados de los observados durante la negociación.
3. Emparejaremos los hallazgos automáticos y manuales por activo y lugar de uso. Calcularemos la precisión como la proporción de detecciones correctas sobre el total detectado y la exhaustividad como la proporción de activos de referencia que detectamos. Publicaremos los recuentos que sustentan ambas proporciones.
4. Asignaremos la prioridad con la matriz riesgo–tiempo de la propuesta. Para los activos que protegen confidencialidad, explicaremos qué supuestos usamos al comparar la vida útil del secreto más el tiempo de migración con el horizonte cuántico estimado de Mosca.

## Condición de salida

Deberemos detectar el 100 % de los activos de prioridad alta del inventario manual. Vincularemos cada activo priorizado a su oleada o a una excepción motivada. Identificaremos explícitamente la conexión de Fineract con su base de datos, la criptografía interna del núcleo y la ruta que necesita el cliente heredado. Conservaremos el CBOM inicial, el cotejo y las prioridades para contrastarlos con el inventario final.
