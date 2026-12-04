# QBank

Estudiamos cómo migrar la criptografía de un banco que sigue procesando pagos entre dos entidades. Partiremos de una instalación multientidad de Apache Fineract con criptografía clásica y cambiaremos por etapas el transporte, la identidad de los servicios, las firmas de negocio y la protección de las claves de datos. En cada etapa comprobaremos si se siguen completando las operaciones, qué perfil negocia el cliente heredado y cuánto cuesta el cambio bajo una carga comparable.

**Estado inicial · 4 de diciembre de 2026.** Hemos definido la arquitectura prevista, los criterios de aceptación y la secuencia de trabajo. La primera tarea técnica es validar las capacidades de la imagen de referencia. El despliegue del banco, las pruebas funcionales y las mediciones están pendientes. [Prevalidación del entorno · issue #2](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/2)

## Por dónde empezar

| Si queremos… | Consultamos… |
|---|---|
| Entender la pregunta académica, los cinco objetivos y las exclusiones | [Propuesta de la asignatura](docs/resumen.md) |
| Ubicar los servicios, la frontera de Fineract y una orden interbancaria | [Arquitectura](docs/arquitectura/README.md) y [recorrido de un pago](docs/arquitectura/flujo-pagos.md) |
| Saber qué construiremos a continuación y con qué criterios avanzaremos | [Plan por fases y oleadas](docs/fases/README.md) e [issues del proyecto](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues) |
| Revisar una decisión o la fuente que la sustenta | [Decisiones de arquitectura](docs/decisiones/README.md) y [referencias](docs/referencias/README.md) |
| Preparar una ventana de cambio y conservar su resultado | [Manual de operación](docs/operacion/README.md) y [registro de evidencias](docs/evidencias/README.md) |
| Consultar los avances y preparar la entrega | [Bitácora](docs/seguimiento/README.md) y [memoria académica](docs/memoria.md) |
| Proponer o implementar un cambio | [Guía de contribución](CONTRIBUTING.md) |

## Qué mediremos

Compararemos los modos clásico, híbrido y poscuántico sobre los mismos cinco flujos de negocio. Registraremos los tamaños de claves y firmas, la mediana y el percentil 95 de latencia y las transferencias completadas por segundo. En cada cambio observaremos las operaciones en curso y el comportamiento del cliente heredado. Conservaremos en el inventario los activos que requieran una excepción, incluida la criptografía interna de Fineract y su conexión con la base de datos. Limitaremos las conclusiones de rendimiento y continuidad al entorno local y a la carga que hayamos probado.
