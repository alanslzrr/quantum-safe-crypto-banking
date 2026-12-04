# 0001 · Delimitamos la migración en el núcleo bancario

**Estado** — Adoptada para el diseño, el 4 de diciembre de 2026.

## Contexto y elección

Necesitamos dos entidades que ejecuten operaciones bancarias antes de introducir criptografía poscuántica. Usaremos una instalación multientidad de Apache Fineract con su imagen oficial. Situaremos pasarelas nginx delante de los puntos de acceso y desarrollaremos fuera del núcleo los servicios de identidad, pagos, compensación y gestión de claves. Con esta distribución podremos modificar la política criptográfica en los componentes que controlamos. [Propuesta académica](../resumen.md)

## Alternativa considerada

Modificar la implementación Java permitiría intervenir en conexiones internas de Fineract. Esa alternativa exigiría mantener una versión propia del núcleo y ampliaría el alcance acordado. Conservaremos el núcleo de referencia para que podamos atribuir cada cambio observado a una intervención conocida en nuestro entorno.

## Consecuencias que verificaremos

En la línea base identificaremos, para cada conexión que atraviese una pasarela, el punto de terminación TLS y el tramo que queda detrás. Registraremos por separado como excepciones del inventario: (a) la criptografía interna clásica de Fineract (Java 21 / Spring Security, sin modificar) y (b) su conexión JDBC con PostgreSQL en `core_net`, que circula sin cifrado TLS y cuya protección depende exclusivamente del aislamiento de red dentro de la frontera de confianza. Al presentar el alcance de la migración, acompañaremos el CBOM de una vista de esa frontera y de la captura correspondiente al tramo que hayamos medido. [Arquitectura prevista](../arquitectura/README.md)
