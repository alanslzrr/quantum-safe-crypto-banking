# Memoria de QBank

**Computación Cuántica y Natural · Diciembre de 2026**

**Autores:** Alan Salazar, Yago Ramos Sanchez y Alvaro Iglesias González

## 1 Introducción

Estudiamos cómo migrar la criptografía de clave pública de dos entidades bancarias que deben seguir procesando operaciones durante el cambio. Partimos de la propuesta acordada para la asignatura. En esta primera versión hemos definido qué construiremos, dónde situaremos la frontera de la migración y con qué pruebas evaluaremos los cinco objetivos. Al cierre recogeremos aquí los resultados alcanzados y explicaremos las diferencias respecto a la propuesta. [Resumen de la asignatura](resumen.md)

## 2 Alcance

Hemos documentado el diseño y los criterios de aceptación. El alcance experimental previsto comprende una simulación didáctica de Shor con enteros pequeños, un banco clásico con cinco flujos de negocio, el inventario de sus activos, cuatro oleadas de migración y la evaluación de costes y cripto-agilidad. Al cerrar cada fase incorporaremos el trabajo realizado y su evidencia.

Situamos la criptografía interna de Apache Fineract y su conexión con la base de datos dentro de la frontera de confianza y las identificaremos en el inventario como excepciones. Dejamos fuera los certificados públicos de cara al cliente final, los HSM físicos, los terminales de punto de venta y las tarjetas EMV. Limitaremos las conclusiones de continuidad y rendimiento a las condiciones de carga y al equipo utilizados.

## 3 Planificación

Conservamos las fechas acordadas para poder compararlas con las efectivas. Al cerrar cada hito consignaremos el intervalo real, la evidencia y, si procede, el motivo de la desviación.

| Hito | Fecha prevista en 2026 | Fecha efectiva | Evidencia disponible |
|---|---|---|---|
| Propuesta académica | Hasta el 3 de diciembre | 3 de diciembre (en repositorio el 4 de diciembre) | [Propuesta](resumen.md) |
| Prevalidación, simulación y despliegue clásico | 4–5 de diciembre | Pendiente | Pendiente |
| Cinco flujos, medición clásica e inventario | 6–7 de diciembre | Pendiente | Pendiente |
| Oleadas 1 y 2, medición híbrida | 8 de diciembre | Pendiente | Pendiente |
| Oleadas 3 y 4, medición poscuántica | 9 de diciembre | Pendiente | Pendiente |
| Cripto-agilidad, repeticiones y cierre documental | 10 de diciembre | Pendiente | Pendiente |
| Demostración y entrega | 11 de diciembre | Pendiente | Pendiente |

## 4 Metodología y enfoque técnico

Partiremos de la línea base clásica. Inventariaremos los activos, priorizaremos su migración, aplicaremos los cambios en un despliegue canario y verificaremos cada oleada antes de extenderla. Registraremos las versiones efectivas y los cambios de método junto a los resultados.

| Aspecto | Opción |
|---|---|
| Plataformas y SDK | Prevemos Apache Fineract, pasarelas nginx, OpenSSL 3.6.x, pyca/cryptography ≥ 48 y PennyLane. Evaluaremos liboqs y oqs-provider para el ensayo con HQC. Usaremos CycloneDX como formato de inventario y evaluaremos CBOMkit para el análisis del código. |
| Lenguajes y entorno | Planteamos servicios propios en Python 3.12 con FastAPI, núcleo en Java 21 y despliegue local con Docker Compose. Contrastaremos la negociación TLS en Wireshark y seleccionaremos k6 o Locust para generar carga. |
| Evaluación | Comprobaremos los cinco flujos, el funcionamiento del cliente heredado, la cobertura del inventario y los cambios por configuración. Compararemos tamaños, medianas, percentiles 95 y transferencias por segundo entre los modos clásico, híbrido y poscuántico. |
| Entregables | Prepararemos el repositorio de QBank, los inventarios anterior y posterior, el informe de mediciones, el manual operativo, el panel, la memoria y la presentación con demostración. |

## 5 Arquitectura

En el siguiente diagrama mostramos las responsabilidades principales del diseño previsto. Al cerrar la implementación lo ajustaremos a la topología desplegada e identificaremos la revisión de código que permite reproducirla.

```mermaid
flowchart LR
    C["Clientes de prueba y cliente heredado"] --> G["Pasarelas de las entidades"]
    G --> I["Identidad"]
    G --> P["Pagos ISO 20022"]
    P --> F["Núcleo Fineract con dos entidades"]
    P --> L["Cámara de compensación y liquidación"]
    subgraph T["Frontera de confianza del núcleo"]
        F --> D["Base de datos"]
    end
```

Con las pasarelas podremos cambiar la protección del transporte conservando la imagen oficial de Fineract. Con la PKI interna estableceremos las identidades de los servicios y con el KMS gestionaremos las claves de datos. Distinguiremos la autenticación del canal de la verificación de una orden de pago o un lote firmado. [Diagramas y límites de confianza](arquitectura/README.md)

## 6 Implementación

Documentaremos cada componente a partir de la revisión en la que funcione por primera vez. Para las oleadas explicaremos qué configuración modificamos, qué activos conservamos por compatibilidad y cómo verificamos que seguían siendo utilizables los mensajes o datos previos. En esta versión recogemos la secuencia de implementación prevista. [Fichas de las fases](fases/README.md)

| Etapa | Implementación que documentaremos |
|---|---|
| Preparación | Entorno de referencia, compatibilidad de las herramientas y simulación didáctica. |
| Banco clásico e inventario | Alta de cliente, saldo, transferencias internas e interbancarias y liquidación por lotes. Inventario manual y automático. |
| Oleadas 1 y 2 | Negociación de X25519MLKEM768 en TLS 1.3 y autenticación mutua con la PKI interna y certificados ML-DSA. |
| Oleadas 3 y 4 | Firmas de pagos, lotes y tokens con ML-DSA. Protección de las claves de datos mediante ML-KEM. |
| Cripto-agilidad | Cambio de parámetros o familias mediante configuración y registro de las combinaciones soportadas. |

## 7 Resultados

Todavía no disponemos de mediciones de QBank. Completaremos esta tabla con la evidencia de cada ejecución, incluida la de las pruebas que hayan fallado. [Registro de evidencias](evidencias/README.md)

| Objetivo | Análisis que incorporaremos | Resultado observado |
|---|---|---|
| OE1 | Pruebas superadas sobre el total, con desglose de los cinco flujos. | Pendiente |
| OE2 | Precisión y exhaustividad del CBOM frente al inventario manual, con desglose de los activos de prioridad alta. | Pendiente |
| OE3 | Activos migrados y excepciones justificadas. Operaciones intentadas y fallidas por ventana de cambio y resultado del cliente heredado. | Pendiente |
| OE4 | Tamaños en bytes, latencias mediana y p95 en milisegundos y transferencias completadas por segundo bajo la misma carga para los tres modos. | Pendiente |
| OE5 | Sustituciones ensayadas, ventanas empleadas y líneas de lógica de negocio modificadas. Compatibilidad con claves y firmas anteriores. | Pendiente |

Al interpretar OE4, contrastaremos la hipótesis de una caída inferior al 20 % en transferencias por segundo con el valor medido frente a la línea base. Para relacionar nuestros resultados con Project Leap identificaremos primero la operación, la métrica y el entorno de cada estudio.

## 8 Bibliografía

Recogemos las fuentes de la propuesta en el registro bibliográfico, con un orden inicial de influencia y su aplicación prevista. En la entrega ordenaremos las referencias según su contribución efectiva, identificaremos qué decisiones o resultados se apoyan en cada una e incluiremos las fuentes consultadas que finalmente hayamos descartado. [Bibliografía y registro de descartes](referencias/README.md)
