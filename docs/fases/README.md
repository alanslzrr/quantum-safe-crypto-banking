# Plan de trabajo y oleadas de migración

Organizamos el trabajo alrededor de tres estados medibles del mismo banco. Primero estableceremos la línea base clásica. Mediremos el estado híbrido al completar las oleadas de TLS y PKI. Mediremos el estado poscuántico al completar las oleadas de firmas y protección de claves. En cada medición indicaremos los algoritmos efectivos por activo y las excepciones clásicas. Conservaremos el grupo TLS híbrido allí donde corresponda.

Tomamos las fechas del calendario inicial. Cuando ejecutemos una fase registraremos por separado la fecha real, la revisión del repositorio y las evidencias obtenidas. Todas las fichas parten del estado **planificado**. [Propuesta académica](../resumen.md)

| Ficha | Fechas previstas en diciembre de 2026 | Qué esperamos obtener |
|---|---|---|
| [Prevalidación](00-prevalidacion.md) | 4–5 | Matriz de capacidades del contenedor y demostración docente en simulador |
| [Línea base clásica](01-linea-base.md) | 4–7 | Dos entidades operativas, cinco flujos verificados y mediciones clásicas |
| [Inventario y riesgo](02-inventario.md) | 6–7 | CBOM inicial cotejado, prioridades y excepciones identificadas |
| [Oleada 1 · TLS híbrido](03-tls-hibrido.md) | 8 | Evidencia del grupo negociado y de la conexión del cliente heredado |
| [Oleada 2 · PKI interna y mTLS](04-pki-interna.md) | 8 | Autenticación mutua con ML-DSA y mediciones del estado híbrido |
| [Oleada 3 · Firmas](05-firmas.md) | 9 | Verificación de pagos, lotes y tokens durante el cambio de firma |
| [Oleada 4 · Protección de claves](06-proteccion-claves.md) | 9 | Lectura de datos anteriores y nuevos, CBOM final y medición poscuántica |
| [Cripto-agilidad](07-agilidad.md) | 10 | Evidencia de sustitución por configuración y límites del entorno |
| [Evaluación y cierre](08-evaluacion-cierre.md) | 10–11 | Memoria, mediciones comparadas, manual operativo, panel y presentación |

## Cómo decidiremos si avanzamos

Antes de cada oleada identificaremos el último estado validado y la parte del despliegue que recibirá primero el cambio. Mantendremos carga desde antes de activar el canario hasta después de extenderlo. Registraremos los instantes de cambio, cuántas transacciones se iniciaron, cuántas terminaron correctamente y cuáles quedaron pendientes o fallaron. Conciliaremos los identificadores y movimientos de las operaciones en curso para poder detectar pérdidas o duplicados.

Avanzaremos cuando superemos las pruebas de los cinco flujos, observemos cero transacciones fallidas durante el cambio, expliquemos el resultado de todas las operaciones iniciadas y comprobemos que el cliente heredado siguió operando. Si falla alguna comprobación, detendremos la extensión, restauraremos la política anterior y repetiremos las pruebas de continuidad y la comprobación específica de la ficha. Conservaremos las operaciones ya aceptadas.
