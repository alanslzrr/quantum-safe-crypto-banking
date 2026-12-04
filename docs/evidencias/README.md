# Registro de evidencias

Aquí reuniremos los resultados que permiten reproducir las afirmaciones de la memoria. Por ahora hemos definido qué recogeremos. Abriremos el primer registro cuando ejecutemos una prueba e incorporaremos tanto los resultados favorables como los fallos que motiven una reversión.

## Cómo documentaremos una ejecución

Para cada ejecución crearemos una carpeta con la fecha y una descripción de la prueba. En ella guardaremos los resultados y una ficha con los siguientes datos.

| Dato | Qué recogeremos |
|---|---|
| Pregunta | Objetivo, fase, activo y criterio de aceptación que sometemos a prueba. |
| Procedencia | Fecha y hora, zona horaria, revisión Git probada e issue correspondiente. Identificaremos la imagen y las versiones de las herramientas que influyen en la medición. |
| Condiciones | Equipo, recursos asignados, política criptográfica y modo. Para carga indicaremos duración, concurrencia, operaciones y muestra observada. |
| Reproducción | Datos sintéticos de entrada, preparación, orden de ejecución y comandos utilizados. |
| Observación | Resultado esperado, resultado obtenido con sus unidades y enlace al fichero de salida. Si una ejecución falla, explicaremos en qué punto y qué efecto observamos. |
| Decisión | Anotaremos si damos el criterio por cumplido, repetimos la prueba o revertimos. Enlazaremos la repetición o la evidencia de recuperación. |

## Evidencias que necesitaremos

| Objetivo | Artefactos que recogeremos |
|---|---|
| OE1 · Operación clásica | Informe de los cinco flujos con identificadores de prueba, recuento de casos, estados finales y saldos de prueba cuando correspondan. |
| OE2 · Inventario | CBOM, inventario manual y cotejo por activo. Identificaremos coincidencias, omisiones y detecciones incorrectas, con su prioridad. |
| OE3 · Continuidad | Intervalo de cada cambio, recuento de operaciones intentadas, completadas y fallidas, resultado del cliente heredado, evidencia del algoritmo efectivo y excepciones justificadas. Conservaremos el CBOM posterior para compararlo con la línea base. |
| OE4 · Coste | Tamaños del mismo tipo de objeto y muestras de latencia y transferencias para los tres modos. Conservaremos las condiciones de carga y el cálculo de las estadísticas. |
| OE5 · Cripto-agilidad | Diferencias de configuración y revisión del código de negocio, combinaciones ensayadas, duración de cada ventana y pruebas sobre los artefactos previos. |

Cuando necesitemos acreditar una negociación TLS, conservaremos el grupo acordado, los extremos de prueba y la versión de protocolo. En las capturas y salidas que publiquemos utilizaremos identificadores de prueba y excluiremos claves privadas, tokens de sesión y credenciales.
