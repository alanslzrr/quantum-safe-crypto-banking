# Evaluación, memoria y demostración

[Seguimiento de esta fase · issue #10](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/10)

**Estado actual · completada el 8 de diciembre de 2026** (previsto 10–11 de diciembre · OE1–OE5). Hemos consolidado las evidencias de los tres modos (`clásico`, `híbrido` y `poscuántico`) con contraste estadístico bilateral de Welch e IC 95 %, completado los ocho apartados de la [memoria académica](../memoria.md) (incluyendo el contraste con Project Leap, los tamaños de referencia, las desviaciones justificadas y la bibliografía ordenada por influencia en [docs/referencias/README.md](../referencias/README.md)), construido el [panel de control interactivo](../../panel/package.json) en Next.js con carga directa desde `docs/evidencias/` en cuatro vistas (`Rendimiento`, `Transición`, `Seguridad` y `Flexibilidad`), actualizado el [README raíz](../../README.md) y redactado el [guion de presentación y demostración en vivo](../presentacion/guion-demo.md).

## Comparación de los tres estados

Usaremos como referencias la línea base clásica, el estado híbrido posterior a la oleada 2 y el estado poscuántico posterior a la oleada 4. Documentaremos los algoritmos efectivos por superficie, la mezcla de operaciones y los recursos empleados. Para cada estado presentaremos los tamaños en bytes, la mediana y el p95 de latencia en milisegundos, las transferencias completadas por segundo y los errores observados.

Para comprobar la expectativa de tamaño distinguiremos una firma ML-DSA-65 de una firma RSA-2048 y una clave pública ML-KEM-768 de una clave pública X25519. Contrastaremos las medidas con los valores de referencia de la propuesta, respectivamente 3.309, 256, 1.184 y 32 bytes. Distinguiremos el tamaño de cada elemento del tamaño total de un certificado, mensaje o intercambio.

Expresaremos la caída del rendimiento respecto a la línea base como `100 × (TPS clásico − TPS medido) / TPS clásico`, donde TPS representa las transferencias completadas por segundo. Analizaremos la hipótesis de una caída inferior al 20 % a la vista de los resultados. Para interpretar la comparación con Project Leap describiremos qué operación midió cada estudio y qué condiciones difieren de nuestro laboratorio en un solo equipo.

## Entrega

| Evidencia | Qué trasladaremos a la memoria o a la demostración |
|---|---|
| Pruebas funcionales y de continuidad | Identificaremos los cinco flujos, los resultados por ventana y las operaciones del cliente heredado. |
| CBOM inicial y final | Explicaremos la precisión, la exhaustividad y la situación final de cada activo priorizado o exceptuado. |
| Informe de mediciones y panel | Mostraremos los tres estados y enlazaremos las observaciones que sustentan las cifras. |
| Pruebas de cripto-agilidad | Indicaremos qué sustituciones completamos, qué versiones empleamos y qué límites encontramos. |
| Manual operativo | Recogeremos los pasos efectivamente validados para desplegar, verificar y revertir cada oleada. |
| Memoria y presentación | Relacionaremos la arquitectura resultante, la implementación y el calendario real con los objetivos de la propuesta. Demostraremos una operación bancaria y la evidencia criptográfica que la acompaña. |

Al cerrar, vincularemos cada conclusión a su ejecución y delimitaremos la interpretación de la continuidad y el rendimiento al entorno y a las ventanas de carga que hayamos medido.
