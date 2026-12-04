# Cómo contribuimos a QBank

Abrimos una issue antes de implementar o documentar un cambio. En ella acordamos qué problema queremos resolver y qué observación nos permitirá darlo por resuelto. Si ya hay una issue con ese alcance, trabajamos sobre ella. Las issues de fase agrupan el trabajo y nos sirven para localizar las dependencias.

## De la issue a la revisión

1. **Delimitamos el cambio.** Indicamos la fase, el objetivo académico y los criterios de aceptación. Para una incidencia añadimos el entorno, el resultado esperado y el observado. Usamos las etiquetas `fase`, `oleada`, `implementación`, `incidencia`, `documentación` y `validación` según corresponda.
2. **Creamos una rama desde la última versión de `main`.** Elegimos un nombre técnico breve en minúsculas, con guiones y sin prefijo, como `inventario-tls`.
3. **Preparamos commits revisables.** Usamos `tipo(alcance): descripción`. Por ejemplo, `docs(pki): define la validación de la cadena interna`. Elegimos entre `feat`, `fix`, `refactor`, `perf`, `test`, `build`, `ci`, `docs` y `chore`. Separamos responsabilidades y, cuando se puedan revisar por separado, procuramos agrupar hasta tres archivos por commit. Comprobamos la identidad Git personal y conservamos los hooks configurados.
4. **Abrimos la PR contra `main`.** Explicamos el resultado, su motivación, las decisiones relevantes y cómo lo comprobamos. Incluimos un diagrama Mermaid cuando permita entender un cambio de flujo, de estado o de frontera de confianza. Enumeramos los commits en orden y distinguimos los resultados observados de las pruebas pendientes.
5. **Vinculamos la PR con la issue.** Escribimos `Closes #123` si la PR satisface todos sus criterios. Si solo aporta una parte, usamos `Refs #123` y conservamos abierta la issue. Al revisar comprobamos el vínculo, las evidencias y los cambios que necesitará aplicar la siguiente persona.

Podemos abrir un borrador para contrastar una decisión antes de terminar la implementación. Aplicamos estas reglas durante la revisión ordinaria. Mantenemos la posibilidad de fusionar sin exigir un número mínimo de aprobaciones ni comprobaciones automáticas.

## Qué documentación acompaña al cambio

- Si modificamos el intercambio entre dos servicios, actualizamos el [diagrama y la descripción de sus responsabilidades](docs/arquitectura/README.md).
- Si elegimos entre alternativas con consecuencias para otra fase, registramos el motivo en las [decisiones de arquitectura](docs/decisiones/README.md).
- Si ejecutamos una prueba, relacionamos la [ficha de fase](docs/fases/README.md) con la revisión de Git, la configuración, el resultado y las [evidencias](docs/evidencias/README.md).
- Si alcanzamos un hito, lo anotamos en el [seguimiento](docs/seguimiento/README.md) y trasladamos a la [memoria](docs/memoria.md) las conclusiones que ya podamos sostener.
