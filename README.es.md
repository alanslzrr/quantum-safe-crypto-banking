# QBank: migración poscuántica de un sistema bancario

[English](README.md) · Español

[![Licencia: Apache-2.0](https://img.shields.io/badge/licencia-Apache--2.0-blue)](LICENSE)

**Cómo migrar un banco a criptografía poscuántica sin detener el servicio ni reescribir su núcleo.**

[Presentación del proyecto](https://alansalazar.com/es/projects/qbank/1)

QBank es un banco de referencia construido sobre [Apache Fineract](https://fineract.apache.org/) que modela dos entidades bancarias, transferencias entre ellas, cámara de compensación y un cliente con software antiguo. Su propósito es mostrar, con pruebas reproducibles, cómo pasar de la criptografía clásica a los nuevos estándares resistentes a la computación cuántica de forma gradual, segura y medible.

![Vista de rendimiento del panel: 19,02 transferencias por segundo, latencia mediana de 101,94 ms, conexión interna nueva en 1,624 ms, rendimiento de los tres estados en cinco corridas, latencia por operación y aumento de tamaño de cada objeto criptográfico](docs/images/panel-rendimiento.png)

*Vista de rendimiento del panel, que lee los ficheros de medición de este repositorio.*

---

## El problema que resuelve

Hoy la banca protege sus comunicaciones, firmas de pagos y claves internas con algoritmos clásicos como RSA o criptografía de curva elíptica. Un ordenador cuántico con suficiente capacidad podrá romper esa protección.

El riesgo no empieza cuando exista ese ordenador, sino **ahora mismo**: un atacante puede capturar tráfico cifrado o copias de seguridad hoy y guardarlos para descifrarlos en el futuro (*cosechar hoy, descifrar mañana*). El [inventario de QBank](docs/evidencias/2026-12-04-cbom-inicial/README.md) asigna entre **5 y 10 años** de protección a todos los usos de clave pública salvo los tokens de sesión, por lo que esperar a que la amenaza sea inmediata ya sería tarde.

## Qué aporta QBank

Aunque ya existen algoritmos resistentes a ordenadores cuánticos estandarizados por el NIST (**ML-KEM**, FIPS 203, para establecer claves y **ML-DSA**, FIPS 204, para firmas digitales), trasladarlos a un banco real presenta tres obstáculos prácticos:

- **No se puede parar el servicio** para actualizar toda la infraestructura a la vez.
- **No es viable reescribir el núcleo bancario**, que suele ser software consolidado y crítico.
- **No todos los clientes actualizan al mismo ritmo**: el banco debe convivir con sistemas antiguos durante años.

QBank aborda esos tres obstáculos con una **hoja de ruta ejecutable de principio a fin**:

1. **Aísla el cambio sin tocar el núcleo contable:** Apache Fineract y su base de datos permanecen intactos; la seguridad criptográfica se gestiona en las pasarelas y servicios que rodean al núcleo.
2. **Aplica la migración por etapas bajo carga continua:** las tres primeras etapas empiezan por una entidad, se verifica que todo siga funcionando sin descuadres contables y solo después se extienden al resto. En las cuatro se ensaya la vuelta atrás.
3. **Mide el impacto real de forma honesta:** compara el mismo banco en tres momentos —clásico, intermedio y poscuántico— para separar qué cambia de verdad (el tamaño de los mensajes y el coste de abrir cada conexión) de lo que apenas se nota (la velocidad percibida por el usuario).
4. **Prepara al banco para cambios futuros:** demuestra que el sistema puede sustituir algoritmos por otros de respaldo cambiando únicamente su configuración, sin modificar el código de negocio.

---

## La migración paso a paso

Para evitar riesgos, la transición se organiza en un orden progresivo: primero se conoce el punto de partida y después se protege el sistema desde fuera hacia dentro.

1. **Diagnóstico e inventario:** antes de cambiar nada, se cataloga qué criptografía usa cada componente y cuáles son los puntos más urgentes según cuánto tiempo deben permanecer protegidos los datos.
2. **Etapa 1 · Conexiones de red:** se protegen las comunicaciones externas e internas con intercambio de claves híbrido (`ML-KEM`), manteniendo compatibilidad para que los clientes con software antiguo puedan seguir operando sin errores.
3. **Etapa 2 · Identidad entre servicios:** se renuevan los certificados internos con los que los servicios del banco se autentican entre sí, pasando a firmas poscuánticas (`ML-DSA`) mediante convivencia temporal entre certificados antiguos y nuevos.
4. **Etapa 3 · Firmas de sesiones y pagos:** las sesiones de usuario, las órdenes de transferencia y los lotes de compensación pasan a firmarse con criptografía poscuántica, bloqueando intentos de degradar la seguridad a algoritmos antiguos.
5. **Etapa 4 · Protección de datos almacenados:** el gestor de claves pasa a proteger los datos sensibles con `ML-KEM` y actualiza progresivamente los registros históricos sin interrumpir las operaciones en curso.
6. **Prueba de flexibilidad:** una vez completada la migración, se ensaya el cambio a algoritmos de mayor nivel de seguridad o de familias matemáticas distintas tocando únicamente configuración: `ML-KEM-1024`, `SLH-DSA` (FIPS 205) y `HQC`. Este último fue [seleccionado por el NIST para su estandarización](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) el 11 de marzo de 2025 y no tiene un FIPS publicado; se prueba con una implementación experimental y fuera del banco.

---

## Principales conclusiones

Todos los resultados proceden de ejecuciones registradas en el repositorio, realizadas el 4 y el 6 de diciembre de 2026 en un solo equipo ([condiciones](docs/evidencias/2026-12-04-linea-base/README.md)):

- **Cero cortes y cero descuadres contables:** durante las cuatro etapas de transición, vueltas atrás incluidas, se procesaron **7.081 operaciones bajo carga continua** con **0 fallos** y **0,00 EUR** de discrepancia contable. El cliente antiguo completó sus 1.516 operaciones y se rechazaron **14 de 14** pruebas negativas (credenciales no válidas, manipulación y rebaja de algoritmo).
- **La velocidad percibida apenas cambia:** el rendimiento medio pasó de **19,48** a **19,02 transferencias por segundo** (`−2,4 %`; intervalo de confianza del 95 %: de `−5,2 %` a `+0,4 %`; `p = 0,085`). La diferencia no es estadísticamente significativa, aunque con cinco corridas por estado la potencia del contraste es limitada.
- **El estado híbrido sí fue más lento:** el rendimiento bajó un `6,6 %`, diferencia significativa tras la corrección de Bonferroni (`p = 0,021`) que el estado poscuántico no reproduce. La causa más plausible es la variación entre sesiones de Fineract y PostgreSQL, pero no se ha comprobado repitiendo las sesiones.
- **El coste está en el tamaño y en las conexiones nuevas:** los objetos criptográficos crecen entre **2,22 veces** (sobres del gestor de claves) y **51,7 veces** (firmas de pagos y sesiones), y abrir una conexión interna nueva tarda un **65,4 %** más.
- **No basta con los escáneres automáticos actuales:** las dos herramientas de terceros detectaron 7 de los 18 activos y 4 de los 8 prioritarios, y `CBOMkit-theia` no leyó ninguno de los 10 certificados poscuánticos. Al combinarlas con la inspección propia de código, configuración y tráfico se detectaron 17 de 18 y los 8 prioritarios.
- **Cambiar de algoritmo no requiere reescribir el banco:** las cuatro sustituciones ensayadas en el banco se aplicaron en **entre 0,07 y 2,04 segundos** sin modificar ninguna línea de los servicios. `HQC` se probó en un par de *proxies* aislado y exige reiniciar el proceso. OpenSSL 3.6.5 no admite certificados hoja `SLH-DSA` en TLS 1.3, por lo que solo se sustituyó la autoridad raíz.

| Métrica | Clásico | Híbrido (etapas 1 y 2) | Poscuántico (etapas 1 a 4) | Poscuántico frente a clásico |
|---|---:|---:|---:|---:|
| Transferencias por segundo, media ± DE | 19,48 ± 0,41 | 18,18 ± 0,64 | 19,02 ± 0,32 | −2,4 % |
| Latencia de todas las operaciones, p50 / p95 (ms) | 102,26 / 256,83 | 108,19 / 275,72 | 101,94 / 261,41 | −0,3 % / +1,8 % |
| Transferencia interbancaria, p50 (ms) | 190,27 | 201,84 | 198,79 | +4,5 % |
| Cierre y liquidación de lote, p50 (ms) | 593,81 | 637,45 | 592,21 | −0,3 % |
| Conexión TLS externa nueva, p50 (ms) | 0,612 | 0,663 | 0,680 | **+11,1 %** |
| Conexión mTLS interna nueva, p50 / p95 (ms) | 0,982 / 1,143 | 1,615 / 2,732 | 1,624 / 2,743 | **+65,4 % / +140,0 %** |
| Errores | 0 | 0 | 0 | |
| Fuente | [JSON](docs/evidencias/2026-12-04-linea-base/medicion-clasica.json) | [JSON](docs/evidencias/2026-12-06-oleada2-pki-interna/medicion-hibrida.json) | [JSON](docs/evidencias/2026-12-06-oleada4-kms/medicion-poscuantica.json) | |

El cierre de lotes varía entre sesiones: otra serie de 30 lotes firmados con ML-DSA-65, medida tras la etapa 3, dio una mediana de [895,78 ms](docs/evidencias/2026-12-06-oleada3-firmas/cms-mldsa-30lotes.json). Las tablas de continuidad, tamaños, inventario y sustitución de algoritmos, con el fichero de origen de cada cifra, están en el [README en inglés](README.md#results) y en el [registro de evidencias](docs/evidencias/README.md).

![Vista de transición del panel: 7.081 operaciones sin fallos, descuadre de cero euros, 14 de 14 pruebas negativas rechazadas, operaciones por etapa y 992 sobres protegidos con ML-KEM-768](docs/images/panel-transicion.png)

*Vista de transición: operaciones, órdenes liquidadas y fallos por etapa, y estado de los sobres del gestor de claves tras la etapa 4.*

![Vista de flexibilidad del panel: tiempo de conexión y tamaño de clave con ML-KEM-768, ML-KEM-1024 y HQC, y tabla con los cinco ensayos de sustitución](docs/images/panel-flexibilidad.png)

*Vista de flexibilidad: coste de cada algoritmo de intercambio de claves en el ensayo aislado y resultado de los cinco ensayos de sustitución.*

---

## Arquitectura del banco de referencia

El banco divide claramente el acceso externo, los servicios que aplican las reglas de seguridad y el núcleo contable que gestiona cuentas y saldos:

```mermaid
flowchart LR
  Modern["Cliente con ML-KEM"]
  Legacy["Cliente antiguo<br/>solo X25519"]

  subgraph Edge["Publicado en 127.0.0.1"]
    GW["Pasarelas nginx<br/>entidad A :8443<br/>entidad B :8444"]
  end

  subgraph Internal["Red interna, mTLS entre sidecars nginx"]
    ID["Identidad<br/>tokens de sesión (JWS)"]
    PAY["Pagos A y B<br/>órdenes pacs.008"]
    CLR["Compensación<br/>lotes firmados (CMS)"]
    KMS["Gestor de claves (KMS)<br/>cifrado en sobre"]
  end

  subgraph Core["Núcleo bancario sin modificar"]
    FIN["Apache Fineract<br/>dos entidades"]
    DB[("PostgreSQL")]
  end

  Modern -->|"X25519MLKEM768"| GW
  Legacy -->|"X25519"| GW
  GW -->|"petición de token"| ID
  GW -->|"operaciones de cliente"| PAY
  PAY -->|"claves públicas"| ID
  PAY <-->|"órdenes y lotes"| CLR
  PAY --> KMS
  CLR --> KMS
  PAY -->|"HTTP"| FIN
  FIN -->|"JDBC"| DB
```

Las pasarelas solo publican las rutas de cliente, la emisión de tokens, las claves públicas y el estado de salud. El registro de órdenes, el cierre de lotes y las operaciones del gestor de claves se invocan únicamente por la red interna ([rutas publicadas](docs/arquitectura/README.md#rutas-publicadas-y-operaciones-internas)).

---

## Cómo explorar y ejecutar QBank

### 1. Ver los resultados en el panel interactivo (opción más rápida)

El repositorio incluye un panel visual que lee directamente los resultados medidos del proyecto, sin necesidad de Docker ni, una vez instaladas sus dependencias, de conexión a Internet. Requiere Node.js 20 o posterior y se abre en `http://127.0.0.1:3000`. Está organizado en cuatro vistas: **Rendimiento**, **Transición**, **Seguridad** y **Flexibilidad**.

```bash
cd panel
npm ci
npm run dev -- --hostname 127.0.0.1
```

### 2. Ejecutar el banco completo en local (Docker)

Los comandos siguientes levantan las dos entidades, las pasarelas y los servicios, y verifican los flujos completos (incluido el cliente antiguo). La primera construcción compila OpenSSL, liboqs, oqs-provider y nginx. Se ejecutan desde la raíz del repositorio y suponen que el directorio se llama `quantum-safe-crypto-banking`, porque Compose deriva de él los nombres de la red y del volumen:

```bash
# 1. Construir las imágenes base con soporte poscuántico
docker build -f infra/referencia/Dockerfile -t qbank-referencia:0.1 .
docker build -f infra/servicios/Dockerfile -t qbank-servicio:0.1 .

# 2. Arrancar toda la infraestructura e inicializar las dos entidades
docker compose up -d
./infra/fineract/bootstrap_tenants.sh

# 3. Ejecutar la batería de verificación de flujos bancarios
docker run --rm --network quantum-safe-crypto-banking_qbank_net \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro -v "$PWD:/work:ro" \
  qbank-servicio:0.1 python3 /work/pruebas/test_flujos_linea_base.py

# 4. Comprobar que las pasarelas no publican operaciones internas ni emiten tokens sin credenciales
docker run --rm --network quantum-safe-crypto-banking_qbank_net \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro -v "$PWD:/work:ro" \
  qbank-servicio:0.1 python3 /work/pruebas/test_rutas_externas.py
```

El primer arranque migra la base de datos de la segunda entidad y puede tardar varios minutos; si `bootstrap_tenants.sh` indica que se agotó el tiempo de espera, vuelve a ejecutarlo.

Las pasarelas escuchan solo en `127.0.0.1` (puertos `8443` y `8444`). El perfil por defecto de [compose.yaml](compose.yaml) es el poscuántico. Las credenciales de cliente incluidas en el código son de laboratorio.

La última ejecución registrada, del 24 de diciembre de 2026, superó 6 de 6 comprobaciones funcionales y 64 de 64 de rutas en los perfiles clásico y poscuántico ([resultados](docs/evidencias/2026-12-24-rutas-externas/README.md)). La prueba de rutas tiene ahora 70 comprobaciones; las seis añadidas después se verificaron por separado, sobre la configuración de la pasarela con servicios simulados. El repositorio no tiene integración continua ni pruebas unitarias de los servicios. Los siguientes scripts de `herramientas/` escriben en rutas fijas de `docs/evidencias/` y sobrescriben los resultados publicados: `ejecutar_oleada1.sh` a `ejecutar_oleada4.sh`, `ejecutar_oe5_agilidad.py`, `ensayar_hqc_aislado.py`, `pruebas_seguridad_oleada3.py` y `pruebas_seguridad_oleada4.py`.

---

## Limitaciones

- **Alcance de las mediciones.** Un solo equipo, datos sintéticos, cuatro clientes concurrentes y una red Docker local. Las ventanas de carga duran entre 48 y 81 segundos por etapa. Las cifras no representan la capacidad de un entorno de producción ni el efecto de los mensajes más grandes en una red real.
- **Criptografía clásica restante.** Los certificados de las pasarelas usan RSA-2048 y las pasarelas aceptan X25519 para el cliente antiguo. La criptografía interna de Fineract no cambia y su conexión con PostgreSQL no va cifrada. Son las cuatro excepciones del inventario.
- **Tramo sin cifrar hacia el núcleo.** Los servicios de pagos llaman a Fineract por HTTP, con sus credenciales por defecto, dentro de la red Docker. El inventario no recoge esta conexión.
- **Protección de claves.** No hay módulo de seguridad hardware. Las claves del gestor, de los tokens y de las órdenes de pago solo existen en la memoria de cada proceso: reiniciar el gestor genera claves nuevas y deja ilegibles los sobres anteriores. Las claves privadas de la PKI están en un volumen que montan todos los servicios.
- **Protección frente a rebajas.** Las reglas que rechazan firmas ES256 nuevas se aplican en ejecución con [aplicar_firmas_vivo.sh](herramientas/aplicar_firmas_vivo.sh) y no se guardan. Tras un arranque limpio, los verificadores aceptan ES256 y ML-DSA-65.
- **Autorización interna.** Cualquier certificado válido de la PKI interna puede registrar órdenes, cerrar lotes o usar el gestor de claves; los servicios no distinguen quién los invoca. Solo las rutas de administración están restringidas, a las peticiones locales de cada contenedor.
- **Cifras publicadas y código actual.** Las mediciones son anteriores a los cambios del 24 de diciembre de 2026, que cerraron las rutas internas en las pasarelas e hicieron obligatorias las credenciales de cliente. El cierre de lotes se midió a través de una pasarela y ahora usa un recorrido directo con un salto TLS menos, por lo que los valores nuevos no son directamente comparables. La revisión `aa44299` reproduce el recorrido original.
- **Mensajes de pago.** Las órdenes `pacs.008` contienen un conjunto reducido de campos y no se validan contra el esquema ISO 20022.

---

## Estructura del repositorio y documentación

| Carpeta / Documento | Qué encontrarás |
|---|---|
| [Panel de control (`panel/`)](panel/package.json) | Aplicación web interactiva para explorar métricas, inventario criptográfico y pruebas de flexibilidad. |
| [Arquitectura y flujo de pagos](docs/arquitectura/README.md) | Diseño técnico de los componentes, frontera con Fineract y [recorrido completo de una transferencia](docs/arquitectura/flujo-pagos.md). |
| [Decisiones de arquitectura](docs/decisiones/README.md) | Motivos técnicos detrás de no modificar Fineract y del orden elegido para las etapas de migración. |
| [Manual operativo](docs/operacion/README.md) | Procedimientos paso a paso para desplegar, verificar, revertir cambios y sustituir algoritmos. |
| [Registro de evidencias](docs/evidencias/README.md) | Todos los datos medidos en bruto y los informes por etapa que respaldan cada cifra. |
| [Referencias bibliográficas](docs/referencias/README.md) | Fuentes normativas y técnicas consultadas, ordenadas por su peso real en el proyecto. |
| `servicios/`, `infra/`, `clientes/`, `herramientas/`, `pruebas/`, `experimentos/` | Código fuente de los microservicios, infraestructura Docker, cliente heredado, scripts de medición y demostración de Shor. |
| [Normas de contribución](CONTRIBUTING.md) | Flujo de issues, ramas, commits y documentación. |

---

## Licencia y autoría

Copyright 2026 Alan Salazar, Yago Ramos Sanchez y Alvaro Iglesias González, según consta en [NOTICE](NOTICE). Publicado bajo la [licencia Apache 2.0](LICENSE).

Apache Fineract es un proyecto de la Apache Software Foundation y se utiliza mediante su imagen oficial. Las fuentes Geist e Inter del panel se distribuyen bajo la SIL Open Font License 1.1 ([Geist](panel/public/fonts/geist-license.txt), [Inter](panel/public/fonts/inter-license.txt)).
