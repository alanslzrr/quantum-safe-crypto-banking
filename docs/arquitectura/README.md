# Arquitectura de QBank

Diseñamos un banco experimental con dos entidades que conservan sus propios clientes, cuentas y movimientos. Queremos observar una misma operación antes, durante y después de migrar su criptografía de clave pública. Describimos aquí la arquitectura prevista. Al desplegarla, enlazaremos las configuraciones y pruebas que permitan reproducir la arquitectura resultante.

## Contexto del sistema

Situamos las dos entidades y la cámara de compensación dentro del experimento. Usaremos un cliente con soporte para los perfiles nuevos y otro limitado a criptografía clásica. Con el segundo podremos comprobar qué operaciones siguen disponibles para quien aún no ha migrado.

```mermaid
flowchart LR
    C["Cliente de prueba"] -->|"Operaciones bancarias"| A
    H["Cliente heredado"] -->|"Acceso clásico"| A
    subgraph QB["QBank · entorno experimental"]
        A["Entidad A"]
        B["Entidad B"]
        CC["Cámara de compensación"]
        A <-->|"Órdenes interbancarias"| B
        A <-->|"Compensación y liquidación"| CC
        B <-->|"Compensación y liquidación"| CC
    end
```

Para la línea base probaremos el alta de cliente, la consulta de saldo y la transferencia interna dentro de una entidad. En la transferencia interbancaria seguiremos la misma orden a través de dos entidades. En la liquidación por lotes agruparemos varias órdenes y cotejaremos los importes netos con los movimientos registrados. Podremos así detectar un fallo contable aunque todas las peticiones hayan recibido respuesta. Detallamos este recorrido en el [flujo de pagos](flujo-pagos.md).

## Contenedores y frontera de confianza

Proponemos desplegar QBank con Docker Compose en un único equipo. Representamos una pasarela y un servicio de pagos por entidad. Agrupamos ambos servicios de pagos en un nodo del diagrama para mostrar las dependencias comunes. Las flechas continuas describen intercambios funcionales y las discontinuas indican distribución de material de confianza.

```mermaid
flowchart TB
    C["Clientes del banco"] -->|"TLS según perfil"| G["Pasarelas nginx de A y B"]
    subgraph QB["Entorno Docker Compose previsto"]
        G -->|"Sesión"| I["Identidad"]
        G -->|"Operaciones y órdenes"| P["Pagos de A y B"]
        P <-->|"Órdenes aceptadas y lotes CMS"| CC["Cámara de compensación"]
        P -->|"Movimientos y consultas por entidad"| F
        I -->|"Uso de claves"| K["Gestión de claves · KMS"]
        P -->|"Uso de claves"| K
        CC -->|"Uso de claves"| K
        CA["PKI interna"] -.->|"Certificados y anclas de confianza"| G
        CA -.->|"Credenciales de servicio"| I
        CA -.->|"Credenciales de servicio"| P
        CA -.->|"Credenciales de servicio"| CC
        CA -.->|"Credenciales de servicio"| K
        subgraph CORE["Frontera del núcleo · criptografía interna exceptuada"]
            F["Apache Fineract · entidades A y B"]
            D["Persistencia bancaria"]
            F -->|"Conexión del núcleo"| D
        end
    end
```

La pasarela termina el canal de entrada y enruta las peticiones de los clientes hacia `Identidad` y `Pagos`, de modo que los servicios propios verifican los tokens de sesión antes de invocar a Fineract dentro de la frontera de confianza. El punto de entrada expuesto al cliente heredado conserva un certificado clásico en el tramo externo, mientras que la autenticación mutua interna entre servicios adopta la PKI interna en la oleada 2. Al inventariar el salto siguiente documentaremos su protección por separado. Utilizaremos la imagen oficial de Fineract y mantendremos dentro de la frontera indicada tanto su criptografía interna clásica en Java como su conexión JDBC con PostgreSQL en `core_net` (que circula sin cifrado TLS y se protege exclusivamente mediante aislamiento de red). En el CBOM identificaremos ambos como excepciones y registraremos también el punto de acceso clásico que requiera el cliente heredado. Limitamos las mediciones a la red local de contenedores y excluimos la certificación pública de cara al cliente, los HSM físicos y el ámbito de terminales y tarjetas EMV. [Decisión sobre el núcleo](../decisiones/0001-frontera-fineract.md)

### Rutas publicadas y operaciones internas

Las pasarelas aplican una lista de rutas permitidas ([entrypoint_pasarela.sh](../../infra/pasarelas/entrypoint_pasarela.sh)). Lo que no figura en ella recibe `404` en la propia pasarela y no llega a ningún servicio. Lo mismo ocurre con las rutas que contienen `..` o los caracteres `.`, `/` o `\` codificados (`%2e`, `%2f`, `%5c`): nginx filtra la ruta normalizada, pero reenvía a pagos la original, y ambas podrían designar operaciones distintas.

| Ruta en `:8443` | Destino | Control de acceso |
|---|---|---|
| `/health` | Pasarela | Público |
| `/oauth/token` | Identidad | `client_id` y `client_secret` obligatorios |
| `/.well-known/*` | Identidad | Público (claves de verificación) |
| `/api/v1/clientes`, `/cuentas`, `/transferencias`, `/diagnostico` | Pagos de la entidad | Token de sesión |
| `/api/v1/claves/publicas` | Pagos de la entidad | Público (claves de verificación) |
| `/compensacion/health`, `/kms/health` | Compensación y KMS | Público (solo estado de salud) |

El registro de órdenes, el cierre y la entrega de lotes, la recepción de `pacs.008` y las operaciones del KMS solo se invocan por la red interna, en `:9443` y con un certificado de la PKI interna. Los servicios no distinguen qué identidad interna realiza cada operación: cualquier certificado válido de esa PKI puede invocarlas. Compose publica las pasarelas únicamente en `127.0.0.1` (`8443` y `8444`).

La prueba [test_rutas_externas.py](../../pruebas/test_rutas_externas.py) comprueba esta frontera en ambas pasarelas.

## Interfaces y material criptográfico

| Interfaz o activo | Responsabilidad que asumimos | Comprobación prevista |
|---|---|---|
| Canales de entrada y entre servicios | Configuraremos los grupos TLS según el perfil de cada extremo. Para la primera oleada probaremos X25519MLKEM768 entre extremos compatibles. | Capturaremos la negociación efectiva y distinguiremos los recorridos moderno y heredado. |
| Identidad de los servicios | Distribuiremos certificados X.509 y anclas de la PKI interna para autenticación mutua. | Verificaremos la cadena y las identidades de ambos extremos al pasar a ML-DSA. |
| Sesiones de clientes | Emitiremos tokens firmados desde identidad y verificaremos firma, destinatario y vigencia en el servicio consumidor. | Comprobaremos la aceptación o el rechazo de tokens emitidos antes y después del cambio, según la política de transición. |
| Intercambio entre entidades | Usaremos órdenes ISO 20022 de tipo pacs.008. Cada receptor verificará la firma y la entidad de origen. | Seguiremos una referencia de pago y cotejaremos importe, moneda y destinatario en ambos extremos. |
| Compensación | Calcularemos posiciones netas a partir de las órdenes aceptadas y distribuiremos el lote de liquidación firmado en CMS. | Verificaremos la firma, el conjunto de órdenes y los importes netos antes de aplicar la liquidación. |
| Protección de datos | Mantendremos los datos cifrados con AES. Usaremos ML-KEM para establecer el secreto del que derivaremos la clave que envuelve la clave de datos. | Ensayaremos la apertura de sobres anteriores y nuevos durante la rotación y la vuelta atrás. |

Separaremos el cambio de grupo TLS, el de credenciales de servicio, el de firmas de negocio y el de protección de claves de datos. En el perfil final podrán coexistir trayectos híbridos y excepciones clásicas. Al comparar rendimientos identificaremos el perfil efectivo de cada trayecto en vez de atribuir un único algoritmo a todo el banco. [Decisión sobre las oleadas](../decisiones/0002-secuencia-oleadas.md)

## Organización prevista del código

Crearemos cada directorio con la primera implementación que le corresponda. Para elegir la ubicación de un cambio atenderemos a la responsabilidad del componente y al flujo con el que podremos validarlo.

| Ruta prevista | Qué mantendremos allí |
|---|---|
| `compose.yaml` e `infra/` | Topología local, imágenes, pasarelas, políticas TLS y configuración de la PKI. Fijaremos las versiones que verifiquemos en el contenedor de referencia. |
| `servicios/identidad/` | Emisión de tokens y política de verificación de identidades. |
| `servicios/pagos/` | Interacción con Fineract por entidad, emisión y recepción de órdenes interbancarias y aplicación de la liquidación. |
| `servicios/compensacion/` | Registro de órdenes aceptadas, cálculo de posiciones y creación de lotes. |
| `servicios/kms/` | Operaciones de gestión, rotación y protección de claves. Conservaremos en el repositorio la configuración reproducible y generaremos el material privado en el entorno de ejecución. |
| `clientes/heredado/` | Cliente de prueba restringido al perfil clásico. |
| `experimentos/` | Simulación académica y comprobaciones de soporte del entorno criptográfico. |
| `pruebas/` y `herramientas/` | Escenarios funcionales, carga y continuidad, generación del CBOM y recogida de medidas. |

## Decisiones que cerraremos al implementar

- **Contrato contable.** Al construir la línea base acordaremos cuándo reservamos o contabilizamos fondos, cómo tratamos un reintento y cómo conciliamos una orden aceptada con el lote que la liquida. Lo verificaremos con saldos iniciales y finales conocidos.
- **Compatibilidad.** Antes de la primera oleada determinaremos cómo identificar el acceso heredado y qué política se aplica en cada tramo. Antes de cambiar las firmas, fijaremos quién verifica cada token, orden y lote, y qué versiones deberá poder leer.
- **Interfaces concretas.** Al integrar los servicios fijaremos las rutas de API, el perfil de pacs.008, la representación firmada de la orden, el almacenamiento de claves y el mecanismo de entrega a la cámara. Registraremos esas elecciones junto con la prueba de interoperabilidad.
- **Perfiles de ejecución.** Tras la prevalidación registraremos las combinaciones disponibles en TLS, PKI, CMS y protección de claves. Reservamos HQC para el ensayo interno de agilidad y condicionamos SLH-DSA al soporte comprobado.
