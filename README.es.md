# QBank

**Cómo migrar un banco a criptografía poscuántica sin detener el servicio ni reescribir su núcleo.**

QBank es un banco de referencia construido sobre [Apache Fineract](https://fineract.apache.org/) que modela dos entidades bancarias, transferencias entre ellas, cámara de compensación y un cliente con software antiguo. Su propósito es mostrar, con pruebas reproducibles, cómo pasar de la criptografía clásica a los nuevos estándares resistentes a la computación cuántica de forma gradual, segura y medible.

---

## El problema que resuelve

Hoy la banca protege sus comunicaciones, firmas de pagos y claves internas con algoritmos clásicos como RSA o criptografía de curva elíptica. Un ordenador cuántico con suficiente capacidad podrá romper esa protección.

El riesgo no empieza cuando exista ese ordenador, sino **ahora mismo**: un atacante puede capturar tráfico cifrado o copias de seguridad hoy y guardarlos para descifrarlos en el futuro (*cosechar hoy, descifrar mañana*). En banca, muchos datos y registros contables deben seguir siendo confidenciales e íntegros durante **5 a 15 años**, por lo que esperar a que la amenaza sea inmediata ya sería tarde.

## Qué aporta QBank

Aunque ya existen algoritmos resistentes a ordenadores cuánticos estandarizados por el NIST (**ML-KEM** para cifrado e intercambio de claves y **ML-DSA** para firmas digitales), trasladarlos a un banco real presenta tres obstáculos prácticos:

- **No se puede parar el servicio** para actualizar toda la infraestructura a la vez.
- **No es viable reescribir el núcleo bancario**, que suele ser software consolidado y crítico.
- **No todos los clientes actualizan al mismo ritmo**: el banco debe convivir con sistemas antiguos durante años.

QBank aborda esos tres obstáculos con una **hoja de ruta ejecutable de principio a fin**:

1. **Aísla el cambio sin tocar el núcleo contable:** Apache Fineract y su base de datos permanecen intactos; la seguridad criptográfica se gestiona en las pasarelas y servicios que rodean al núcleo.
2. **Aplica la migración por etapas bajo tráfico real:** cada cambio se introduce primero en una entidad, se verifica que todo siga funcionando sin descuadres contables y solo después se extiende al resto, manteniendo siempre la posibilidad de dar marcha atrás.
3. **Mide el impacto real de forma honesta:** compara el mismo banco en tres momentos —clásico, intermedio y poscuántico— para separar qué cambia de verdad (el tamaño de los mensajes) de lo que apenas se nota (la velocidad percibida por el usuario).
4. **Prepara al banco para cambios futuros:** demuestra que el sistema puede sustituir algoritmos por otros de respaldo cambiando únicamente su configuración, sin modificar el código de negocio.

---

## La migración paso a paso

Para evitar riesgos, la transición se organiza en un orden progresivo: primero se conoce el punto de partida y después se protege el sistema desde fuera hacia dentro.

1. **Diagnóstico e inventario:** antes de cambiar nada, se cataloga qué criptografía usa cada componente y cuáles son los puntos más urgentes según cuánto tiempo deben permanecer protegidos los datos.
2. **Etapa 1 · Conexiones de red:** se protegen las comunicaciones externas e internas con intercambio de claves híbrido (`ML-KEM`), manteniendo compatibilidad para que los clientes con software antiguo puedan seguir operando sin errores.
3. **Etapa 2 · Identidad entre servicios:** se renuevan los certificados internos con los que los servicios del banco se autentican entre sí, pasando a firmas poscuánticas (`ML-DSA`) mediante convivencia temporal entre certificados antiguos y nuevos.
4. **Etapa 3 · Firmas de sesiones y pagos:** las sesiones de usuario, las órdenes de transferencia y los lotes de compensación pasan a firmarse con criptografía poscuántica, bloqueando intentos de degradar la seguridad a algoritmos antiguos.
5. **Etapa 4 · Protección de datos almacenados:** el gestor de claves pasa a proteger los datos sensibles con `ML-KEM` y actualiza progresivamente los registros históricos sin interrumpir las operaciones en curso.
6. **Prueba de flexibilidad:** una vez completada la migración, se ensaya el cambio a algoritmos alternativos de mayor nivel de seguridad o de familias matemáticas distintas (`ML-KEM-1024`, `SLH-DSA` y `HQC`) tocando únicamente configuración.

---

## Principales conclusiones

Todos los resultados de QBank proceden de ejecuciones reales registradas en el repositorio:

- **Cero cortes y cero descuadres contables:** durante las cuatro etapas de transición se procesaron **7.081 operaciones bajo carga continua** con **0 fallos**, **0,00 EUR** de discrepancia contable, **14 de 14** pruebas de manipulación rechazadas y el cliente antiguo funcionando al **100 %** en todo momento.
- **La velocidad percibida apenas cambia:** tras medir 5.000 operaciones en cada estado del banco, el rendimiento medio pasó de **19,48** a **19,02 operaciones por segundo** (`−2,4 %`; con un 95 % de confianza, la caída máxima queda acotada al **5,2 %**, muy por debajo del umbral orientativo del 20 %). El verdadero coste no está en la velocidad de cálculo, sino en el **tamaño**: firmas y certificados crecen entre **2 y 52 veces**, lo que exige ajustar límites de red y cabeceras en servidores web.
- **No basta con los escáneres automáticos actuales:** al auditar el inventario criptográfico, las herramientas automáticas de terceros solo detectaron una parte del sistema y fallaron al leer certificados poscuánticos. Combinar escaneo automático con inspección directa de configuración y tráfico fue clave para lograr visibilidad completa.
- **Cambiar de algoritmo no requiere reescribir el banco:** las sustituciones a algoritmos alternativos se completaron en ventanas de **entre 0,07 y 2,04 segundos** sin modificar ni una sola línea del código de los servicios bancarios.

---

## Arquitectura del banco de referencia

El banco divide claramente el acceso externo, los servicios que aplican las reglas de seguridad y el núcleo contable que gestiona cuentas y saldos:

```mermaid
flowchart LR
  Legacy["Cliente antiguo<br/>(criptografía clásica)"]
  Modern["Cliente moderno<br/>(criptografía poscuántica)"]

  subgraph Edge["Borde de entrada"]
    GW["Pasarelas de red<br/>Entidad A y Entidad B"]
  end

  subgraph Services["Servicios del banco (capa criptográfica)"]
    ID["Identidad<br/>Sesiones y tokens"]
    PAY["Pagos<br/>Transferencias A y B"]
    CLR["Compensación<br/>Lotes entre entidades"]
    KMS["Gestor de claves<br/>Cifrado de datos sensibles"]
  end

  subgraph Core["Núcleo bancario sin modificar"]
    FIN["Apache Fineract<br/>Cuentas y contabilidad"]
    DB["Base de datos<br/>PostgreSQL"]
  end

  Legacy --> GW
  Modern --> GW
  GW --> ID
  GW --> PAY
  PAY <--> CLR
  PAY <--> KMS
  CLR <--> KMS
  PAY --> FIN
  FIN --> DB
```

---

## Cómo explorar y ejecutar QBank

### 1. Ver los resultados en el panel interactivo (opción más rápida)

El repositorio incluye un panel visual que lee directamente los resultados medidos del proyecto, sin necesidad de Docker ni conexión a Internet. Está organizado en cuatro vistas: **Rendimiento**, **Transición**, **Seguridad** y **Flexibilidad**.

```bash
cd panel
npm install
npm run dev
```

### 2. Ejecutar el banco completo en local (Docker)

Para levantar los dos bancos, las pasarelas, los servicios y verificar los flujos completos (incluido el cliente antiguo):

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

Las pasarelas escuchan solo en `127.0.0.1` (puertos `8443` y `8444`). Las credenciales de cliente incluidas en el código son de laboratorio.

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
