# Evidencia · Rutas externas de las pasarelas

| Dato | Registro |
|---|---|
| **Pregunta** | Comprobar que las pasarelas solo publican rutas de cliente, que la identidad no emite tokens sin credenciales y que los flujos bancarios se conservan en los perfiles clásico y poscuántico. |
| **Procedencia** | 24 de diciembre de 2026, `19:40–19:41 CET` · revisión `1e513d6` de la rama `restrict-internal-service-routes`, con cambios sin confirmar solo en documentación · árbol de `servicios/`: `abbcb6a040c43912e010ba7bc9da162a28ec2af2`. |
| **Condiciones** | Banco completo en Docker `29.7.2` sobre un equipo Apple Silicon. Los servicios y las pasarelas se recrearon antes de cada perfil. |
| **Observación** | En ambos perfiles, `6/6` comprobaciones funcionales y `64/64` de rutas (`32` por pasarela: `20` rutas cerradas, `5` peticiones de token y `7` rutas publicadas). |
| **Decisión** | Criterio cumplido en la revisión probada. La prueba de rutas se amplió después ([comprobaciones añadidas](#comprobaciones-añadidas-después)). |

## Ficheros

| Fichero | Perfil | Prueba | Resultado |
|---|---|---|---:|
| [clasico_flujos.json](clasico_flujos.json) | Clásico | `test_flujos_linea_base.py` | `6/6` |
| [clasico_negativa.json](clasico_negativa.json) | Clásico | `test_rutas_externas.py` | `64/64` |
| [final_flujos.json](final_flujos.json) | Poscuántico, el de `compose.yaml` por defecto | `test_flujos_linea_base.py` | `6/6` |
| [final_negativa.json](final_negativa.json) | Poscuántico, el de `compose.yaml` por defecto | `test_rutas_externas.py` | `64/64` |

## Reproducción

El perfil clásico se selecciona con estas variables. Para el poscuántico no se define ninguna.

```bash
export TLS_EXTERNAL_GROUPS=X25519 TLS_INTERNAL_GROUPS=X25519 INTERNAL_PKI_PROFILE=RSA-2048 \
  JWS_SIGN_ALG=ES256 JWS_VERIFY_ALGS=ES256 PACS_SIGN_ALG=ES256 PACS_VERIFY_ALGS=ES256 \
  CMS_SIGN_ALG=RSA-2048 KMS_ACTIVE_ALG=RSA-2048 KMS_RSA_KEK_STATE=active
```

En cada perfil se recrean la PKI y los servicios y se ejecutan las dos pruebas. Al recrear el KMS se generan claves nuevas y los sobres anteriores dejan de ser legibles.

```bash
docker compose up -d --force-recreate --no-deps pki-init
docker wait qbank-pki-init
docker compose up -d --force-recreate --no-deps \
  kms identidad compensacion pagos-a pagos-b pasarela-a pasarela-b

for prueba in test_flujos_linea_base test_rutas_externas; do
  docker run --rm --network quantum-safe-crypto-banking_qbank_net \
    -v quantum-safe-crypto-banking_qbank_pki:/pki:ro -v "$PWD:/work:ro" \
    qbank-servicio:0.1 python3 "/work/pruebas/$prueba.py" > "$prueba.json"
done
```

## Comprobaciones añadidas después

En la revisión probada, nginx filtraba la ruta normalizada y reenviaba a pagos la original. Así, `POST /api/v1/pacs008/recibir/../../cuentas` superaba el filtro. La pasarela rechaza ahora las rutas con `..` o con `.`, `/` o `\` codificados, y `test_rutas_externas.py` incluye tres rutas más por pasarela, por lo que suma `70` comprobaciones:

- `/api/v1/pacs008/recibir/../../cuentas`
- `/admin/politica/../../api/v1/cuentas`
- `/api/v1/pacs008/recibir/%2e%2e/%2e%2e/cuentas`

Los ficheros de esta carpeta no contienen esas `6` comprobaciones. Se verificaron por separado el mismo día: `entrypoint_pasarela.sh`, sin modificar, se ejecutó en `nginx:alpine` (nginx `1.31.11`, OpenSSL `3.5.10`) con certificados RSA locales y servicios simulados que devuelven la ruta recibida. Con la configuración anterior, las seis peticiones llegaban a pagos con su ruta original. Con la actual reciben el `404` de la pasarela, las otras `40` rutas cerradas siguen rechazadas y las rutas que usan los clientes del repositorio llegan a su servicio. La prueba de `70` comprobaciones aún no se ha ejecutado sobre el banco completo.
