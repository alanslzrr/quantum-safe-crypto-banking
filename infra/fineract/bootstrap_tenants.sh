#!/usr/bin/env bash
# Registra el segundo tenant (entidad_b) en Apache Fineract (unmodified) y crea el
# producto de ahorro EUR en ambas entidades (entidad_a y entidad_b) de forma idempotente.
set -euo pipefail

PG_CONTAINER="${PG_CONTAINER:-qbank-postgres}"
FINERACT_CONTAINER="${FINERACT_CONTAINER:-qbank-fineract}"

echo "[fineract] Comprobando existencia de tenant entidad_b en fineract_tenants..."
EXISTS=$(docker exec "$PG_CONTAINER" psql -U fineract -d fineract_tenants -tAc \
    "SELECT COUNT(*) FROM tenants WHERE identifier = 'entidad_b';")

if [[ "$EXISTS" == "0" ]]; then
    echo "[fineract] Registrando tenant entidad_b (BD fineract_entidad_b)..."
    docker exec -i "$PG_CONTAINER" psql -U fineract -d fineract_tenants -v ON_ERROR_STOP=1 <<'SQL'
WITH new_conn AS (
    INSERT INTO tenant_server_connections (
        schema_server, schema_name, schema_server_port,
        schema_username, schema_password, auto_update,
        master_password_hash
    )
    SELECT
        schema_server, 'fineract_entidad_b', schema_server_port,
        schema_username, schema_password, auto_update,
        master_password_hash
    FROM tenant_server_connections
    WHERE schema_name = 'fineract_entidad_a'
    LIMIT 1
    RETURNING id
)
INSERT INTO tenants (identifier, name, timezone_id, oltp_id, report_id)
SELECT 'entidad_b', 'QBank Entidad B', 'Europe/Madrid', id, id
FROM new_conn;
SQL
    echo "[fineract] Reiniciando Fineract para ejecutar migraciones Liquibase de entidad_b..."
    docker compose restart fineract
fi

echo "[fineract] Esperando a que entidad_a y entidad_b respondan y configurando EUR/CCEU..."
docker run --rm -i --network quantum-safe-crypto-banking_core_net qbank-servicio:0.1 python3 - <<'PY'
import base64, time, httpx

AUTH = {"Authorization": "Basic " + base64.b64encode(b"mifos:password").decode()}
BASE = "http://fineract:8080/fineract-provider/api/v1"

with httpx.Client(timeout=30.0) as client:
    ready = False
    for attempt in range(1, 201):
        try:
            ra = client.get(f"{BASE}/offices", headers={**AUTH, "Fineract-Platform-TenantId": "entidad_a"})
            rb = client.get(f"{BASE}/offices", headers={**AUTH, "Fineract-Platform-TenantId": "entidad_b"})
            if ra.status_code == 200 and rb.status_code == 200 and "Head Office" in ra.text and "Head Office" in rb.text:
                print(f"[fineract] Ambas entidades (entidad_a y entidad_b) operativas (intento {attempt}).")
                ready = True
                break
        except Exception:
            pass
        time.sleep(3)
    if not ready:
        raise SystemExit(
            "[fineract] Tiempo de espera agotado: entidad_a o entidad_b aún no responden. "
            "Este script es idempotente: vuelve a ejecutarlo cuando Fineract termine de migrar las bases de datos."
        )

    for tenant in ("entidad_a", "entidad_b"):
        headers = {**AUTH, "Fineract-Platform-TenantId": tenant, "Content-Type": "application/json"}
        # 1. Asegurar divisa EUR activa
        cur = client.get(f"{BASE}/currencies", headers=headers).json()
        selected = [c["code"] for c in cur.get("selectedCurrencyOptions", [])]
        if "EUR" not in selected:
            r = client.put(f"{BASE}/currencies", headers=headers, json={"currencies": list(set(selected + ["EUR"]))})
            r.raise_for_status()
            print(f"[{tenant}] Divisa EUR activada.")
        # 2. Asegurar producto de ahorro Cuenta Corriente EUR
        prods = client.get(f"{BASE}/savingsproducts", headers=headers).json()
        existing = next((p for p in prods if p.get("shortName") == "CCEU"), None)
        if not existing:
            payload = {
                "name": f"Cuenta Corriente EUR ({tenant})",
                "shortName": "CCEU",
                "description": "Cuenta corriente QBank en euros",
                "currencyCode": "EUR",
                "digitsAfterDecimal": 2,
                "inMultiplesOf": 0,
                "locale": "en",
                "nominalAnnualInterestRate": 0,
                "interestCompoundingPeriodType": 1,
                "interestPostingPeriodType": 4,
                "interestCalculationType": 1,
                "interestCalculationDaysInYearType": 365,
                "accountingRule": 1,
                "allowOverdraft": False,
            }
            r = client.post(f"{BASE}/savingsproducts", headers=headers, json=payload)
            if r.status_code >= 400:
                print(f"[{tenant}] Error creando producto:", r.status_code, r.text)
                r.raise_for_status()
            print(f"[{tenant}] Producto CCEU creado: id={r.json().get('resourceId')}")
        else:
            print(f"[{tenant}] Producto CCEU ya existe: id={existing['id']}")
PY
