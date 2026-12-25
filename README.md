# QBank: post-quantum migration of a banking system

English · [Español](README.es.md)

[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

**How a bank can move to quantum-safe cryptography without stopping its payments.**

[Project presentation](https://alansalazar.com/projects/qbank/1)

QBank comes from the need to prepare a bank for quantum computers when its service cannot stop and its core cannot be rewritten. Its main value is a tested path: a gradual migration that can be undone at each step, with its cost measured on a working bank.

QBank is a laboratory bank built on Apache Fineract. RSA, ECDSA and X25519 would be broken by a sufficiently large quantum computer, and traffic captured today can be stored and decrypted later. The repository contains two banking entities, a clearing house, a key management service (KMS) and a legacy client; a cryptographic inventory; a migration in four waves to ML-KEM (FIPS 203) and ML-DSA (FIPS 204), executed under load; and measurements of the same bank in its classical, hybrid and post-quantum states. Fineract is used unmodified.

**Result.** The harness attempted 7,081 operations during the four waves, rollbacks included, and none failed. Mean throughput went from 19.48 to 19.02 transfers per second, a difference that is not statistically significant with five runs per state. The measurable cost is in size and connection set-up: signatures of tokens and payment orders grow from 64 to 3,309 bytes, and a new internal mTLS connection takes 65.4% longer. The certificate of the external gateways is still RSA-2048.

**Technologies:** OpenSSL 3.6.5, nginx 1.30.8, Python 3.12, FastAPI, pyca/cryptography 51.0.1, Apache Fineract 1.12.1, PostgreSQL 16, Docker Compose, Next.js 15, CycloneDX 1.6.

![Performance view of the panel: 19.02 transfers per second, median latency of 101.94 ms, new internal connection in 1.624 ms, throughput of the three states over five runs, latency by operation and growth in size of each cryptographic object](docs/images/panel-rendimiento.png)

*Performance view of the panel, which reads the measurement files in this repository. The interface is in Spanish: Velocidad is throughput, Tiempo típico is median latency, Conexión interna is the time of a new internal mTLS connection.*

## Results

All figures were measured on 4 and 6 December 2026 on one Apple Silicon computer with Docker 29.7.2, 14 vCPU and 7.75 GiB of memory ([conditions](docs/evidencias/2026-12-04-linea-base/README.md)).

### Continuity during the migration

Three modern clients and one legacy client sent operations continuously while each wave was applied, rolled back and applied again. Every request opened a new TLS connection.

| Wave | Operations | Failed | Legacy client operations | Orders settled | Largest accounting discrepancy | Load window | Source |
|---|---:|---:|---:|---:|---:|---:|---|
| 1. TLS key exchange | 1,825 | 0 | 395 | 426 | €0.00 | 65 s | [JSON](docs/evidencias/2026-12-04-oleada1-tls-hibrido/continuidad-oleada1.json) |
| 2. Internal PKI | 2,119 | 0 | 453 | 499 | €0.00 | 81 s | [JSON](docs/evidencias/2026-12-06-oleada2-pki-interna/continuidad-oleada2.json) |
| 3. Signatures | 1,730 | 0 | 365 | 411 | €0.00 | 56 s | [JSON](docs/evidencias/2026-12-06-oleada3-firmas/continuidad-oleada3.json) |
| 4. Data key protection | 1,407 | 0 | 303 | 327 | €0.00 | 48 s | [JSON](docs/evidencias/2026-12-06-oleada4-kms/continuidad-oleada4.json) |
| **Total** | **7,081** | **0** | **1,516** | **1,663** | **€0.00** | **251 s** | |

The 14 negative tests of waves 2 to 4 were rejected: untrusted and retired certificates ([2 of 2](docs/evidencias/2026-12-06-oleada2-pki-interna/pki-despues.json)); expired, altered, mismatched or downgraded signatures ([7 of 7](docs/evidencias/2026-12-06-oleada3-firmas/verificacion-oleada3.json)); and altered, transplanted or retired key envelopes ([5 of 5](docs/evidencias/2026-12-06-oleada4-kms/verificacion-oleada4.json)).

### Performance

Each state was measured with five runs of 1,000 operations and four workers, 30 batches of ten orders, and 1,000 new handshakes per channel. The classical state is the baseline.

| Metric | Classical | Hybrid (waves 1 and 2) | Post-quantum (waves 1 to 4) | Post-quantum against classical |
|---|---:|---:|---:|---:|
| Transfers per second, mean ± SD | 19.48 ± 0.41 | 18.18 ± 0.64 | 19.02 ± 0.32 | −2.4% |
| Latency of all operations, p50 / p95 (ms) | 102.26 / 256.83 | 108.19 / 275.72 | 101.94 / 261.41 | −0.3% / +1.8% |
| Interbank transfer, p50 (ms) | 190.27 | 201.84 | 198.79 | +4.5% |
| Batch closing and settlement, p50 (ms) | 593.81 | 637.45 | 592.21 | −0.3% |
| New external TLS connection, p50 (ms) | 0.612 | 0.663 | 0.680 | **+11.1%** |
| New internal mTLS connection, p50 / p95 (ms) | 0.982 / 1.143 | 1.615 / 2.732 | 1.624 / 2.743 | **+65.4% / +140.0%** |
| Errors | 0 | 0 | 0 | |
| Source | [JSON](docs/evidencias/2026-12-04-linea-base/medicion-clasica.json) | [JSON](docs/evidencias/2026-12-06-oleada2-pki-interna/medicion-hibrida.json) | [JSON](docs/evidencias/2026-12-06-oleada4-kms/medicion-poscuantica.json) | |

- **Post-quantum against classical.** The 95% confidence interval of the difference in mean throughput is −5.2% to +0.4% (Welch, p = 0.085; 0.256 with Bonferroni correction; [report](docs/evidencias/2026-12-06-oleada4-kms/README.md#comparativa-oe4-completa--clásico-frente-a-híbrido-frente-a-poscuántico)). The test does not detect a difference, which is not proof that there is none: with five runs per state its power is limited.
- **Hybrid against classical.** Mean throughput was 6.6% lower, and this difference is significant after correction (p = 0.021). The post-quantum state contains all the cryptography of the hybrid one and does not repeat the drop. The same report considers variation between sessions of Fineract and PostgreSQL the most plausible cause. This was not verified by repeating the sessions.
- **Batch closing varies between sessions.** A separate series of 30 batches signed with ML-DSA-65, run after wave 3, gave a median of [895.78 ms](docs/evidencias/2026-12-06-oleada3-firmas/cms-mldsa-30lotes.json). In [isolation](docs/evidencias/2026-12-06-oleada3-firmas/microbench-firmas.json), one signature and two verifications take 6.01 ms with ML-DSA-65 and 5.60 ms with RSA-2048.

### Size

| Object | Before (bytes) | After (bytes) | Factor | Source |
|---|---:|---:|---:|---|
| Signature of tokens and payment orders, ES256 to ML-DSA-65 | 64 | 3,309 | 51.70 | [Before](docs/evidencias/2026-12-04-linea-base/medicion-clasica.json), [after](docs/evidencias/2026-12-06-oleada4-kms/medicion-poscuantica.json) |
| Signature of batches and internal certificates, RSA-2048 to ML-DSA-65 | 256 | 3,309 | 12.93 | Same files |
| Internal leaf certificate (DER) | 938 | 5,668 | 6.04 | Same files |
| Signed batch of ten orders (CMS, DER) | 3,793 | 11,658 | 3.07 | Same files |
| Internal mTLS handshake without tickets, hybrid key exchange in both cases | 6,135 | 26,433 | 4.31 | [Before](docs/evidencias/2026-12-06-oleada2-pki-interna/pki-antes.json), [after](docs/evidencias/2026-12-06-oleada2-pki-interna/pki-despues.json) |
| Encrypted envelope in the KMS, average | 976.6 | 2,166.6 | 2.22 | [JSON](docs/evidencias/2026-12-06-oleada4-kms/rewrap-lotes.json) |

The current tokens and signature headers fit in the default header buffers of nginx. A single header line above 8 KB, for example a token with an embedded ML-DSA certificate chain, is rejected with status 400 unless the limit is raised, which this configuration does ([test](docs/evidencias/2026-12-06-oleada3-firmas/cabeceras-http.json)).

### Cryptographic inventory

The automatic inventory (CBOM) of the classical bank was compared with a manual reference of 18 assets, fixed before any scanner was run. Eight of them have high priority.

| Detection source | Assets found | High priority | Precision |
|---|---:|---:|---:|
| CBOMkit-theia 1.1.2 | 4 of 18 (22.2%) | 3 of 8 | 100.0% |
| pqaudit 0.4.0 | 4 of 18 (22.2%) | 1 of 8 | 66.7% |
| Both third-party tools | 7 of 18 (38.9%) | 4 of 8 | 77.8% |
| Project scripts: source code, configuration and traffic | 16 of 18 (88.9%) | 7 of 8 | 80.0% |
| All combined | 17 of 18 (94.4%) | 8 of 8 | 73.9% |

Source: [comparison](docs/evidencias/2026-12-04-cbom-inicial/cotejo-oe2.json). The project scripts were written for this bank, so their recall does not carry over to other systems. Precision counts as errors two cipher suites that are offered but never negotiated and four post-quantum algorithms that are present in the code but inactive.

After the migration, the nine prioritised assets use post-quantum or hybrid algorithms, five symmetric or protocol assets are kept and four classical exceptions remain. CBOMkit-theia found none of the ten active ML-DSA certificates and reported 25 unknown-algorithm errors; they were inventoried with OpenSSL. The pqaudit score of the gateways went from 30 to 80 out of 100. Sources: [final comparison](docs/evidencias/2026-12-06-oleada4-kms/comparativa-cbom.json) and [final CBOM](docs/evidencias/2026-12-06-oleada4-kms/cbom-final.cdx.json).

### Algorithm substitution

Once migrated, the bank was switched to other algorithms and back. No line of `servicios/` was modified in any trial.

| Trial | Mechanism | Time to apply | Functional checks | Observed cost |
|---|---|---:|---:|---|
| TLS: `X25519MLKEM768` to `SecP384r1MLKEM1024` | 7 nginx reloads | 0.305 s | 6 of 6 | New mTLS connection, p50: 1.458 to 3.089 ms |
| KMS: ML-KEM-768 to ML-KEM-1024 | Policy change | 0.071 s | 6 of 6 | Sample envelope: 1,980 to 2,623 bytes |
| Batch signature: ML-DSA-65 to SLH-DSA-SHA2-128f | Policy change | 0.074 s | 6 of 6 | Batch of 35,606 bytes |
| Internal root CA: ML-DSA-65 to SLH-DSA-SHA2-128f | New certificates, 21 nginx reloads | 2.044 s | 6 of 6 | mTLS handshake: 26,417 to 65,895 bytes |
| TLS: `X25519MLKEM768` to `x25519_hqc1` | Process restart with `oqs-provider` | 0.363 s | Not run on the bank | New mTLS connection, p50: 1.734 to 5.471 ms |

Sources: [trials on the bank](docs/evidencias/2026-12-06-oe5-agilidad/ensayos-oe5-qbank.json) and [isolated HQC trial](docs/evidencias/2026-12-06-oe5-agilidad/ensayo-oe5-4-hqc-oqs.json). The HQC trial used one pair of nginx proxies outside the bank, and its time is the start-up of that pair. OpenSSL 3.6.5 does not load SLH-DSA leaf certificates in TLS 1.3, so only the root was replaced.

## Architecture

```mermaid
flowchart LR
  Modern["Client with ML-KEM"]
  Legacy["Legacy client<br/>X25519 only"]

  subgraph Edge["Published on 127.0.0.1"]
    GW["nginx gateways<br/>entity A :8443<br/>entity B :8444"]
  end

  subgraph Internal["Internal network, mTLS between nginx sidecars"]
    ID["Identity<br/>session tokens (JWS)"]
    PAY["Payments A and B<br/>pacs.008 orders"]
    CLR["Clearing house<br/>signed batches (CMS)"]
    KMS["KMS<br/>envelope encryption"]
  end

  subgraph Core["Unmodified banking core"]
    FIN["Apache Fineract<br/>two tenants"]
    DB[("PostgreSQL")]
  end

  Modern -->|"X25519MLKEM768"| GW
  Legacy -->|"X25519"| GW
  GW -->|"token requests"| ID
  GW -->|"customer operations"| PAY
  PAY -->|"public keys"| ID
  PAY <-->|"orders and batches"| CLR
  PAY --> KMS
  CLR --> KMS
  PAY -->|"HTTP"| FIN
  FIN -->|"JDBC"| DB
```

- **Gateways.** They terminate external TLS 1.3 and publish an allow-list of routes: health, token issue, public keys and customer operations. Any other path returns 404. Order registration, batch closing, order reception and KMS operations are reachable only from the internal network, on port 9443 and with a certificate of the internal PKI. The [route table](docs/arquitectura/README.md#rutas-publicadas-y-operaciones-internas) lists each one.
- **Sidecars.** Each service runs behind its own nginx, which handles mTLS in both directions. They are needed because the `ssl` module of Python 3.12 links OpenSSL 3.0.22, without ML-DSA support.
- **Services.** Identity signs session tokens. Each payment service signs and verifies interbank orders and posts entries to its Fineract tenant. The clearing house nets the accepted orders and signs the settlement batch. The KMS wraps one AES-256-GCM data key per record.
- **Core.** Fineract and PostgreSQL stay outside the migration ([decision 0001](docs/decisiones/0001-frontera-fineract.md)).

### Algorithms and standards

| Wave | Surface | Baseline | Current profile | Specification |
|---|---|---|---|---|
| 1 | TLS 1.3 key exchange | X25519 | X25519MLKEM768; the gateways also accept X25519 | ML-KEM, [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) |
| 2 | Internal PKI: CA and seven leaf certificates | RSA-2048 | ML-DSA-65 | ML-DSA, [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204); [RFC 9881](https://www.rfc-editor.org/info/rfc9881) |
| 3 | Session tokens (JWS) | ES256 | ML-DSA-65 | FIPS 204; [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) |
| 3 | `pacs.008` payment orders | ES256 | ML-DSA-65 | FIPS 204 |
| 3 | Settlement batches (CMS) | RSA-2048 | ML-DSA-65 with SHA-512 | FIPS 204; [RFC 9882](https://www.rfc-editor.org/info/rfc9882/) |
| 4 | Data key wrapping in the KMS | RSA-2048-OAEP | ML-KEM-768, HKDF-SHA256 and AES-256-GCM | FIPS 203 |

Two further algorithm families appear only in the substitution trials. SLH-DSA is standardised in [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), and its use in CMS in [RFC 9814](https://www.rfc-editor.org/info/rfc9814). HQC was [selected by NIST for standardisation](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) on 11 March 2025 and has no published FIPS; the repository uses the experimental implementation of Open Quantum Safe (`oqs-provider` 0.12.0).

## Method

1. **Baseline.** The classical bank passes its functional tests and is measured. The same load, seed and parameters are used for the later states.
2. **Inventory and priority.** Each asset is ranked with the Mosca inequality: protection time plus migration time against the time until a relevant quantum computer exists, for horizons of 5, 10 and 15 years. Protection times range from 5 to 10 years, except for session tokens ([analysis](docs/evidencias/2026-12-04-cbom-inicial/README.md)).
3. **Waves.** The order is key exchange, internal PKI, signatures and data keys ([decision 0002](docs/decisiones/0002-secuencia-oleadas.md)). Each wave follows the same pattern under load: verifiers first accept both algorithms, then the issuers switch, and finally the classical option is withdrawn wherever no legacy client needs it. Waves 1 to 3 use entity A as a canary. Every wave includes a rollback.
4. **Verification.** The negotiated group and the signature type are read from the TLS messages, balances are reconciled account by account in Fineract, and altered or downgraded objects must be rejected.
5. **Comparison.** Mean throughput is compared with two-sided Welch tests and Bonferroni correction for three comparisons.

In wave 4 the KMS replaced only the wrapping of the data key: [275 envelopes](docs/evidencias/2026-12-06-oleada4-kms/rewrap-lotes.json) moved from RSA-2048 to ML-KEM-768 with their encrypted data unchanged.

![Transition view of the panel: 7,081 operations without failures, a discrepancy of zero euros, 14 of 14 negative tests rejected, operations by wave, and 992 envelopes protected with ML-KEM-768](docs/images/panel-transicion.png)

*Transition view: operations, settled orders and failures by wave, and state of the KMS envelopes after wave 4.*

![Flexibility view of the panel: connection time and key share size with ML-KEM-768, ML-KEM-1024 and HQC, and table with the five substitution trials](docs/images/panel-flexibilidad.png)

*Flexibility view: cost of each key exchange algorithm in the isolated trial, and the five substitution trials.*

## Repository structure

```text
quantum-safe-crypto-banking/
├── compose.yaml        services, networks and active cryptographic profile
├── servicios/          identity, payments, clearing house and KMS (FastAPI)
├── infra/              images, gateways, sidecars, PKI generation and Fineract set-up
├── clientes/heredado/  legacy client restricted to X25519
├── herramientas/       migration scripts, load harness, measurement and CBOM generation
├── pruebas/            functional flows and published-route tests
├── experimentos/       environment check and simulation of Shor's algorithm
├── panel/              results panel (Next.js)
└── docs/
    ├── arquitectura/, decisiones/, operacion/, fases/, referencias/, seguimiento/
    ├── evidencias/     raw measurements (JSON) and one report per execution
    └── images/         captures of the panel
```

## Getting started

### Results panel

The panel needs neither Docker nor a network connection once its dependencies are installed. It requires Node.js 20 or later and was verified with Node.js 24.21.

```bash
git clone https://github.com/alanslzrr/quantum-safe-crypto-banking.git
cd quantum-safe-crypto-banking/panel
npm ci
npm run dev -- --hostname 127.0.0.1
```

The panel opens at `http://127.0.0.1:3000`.

### Complete bank

Docker with Compose is required. The first build compiles OpenSSL, liboqs, oqs-provider and nginx from source. The commands run from the root of the repository and assume that the directory is called `quantum-safe-crypto-banking`, because Compose derives the names of the network and the volume from it.

```bash
# Images with post-quantum support
docker build -f infra/referencia/Dockerfile -t qbank-referencia:0.1 .
docker build -f infra/servicios/Dockerfile -t qbank-servicio:0.1 .

# Bank and creation of the two entities
docker compose up -d
./infra/fineract/bootstrap_tenants.sh
```

The first start migrates the database of the second entity and can take several minutes; if `bootstrap_tenants.sh` reports a timeout, run it again.

The gateways listen on `127.0.0.1:8443` and `127.0.0.1:8444`. The default profile in [compose.yaml](compose.yaml) is the post-quantum one, and environment variables select the algorithm of each surface. The client credentials in the code are for laboratory use only. `docker compose down -v` removes the containers and their data.

The [operations manual](docs/operacion/README.md) describes the waves, their rollback and the invocation of internal operations. The following scripts in `herramientas/` write to fixed paths in `docs/evidencias/` and overwrite the published results: `ejecutar_oleada1.sh` to `ejecutar_oleada4.sh`, `ejecutar_oe5_agilidad.py`, `ensayar_hqc_aislado.py`, `pruebas_seguridad_oleada3.py` and `pruebas_seguridad_oleada4.py`.

## Testing

The integration tests run against the complete bank:

```bash
# Five banking flows and the legacy client
docker run --rm --network quantum-safe-crypto-banking_qbank_net \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro -v "$PWD:/work:ro" \
  qbank-servicio:0.1 python3 /work/pruebas/test_flujos_linea_base.py

# Internal routes closed and tokens refused without credentials
docker run --rm --network quantum-safe-crypto-banking_qbank_net \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro -v "$PWD:/work:ro" \
  qbank-servicio:0.1 python3 /work/pruebas/test_rutas_externas.py
```

The last recorded execution, on 24 December 2026, passed 6 of 6 functional checks and 64 of 64 route checks in the classical and post-quantum profiles ([results](docs/evidencias/2026-12-24-rutas-externas/README.md)). The route test now has 70 checks; the six added afterwards were verified separately, on the gateway configuration with simulated services. In `panel/`, `npm run typecheck` and `npm run build` check the panel. The repository has no continuous integration and no unit tests of the services.

## Limitations

- **Scope of the measurements.** One computer, synthetic data, four concurrent clients and a local Docker network. The load windows last between 48 and 81 seconds per wave. The figures do not represent production capacity or the effect of larger messages on a real network.
- **Remaining classical cryptography.** The gateway certificates use RSA-2048 and the gateways accept X25519 for the legacy client. The internal cryptography of Fineract is unchanged, and its connection to PostgreSQL is not encrypted. These are the four exceptions of the CBOM.
- **Unencrypted hop to the core.** The payment services call Fineract over plain HTTP, with its default credentials, inside the Docker network. The CBOM does not list this connection.
- **Key protection.** There is no hardware security module. The keys of the KMS, the tokens and the payment orders exist only in process memory: restarting the KMS generates new keys and leaves earlier envelopes unreadable. The private keys of the PKI are in one volume that all services mount.
- **Downgrade protection.** The rules that reject new ES256 signatures are applied at run time by [aplicar_firmas_vivo.sh](herramientas/aplicar_firmas_vivo.sh) and are not stored. After a fresh start the verifiers accept both ES256 and ML-DSA-65.
- **Internal authorisation.** Any valid certificate of the internal PKI can register orders, close batches or use the KMS; the services do not distinguish between callers. Only the administration routes are restricted, to local requests within each container.
- **Published figures and current code.** The measurements predate the changes of 24 December 2026, which closed the internal routes at the gateways and made client credentials mandatory. Batch closing was measured through a gateway and now takes a direct route with one TLS hop less, so new values are not directly comparable. Revision `aa44299` reproduces the original path.
- **Payment messages.** The `pacs.008` orders contain a reduced set of fields and are not validated against the ISO 20022 schema.

## Documentation

The documentation is written in Spanish. The objectives are coded as OE1 (functional baseline), OE2 (inventory), OE3 (continuity), OE4 (cost) and OE5 (substitution of algorithms).

| Topic | Document |
|---|---|
| Components, trust boundary and published routes | [arquitectura](docs/arquitectura/README.md) |
| Path of an interbank payment up to settlement | [flujo-pagos.md](docs/arquitectura/flujo-pagos.md) |
| Architecture decisions | [decisiones](docs/decisiones/README.md) |
| Migration, rollback and substitution procedures | [operacion](docs/operacion/README.md) |
| Measurements and reports | [evidencias](docs/evidencias/README.md) |
| Phase plan and project log | [fases](docs/fases/README.md), [seguimiento](docs/seguimiento/README.md) |
| Standards and sources | [referencias](docs/referencias/README.md) |
| Contribution rules | [CONTRIBUTING.md](CONTRIBUTING.md) |

## Licence and authorship

Copyright 2026 Alan Salazar, Yago Ramos Sanchez and Alvaro Iglesias González, as stated in [NOTICE](NOTICE). Released under the [Apache License 2.0](LICENSE).

Apache Fineract is a project of the Apache Software Foundation and is used through its official image. The Geist and Inter fonts of the panel are distributed under the SIL Open Font License 1.1 ([Geist](panel/public/fonts/geist-license.txt), [Inter](panel/public/fonts/inter-license.txt)).
