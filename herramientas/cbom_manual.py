#!/usr/bin/env python3
"""Nivel 1 · Generador del inventario manual de referencia de QBank en CycloneDX 1.6.

Se genera y congela ANTES de ejecutar herramientas automáticas (CBOMkit-theia,
pqaudit, inspección de contenedores y análisis estático) para evaluar precisión
y exhaustividad (OE2) sin sesgo de confirmación.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CertificateProperties,
    CryptoAssetType,
    CryptoFunction,
    CryptoMode,
    CryptoPadding,
    CryptoPrimitive,
    CryptoProperties,
    ProtocolProperties,
    ProtocolPropertiesCipherSuite,
    ProtocolPropertiesType,
    RelatedCryptoMaterialProperties,
    RelatedCryptoMaterialState,
    RelatedCryptoMaterialType,
)
from cyclonedx.model.dependency import Dependency
from cyclonedx.output.json import JsonV1Dot6
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


def _props(mapping: dict[str, str]) -> list[Property]:
    return [Property(name=k, value=v) for k, v in mapping.items()]


def build_manual_cbom() -> Bom:
    bom = Bom()
    bom.metadata.component = Component(
        name="qbank-linea-base-clasica",
        version="0.1.0",
        type=ComponentType.APPLICATION,
        bom_ref=BomRef("qbank-system"),
        description="Inventario manual de referencia (Nivel 1) de la línea base clásica de QBank.",
    )

    components: list[Component] = [
        # --- 1. Transporte externo (pasarela-a, pasarela-b) ---
        Component(
            name="X25519 (TLS externo)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-ext-tls-x25519"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="1.3.101.110",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.KEY_AGREE,
                    parameter_set_identifier="256",
                    curve="Curve25519",
                    crypto_functions=[CryptoFunction.KEYGEN, CryptoFunction.KEYDERIVE],
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "pasarela-a,pasarela-b",
                    "qbank:location": "infra/pasarelas/entrypoint_pasarela.sh (:8443)",
                    "qbank:role": "tls-external-kex",
                    "qbank:priority": "alta",
                    "qbank:wave": "oleada-1",
                    "qbank:target_algorithm": "X25519MLKEM768 (fallback X25519 solo heredado)",
                    "qbank:mosca_x_years": "10",
                    "qbank:mosca_y_years": "2",
                    "qbank:mosca_z_years": "10",
                    "qbank:mosca_urgent": "true",
                    "qbank:europol_rationale": "Riesgo HNDL inmediato sobre tráfico bancario externo.",
                }
            ),
        ),
        Component(
            name="Certificado X.509 externo RSA-2048 (pasarelas)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-ext-tls-cert-rsa2048"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.CERTIFICATE,
                certificate_properties=CertificateProperties(
                    subject_name="CN=pasarela-a.qbank.local,O=QBank",
                    issuer_name="CN=QBank-External-Classic-CA,O=QBank",
                    certificate_format="X.509",
                    certificate_extension="crt",
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "pasarela-a,pasarela-b",
                    "qbank:location": "/pki/external/pasarela-a.crt,pasarela-b.crt",
                    "qbank:role": "tls-external-server-cert",
                    "qbank:priority": "excepcion",
                    "qbank:wave": "excepcion",
                    "qbank:exception_reason": "Certificados públicos de cara al cliente final fuera de alcance y continuidad del cliente heredado (alcance del proyecto).",
                }
            ),
        ),
        Component(
            name="TLS 1.3 (canal externo de pasarelas)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-ext-tls-protocol"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.PROTOCOL,
                protocol_properties=ProtocolProperties(
                    type=ProtocolPropertiesType.TLS,
                    version="1.3",
                    cipher_suites=[
                        ProtocolPropertiesCipherSuite(
                            name="TLS_AES_256_GCM_SHA384",
                            algorithms=[BomRef("qbank-tls-aead-aes256gcm")],
                        )
                    ],
                    crypto_refs=[
                        BomRef("qbank-ext-tls-x25519"),
                        BomRef("qbank-ext-tls-cert-rsa2048"),
                        BomRef("qbank-tls-aead-aes256gcm"),
                    ],
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "pasarela-a,pasarela-b",
                    "qbank:location": "infra/pasarelas/entrypoint_pasarela.sh (:8443)",
                    "qbank:role": "tls-external-protocol",
                    "qbank:priority": "baja",
                    "qbank:wave": "oleada-1",
                    "qbank:europol_rationale": "TLS 1.3 se mantiene como protocolo; se migra su grupo de intercambio de claves.",
                }
            ),
        ),
        # --- 2. Transporte interno mTLS y PKI interna ---
        Component(
            name="X25519 (mTLS interno entre servicios)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-int-tls-x25519"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="1.3.101.110",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.KEY_AGREE,
                    parameter_set_identifier="256",
                    curve="Curve25519",
                    crypto_functions=[CryptoFunction.KEYGEN, CryptoFunction.KEYDERIVE],
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "pasarela-a,pasarela-b,identidad,pagos-a,pagos-b,compensacion,kms",
                    "qbank:location": "infra/servicios/entrypoint_sidecar.sh (:9443)",
                    "qbank:role": "tls-internal-kex",
                    "qbank:priority": "alta",
                    "qbank:wave": "oleada-1",
                    "qbank:target_algorithm": "X25519MLKEM768",
                    "qbank:mosca_x_years": "10",
                    "qbank:mosca_y_years": "2",
                    "qbank:mosca_z_years": "10",
                    "qbank:mosca_urgent": "true",
                    "qbank:europol_rationale": "Riesgo HNDL sobre órdenes interbancarias, PII y llamadas KMS en red interna.",
                }
            ),
        ),
        Component(
            name="RSA-2048 (firma de certificados de la PKI interna)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-int-pki-rsa2048"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="1.2.840.113549.1.1.11",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.SIGNATURE,
                    parameter_set_identifier="2048",
                    padding=CryptoPadding.PKCS1V15,
                    crypto_functions=[CryptoFunction.KEYGEN, CryptoFunction.SIGN, CryptoFunction.VERIFY],
                    classical_security_level=112,
                    nist_quantum_security_level=0,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "pki-init,pasarela-a,pasarela-b,identidad,pagos-a,pagos-b,compensacion,kms",
                    "qbank:location": "infra/pki/generar_pki.sh",
                    "qbank:role": "pki-internal-signature-alg",
                    "qbank:priority": "alta",
                    "qbank:wave": "oleada-2",
                    "qbank:target_algorithm": "ML-DSA-65",
                    "qbank:mosca_x_years": "5",
                    "qbank:mosca_y_years": "3",
                    "qbank:mosca_z_years": "10",
                    "qbank:mosca_urgent": "false",
                    "qbank:europol_rationale": "Identidad raíz de todos los servicios internos; alta criticidad operativa y dependencia previa para mTLS.",
                }
            ),
        ),
        Component(
            name="Certificados X.509 internos mTLS (RSA-2048)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-int-pki-cert-rsa2048"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.CERTIFICATE,
                certificate_properties=CertificateProperties(
                    subject_name="CN=*.qbank.local,O=QBank",
                    issuer_name="CN=QBank-Internal-CA-RSA-2048,O=QBank",
                    signature_algorithm_ref=BomRef("qbank-int-pki-rsa2048"),
                    certificate_format="X.509",
                    certificate_extension="crt",
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "pasarela-a,pasarela-b,identidad,pagos-a,pagos-b,compensacion,kms",
                    "qbank:location": "/pki/internal/*.crt",
                    "qbank:role": "pki-internal-certs",
                    "qbank:priority": "alta",
                    "qbank:wave": "oleada-2",
                    "qbank:target_algorithm": "X.509 ML-DSA-65 (RFC 9881)",
                    "qbank:europol_rationale": "Autenticación mutua entre microservicios bancarios.",
                }
            ),
        ),
        Component(
            name="TLS 1.3 mTLS (malla interna de sidecars)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-int-mtls-protocol"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.PROTOCOL,
                protocol_properties=ProtocolProperties(
                    type=ProtocolPropertiesType.TLS,
                    version="1.3",
                    cipher_suites=[
                        ProtocolPropertiesCipherSuite(
                            name="TLS_AES_256_GCM_SHA384",
                            algorithms=[BomRef("qbank-tls-aead-aes256gcm")],
                        )
                    ],
                    crypto_refs=[
                        BomRef("qbank-int-tls-x25519"),
                        BomRef("qbank-int-pki-cert-rsa2048"),
                        BomRef("qbank-int-pki-rsa2048"),
                        BomRef("qbank-tls-aead-aes256gcm"),
                    ],
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "pasarela-a,pasarela-b,identidad,pagos-a,pagos-b,compensacion,kms",
                    "qbank:location": "infra/servicios/entrypoint_sidecar.sh (:9443)",
                    "qbank:role": "tls-internal-protocol",
                    "qbank:priority": "baja",
                    "qbank:wave": "oleada-1,oleada-2",
                    "qbank:europol_rationale": "Protocolo TLS 1.3 se conserva; se migran intercambio y certificados.",
                }
            ),
        ),
        Component(
            name="AES-256-GCM (cifrado simétrico TLS 1.3)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-tls-aead-aes256gcm"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="2.16.840.1.101.3.4.1.46",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.AE,
                    parameter_set_identifier="256",
                    mode=CryptoMode.GCM,
                    crypto_functions=[CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT, CryptoFunction.TAG],
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "pasarela-a,pasarela-b,identidad,pagos-a,pagos-b,compensacion,kms",
                    "qbank:location": "TLS 1.3 TLS_AES_256_GCM_SHA384",
                    "qbank:role": "tls-symmetric-aead",
                    "qbank:priority": "baja",
                    "qbank:wave": "conservado",
                    "qbank:europol_rationale": "Cifrado simétrico de 256 bits resistente a Grover según NIST IR 8547.",
                }
            ),
        ),
        # --- 3. Identidad y sesiones JWS ---
        Component(
            name="ECDSA P-256 / ES256 (firma de tokens JWS)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-jws-es256"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="1.2.840.10045.4.3.2",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.SIGNATURE,
                    parameter_set_identifier="256",
                    curve="secp256r1",
                    crypto_functions=[CryptoFunction.KEYGEN, CryptoFunction.SIGN, CryptoFunction.VERIFY],
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "identidad,pagos-a,pagos-b",
                    "qbank:location": "servicios/identidad/app.py,servicios/pagos/app.py",
                    "qbank:role": "jws-token-signature",
                    "qbank:priority": "media",
                    "qbank:wave": "oleada-3",
                    "qbank:target_algorithm": "ML-DSA-65 (RFC 9964)",
                    "qbank:mosca_x_years": "0",
                    "qbank:mosca_y_years": "2",
                    "qbank:mosca_z_years": "10",
                    "qbank:mosca_urgent": "false",
                    "qbank:europol_rationale": "Tokens de vida corta (1 h): sin riesgo HNDL de confidencialidad, pero vulnerable a falsificación ante CRQC.",
                }
            ),
        ),
        # --- 4. Pagos ISO 20022 pacs.008 ---
        Component(
            name="ECDSA P-256 / ES256 (firma de órdenes ISO 20022 pacs.008)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-pacs008-es256"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="1.2.840.10045.4.3.2",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.SIGNATURE,
                    parameter_set_identifier="256",
                    curve="secp256r1",
                    crypto_functions=[CryptoFunction.KEYGEN, CryptoFunction.SIGN, CryptoFunction.VERIFY],
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "pagos-a,pagos-b",
                    "qbank:location": "servicios/pagos/app.py",
                    "qbank:role": "pacs008-order-signature",
                    "qbank:priority": "alta",
                    "qbank:wave": "oleada-3",
                    "qbank:target_algorithm": "ML-DSA-65",
                    "qbank:mosca_x_years": "7",
                    "qbank:mosca_y_years": "3",
                    "qbank:mosca_z_years": "10",
                    "qbank:mosca_urgent": "true",
                    "qbank:europol_rationale": "Autenticidad y no repudio de órdenes interbancarias con valor probatorio y retención legal.",
                }
            ),
        ),
        # --- 5. Lotes de liquidación CMS ---
        Component(
            name="RSA-2048 (firma CMS de lotes de liquidación)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-cms-rsa2048"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="1.2.840.113549.1.1.11",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.SIGNATURE,
                    parameter_set_identifier="2048",
                    padding=CryptoPadding.PKCS1V15,
                    crypto_functions=[CryptoFunction.SIGN, CryptoFunction.VERIFY],
                    classical_security_level=112,
                    nist_quantum_security_level=0,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "compensacion,pagos-a,pagos-b",
                    "qbank:location": "servicios/compensacion/app.py,servicios/pagos/app.py",
                    "qbank:role": "cms-batch-signature",
                    "qbank:priority": "alta",
                    "qbank:wave": "oleada-3",
                    "qbank:target_algorithm": "ML-DSA-65 (RFC 9882)",
                    "qbank:mosca_x_years": "10",
                    "qbank:mosca_y_years": "3",
                    "qbank:mosca_z_years": "10",
                    "qbank:mosca_urgent": "true",
                    "qbank:europol_rationale": "Lotes de liquidación archivados a largo plazo para conciliación y auditoría.",
                }
            ),
        ),
        Component(
            name="Certificado X.509 CMS de compensación (RSA-2048)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-cms-cert-rsa2048"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.CERTIFICATE,
                certificate_properties=CertificateProperties(
                    subject_name="CN=compensacion.qbank.local,O=QBank",
                    issuer_name="CN=QBank-CMS-CA-RSA-2048,O=QBank",
                    signature_algorithm_ref=BomRef("qbank-cms-rsa2048"),
                    certificate_format="X.509",
                    certificate_extension="crt",
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "compensacion,pagos-a,pagos-b",
                    "qbank:location": "/pki/cms/compensacion-rsa-2048.crt",
                    "qbank:role": "cms-signer-cert",
                    "qbank:priority": "alta",
                    "qbank:wave": "oleada-3",
                    "qbank:target_algorithm": "X.509 ML-DSA-65",
                    "qbank:europol_rationale": "Certificado firmante y ancla CA de lotes CMS.",
                }
            ),
        ),
        # --- 6. Protección de claves de datos (KMS) ---
        Component(
            name="RSA-2048 OAEP-SHA256 (envoltura de DEK en KMS)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-kms-kek-rsa2048"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="1.2.840.113549.1.1.7",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.PKE,
                    parameter_set_identifier="2048",
                    padding=CryptoPadding.OAEP,
                    crypto_functions=[CryptoFunction.KEYGEN, CryptoFunction.ENCAPSULATE, CryptoFunction.DECAPSULATE],
                    classical_security_level=112,
                    nist_quantum_security_level=0,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "kms,pagos-a,pagos-b,compensacion",
                    "qbank:location": "servicios/kms/app.py",
                    "qbank:role": "kms-dek-wrapping",
                    "qbank:priority": "alta",
                    "qbank:wave": "oleada-4",
                    "qbank:target_algorithm": "ML-KEM-768 + HKDF-SHA256",
                    "qbank:mosca_x_years": "10",
                    "qbank:mosca_y_years": "3",
                    "qbank:mosca_z_years": "10",
                    "qbank:mosca_urgent": "true",
                    "qbank:europol_rationale": "Máxima exposición HNDL: protege las DEK de datos personales (PII) y auditoría bancaria en reposo.",
                }
            ),
        ),
        Component(
            name="AES-256-GCM (cifrado de datos en sobre KMS)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-kms-dek-aes256gcm"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="2.16.840.1.101.3.4.1.46",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.AE,
                    parameter_set_identifier="256",
                    mode=CryptoMode.GCM,
                    crypto_functions=[CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT, CryptoFunction.TAG],
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "kms",
                    "qbank:location": "servicios/kms/app.py",
                    "qbank:role": "kms-data-encryption",
                    "qbank:priority": "baja",
                    "qbank:wave": "conservado",
                    "qbank:europol_rationale": "Cifrado simétrico AES-256-GCM se conserva frente a Grover.",
                }
            ),
        ),
        Component(
            name="SHA-256 (resumen y derivación en firmas, OAEP y HKDF)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-kms-hash-sha256"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="2.16.840.1.101.3.4.2.1",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.HASH,
                    parameter_set_identifier="256",
                    crypto_functions=[CryptoFunction.DIGEST],
                    classical_security_level=128,
                    nist_quantum_security_level=2,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "kms,identidad,pagos-a,pagos-b,compensacion",
                    "qbank:location": "servicios/{kms,identidad,pagos,compensacion}/app.py",
                    "qbank:role": "hash-digest",
                    "qbank:priority": "baja",
                    "qbank:wave": "conservado",
                    "qbank:europol_rationale": "Función hash estándar conservada (SHA-512 adicional en CMS ML-DSA-65).",
                }
            ),
        ),
        # --- 7. Cliente heredado (excepción por compatibilidad) ---
        Component(
            name="X25519 / OpenSSL 3.0.22 (cliente heredado clásico)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-legacy-client-tls-x25519"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                oid="1.3.101.110",
                algorithm_properties=AlgorithmProperties(
                    primitive=CryptoPrimitive.KEY_AGREE,
                    parameter_set_identifier="256",
                    curve="Curve25519",
                    crypto_functions=[CryptoFunction.KEYDERIVE],
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "cliente-heredado",
                    "qbank:location": "clientes/heredado/cliente_heredado.py",
                    "qbank:role": "legacy-client-tls-kex",
                    "qbank:priority": "excepcion",
                    "qbank:wave": "excepcion",
                    "qbank:exception_reason": "Ruta clásica mantenida deliberadamente para validar continuidad de clientes no migrados (OE3).",
                }
            ),
        ),
        # --- 8. Frontera de confianza de Apache Fineract (ADR 0001) ---
        Component(
            name="Criptografía interna de Apache Fineract (Java 21 / Spring Security)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-fineract-internal-crypto"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                related_crypto_material_properties=RelatedCryptoMaterialProperties(
                    type=RelatedCryptoMaterialType.OTHER,
                    state=RelatedCryptoMaterialState.ACTIVE,
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "fineract",
                    "qbank:location": "apache/fineract:1.12.1 (imagen oficial sin modificar)",
                    "qbank:role": "fineract-internal-crypto",
                    "qbank:priority": "excepcion",
                    "qbank:wave": "excepcion",
                    "qbank:exception_reason": "Excepción declarada en ADR 0001: núcleo Fineract sin modificar dentro de la frontera de confianza.",
                }
            ),
        ),
        Component(
            name="Conexión JDBC Fineract → PostgreSQL (core_net)",
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=BomRef("qbank-fineract-db-connection"),
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.PROTOCOL,
                protocol_properties=ProtocolProperties(
                    type=ProtocolPropertiesType.OTHER,
                    version="jdbc-postgresql-plain",
                ),
            ),
            properties=_props(
                {
                    "qbank:service": "fineract,postgres",
                    "qbank:location": "compose.yaml (core_net, jdbc:postgresql://postgres:5432)",
                    "qbank:role": "fineract-db-connection",
                    "qbank:priority": "excepcion",
                    "qbank:wave": "excepcion",
                    "qbank:exception_reason": "Excepción declarada en ADR 0001: conexión interna del núcleo a su persistencia aislada en core_net.",
                }
            ),
        ),
    ]

    for comp in components:
        bom.components.add(comp)

    # Relaciones de dependencia entre protocolos, certificados y algoritmos
    bom.dependencies.add(
        Dependency(
            ref=BomRef("qbank-system"),
            dependencies=[Dependency(ref=c.bom_ref) for c in components],
        )
    )
    bom.dependencies.add(
        Dependency(
            ref=BomRef("qbank-ext-tls-protocol"),
            dependencies=[
                Dependency(ref=BomRef("qbank-ext-tls-x25519")),
                Dependency(ref=BomRef("qbank-ext-tls-cert-rsa2048")),
                Dependency(ref=BomRef("qbank-tls-aead-aes256gcm")),
            ],
        )
    )
    bom.dependencies.add(
        Dependency(
            ref=BomRef("qbank-int-mtls-protocol"),
            dependencies=[
                Dependency(ref=BomRef("qbank-int-tls-x25519")),
                Dependency(ref=BomRef("qbank-int-pki-cert-rsa2048")),
                Dependency(ref=BomRef("qbank-int-pki-rsa2048")),
                Dependency(ref=BomRef("qbank-tls-aead-aes256gcm")),
            ],
        )
    )
    bom.dependencies.add(
        Dependency(
            ref=BomRef("qbank-int-pki-cert-rsa2048"),
            dependencies=[Dependency(ref=BomRef("qbank-int-pki-rsa2048"))],
        )
    )
    bom.dependencies.add(
        Dependency(
            ref=BomRef("qbank-cms-cert-rsa2048"),
            dependencies=[Dependency(ref=BomRef("qbank-cms-rsa2048"))],
        )
    )
    bom.dependencies.add(
        Dependency(
            ref=BomRef("qbank-kms-kek-rsa2048"),
            dependencies=[
                Dependency(ref=BomRef("qbank-kms-dek-aes256gcm")),
                Dependency(ref=BomRef("qbank-kms-hash-sha256")),
            ],
        )
    )
    return bom


def main() -> int:
    bom = build_manual_cbom()
    serialized = JsonV1Dot6(bom).output_as_string(indent=2)

    # Validación estricta contra el esquema JSON oficial CycloneDX 1.6
    validator = JsonStrictValidator(SchemaVersion.V1_6)
    validation_error = validator.validate_str(serialized)
    if validation_error is not None:
        print(f"ERROR de validación CycloneDX 1.6: {validation_error}", file=sys.stderr)
        return 1

    out_path = Path(
        sys.argv[1]
        if len(sys.argv) > 1
        else "/out/inventario-manual.cdx.json"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(serialized + "\n", encoding="utf-8")

    data = json.loads(serialized)
    print(
        json.dumps(
            {
                "status": "OK",
                "schema_validated": "CycloneDX 1.6 (strict)",
                "components_count": len(data.get("components", [])),
                "dependencies_count": len(data.get("dependencies", [])),
                "output": str(out_path),
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
