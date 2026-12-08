import fs from "node:fs";
import path from "node:path";

const EVIDENCIAS_DIR = path.resolve(process.cwd(), "../docs/evidencias");

function loadJson<T>(relPath: string): T {
  const full = path.join(EVIDENCIAS_DIR, relPath);
  return JSON.parse(fs.readFileSync(full, "utf-8")) as T;
}

function mean(values: number[]): number {
  return values.reduce((a, b) => a + b, 0) / values.length;
}

function variance(values: number[]): number {
  const m = mean(values);
  return values.reduce((acc, v) => acc + (v - m) ** 2, 0) / (values.length - 1);
}

function ci95(values: number[]): [number, number] {
  const m = mean(values);
  const sd = Math.sqrt(variance(values));
  const half = 2.7764451051977987 * (sd / Math.sqrt(values.length));
  return [Number((m - half).toFixed(2)), Number((m + half).toFixed(2))];
}

function logGamma(z: number): number {
  const g = 7;
  const p = [
    0.99999999999980993, 676.5203681218851, -1259.1392167224028,
    771.32342877765313, -176.61502916214059, 12.507343278686905,
    -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7,
  ];
  if (z < 0.5) return Math.log(Math.PI / Math.sin(Math.PI * z)) - logGamma(1 - z);
  const zm = z - 1;
  let x = p[0]!;
  for (let i = 1; i < g + 2; i++) x += p[i]! / (zm + i);
  const t = zm + g + 0.5;
  return 0.5 * Math.log(2 * Math.PI) + (zm + 0.5) * Math.log(t) - t + Math.log(x);
}

function welchDiffCi95Pct(x: number[], y: number[]): { p: number; maxDropPct: number } {
  const n1 = x.length;
  const n2 = y.length;
  const m1 = mean(x);
  const m2 = mean(y);
  const v1 = variance(x);
  const v2 = variance(y);
  const se = Math.sqrt(v1 / n1 + v2 / n2);
  const diff = m1 - m2;
  const t = Math.abs(diff / se);
  const df =
    (v1 / n1 + v2 / n2) ** 2 /
    ((v1 / n1) ** 2 / (n1 - 1) + (v2 / n2) ** 2 / (n2 - 1));
  const twoSidedP = (absT: number): number => {
    const c = Math.exp(logGamma((df + 1) / 2) - logGamma(df / 2)) / Math.sqrt(df * Math.PI);
    const pdf = (u: number) => c * (1 + (u * u) / df) ** (-(df + 1) / 2);
    const steps = 2000;
    const h = absT / steps;
    let sum = pdf(0) + pdf(absT);
    for (let i = 1; i < steps; i++) sum += (i % 2 === 1 ? 4 : 2) * pdf(i * h);
    return Math.max(0, Math.min(1, 1 - 2 * ((sum * h) / 3)));
  };
  let lo = 1.5;
  let hi = 5.0;
  for (let i = 0; i < 60; i++) {
    const mid = (lo + hi) / 2;
    if (twoSidedP(mid) > 0.05) lo = mid;
    else hi = mid;
  }
  const tCrit = (lo + hi) / 2;
  const upperDrop = diff + tCrit * se;
  return {
    p: twoSidedP(t),
    maxDropPct: Number(((upperDrop / m1) * 100).toFixed(1)),
  };
}

function welchPValue(x: number[], y: number[]): number {
  return welchDiffCi95Pct(x, y).p;
}

const HUMAN_ASSET_META: Record<string, { area: string; beforeShort: string; afterShort: string }> = {
  "qbank-ext-tls-x25519": { area: "Conexión clientes (TLS)", beforeShort: "X25519", afterShort: "X25519MLKEM768" },
  "qbank-int-tls-x25519": { area: "Red interna (mTLS)", beforeShort: "X25519", afterShort: "X25519MLKEM768" },
  "qbank-int-pki-rsa2048": { area: "Firma de identidad interna", beforeShort: "RSA-2048", afterShort: "ML-DSA-65" },
  "qbank-int-pki-cert-rsa2048": { area: "Certificados internos (8)", beforeShort: "X.509 RSA-2048", afterShort: "X.509 ML-DSA-65" },
  "qbank-jws-es256": { area: "Tokens de sesión (JWS)", beforeShort: "ES256", afterShort: "ML-DSA-65" },
  "qbank-pacs008-es256": { area: "Órdenes de pago ISO 20022", beforeShort: "ES256", afterShort: "ML-DSA-65" },
  "qbank-cms-rsa2048": { area: "Firma de lotes bancarios", beforeShort: "RSA-2048", afterShort: "ML-DSA-65 · SHA-512" },
  "qbank-cms-cert-rsa2048": { area: "Certificado de lotes CMS", beforeShort: "X.509 RSA-2048", afterShort: "X.509 ML-DSA-65" },
  "qbank-kms-kek-rsa2048": { area: "Protección de claves (KMS)", beforeShort: "RSA-2048 OAEP", afterShort: "ML-KEM-768 · HKDF" },
  "qbank-ext-tls-protocol": { area: "Protocolo de canal externo", beforeShort: "TLS 1.3", afterShort: "TLS 1.3" },
  "qbank-int-mtls-protocol": { area: "Protocolo de red interna", beforeShort: "TLS 1.3 mTLS", afterShort: "TLS 1.3 mTLS" },
  "qbank-tls-aead-aes256gcm": { area: "Cifrado de tráfico en red", beforeShort: "AES-256-GCM", afterShort: "AES-256-GCM" },
  "qbank-kms-dek-aes256gcm": { area: "Cifrado de datos de clientes", beforeShort: "AES-256-GCM", afterShort: "AES-256-GCM" },
  "qbank-kms-hash-sha256": { area: "Resúmenes y derivación", beforeShort: "SHA-256", afterShort: "SHA-256" },
  "qbank-ext-tls-cert-rsa2048": { area: "Certificado público externo", beforeShort: "RSA-2048", afterShort: "RSA-2048 (compat.)" },
  "qbank-legacy-client-tls-x25519": { area: "Cliente antiguo (heredado)", beforeShort: "X25519 · OpenSSL 3.0", afterShort: "X25519 (compat.)" },
  "qbank-fineract-internal-crypto": { area: "Interior del núcleo Fineract", beforeShort: "Java 21 / Spring", afterShort: "Frontera núcleo" },
  "qbank-fineract-db-connection": { area: "Enlace Fineract ↔ PostgreSQL", beforeShort: "JDBC core_net", afterShort: "Red aislada" },
};

export interface Oe4ModeSummary {
  id: "clasico" | "hibrido" | "poscuantico";
  label: string;
  tpsMedian: number;
  tpsMean: number;
  tpsStdev: number;
  tpsCi95: [number, number];
  p50Ms: number;
  p95Ms: number;
  saldoP50Ms: number;
  internaP50Ms: number;
  interbancariaP50Ms: number;
  cmsP50Ms: number;
  cmsDerBytes: number;
  tlsExtP50Ms: number;
  mtlsIntP50Ms: number;
  mtlsIntP95Ms: number;
  errors: number;
  runs: Array<{ run: number; tps: number; p50: number; p95: number }>;
}

export interface SizeGrowthItem {
  id: string;
  label: string;
  beforeBytes: number;
  afterBytes: number;
  ratio: number;
}

export interface OpSlopeItem {
  key: string;
  label: string;
  start: number;
  end: number;
}

export interface WaveRow {
  id: string;
  step: string;
  shortLabel: string;
  axisLabel: string;
  surface: string;
  attempted: number;
  failed: number;
  inFlight: string;
  cmsOrders: number;
  cmsAlg: string;
  discrepancyEur: string;
  negatives: string;
}

export interface CbomAssetRow {
  id: string;
  area: string;
  priority: string;
  before: string;
  after: string;
  status: string;
}

export interface DiscoveryLayerItem {
  id: string;
  label: string;
  recallPct: number;
  highPriority: string;
}

export interface KemComparisonRow {
  id: string;
  group: string;
  shortLabel: string;
  provider: string;
  keyShareHex: string;
  keyShareBytes: number;
  handshakeBytes: number;
  p50Ms: number;
  p95Ms: number;
}

export interface Oe5TrialRow {
  id: string;
  trial: string;
  change: string;
  mechanism: string;
  windowSec: number;
  flows: string;
  businessLines: number;
  status: string;
}

export interface QBankDashboardData {
  oe4: {
    modes: Oe4ModeSummary[];
    welchTpsP: number;
    welchP50P: number;
    welchP95P: number;
    tpsCi95MaxDropPct: number;
    tpsDeltaPct: number;
    p50DeltaPct: number;
    mtlsDeltaPct: number;
    sizeGrowth: SizeGrowthItem[];
    operationSlope: OpSlopeItem[];
    handshakeBars: Array<{ key: string; label: string; axisLabel: string; value: number }>;
  };
  oe3: {
    totalAttempted: number;
    totalFailed: number;
    totalCmsOrders: number;
    totalNegatives: number;
    kmsRewrapped: number;
    kmsNativeMlKem: number;
    kmsTotalMlKem: number;
    kmsRemainingRsa: number;
    kmsGrowthRatio: number;
    waves: WaveRow[];
  };
  oe2: {
    migrated: number;
    prioritizedTotal: number;
    conserved: number;
    exceptions: number;
    latentCount: number;
    recallGlobalPct: number;
    recallHighPct: number;
    thirdPartyRecallPct: number;
    precisionStrictPct: number;
    pqauditBefore: number;
    pqauditAfter: number;
    theiaErrors: number;
    theiaPqcCerts: number;
    opensslPqcCerts: number;
    discoveryLayers: DiscoveryLayerItem[];
    assets: CbomAssetRow[];
  };
  oe5: {
    businessDiffLines: number;
    trials: Oe5TrialRow[];
    kemComparison: KemComparisonRow[];
  };
}

interface RawOe4 {
  runs: Array<{
    run: number;
    transfers_per_second: number;
    latency_ms: { global: { median: number; p95: number } };
  }>;
  summary_across_runs: {
    total_errors: number;
    transfers_per_second: { median: number; mean: number; stdev: number };
  };
  pooled_operations: {
    global: { median_ms: number; p95_ms: number };
    by_operation: Record<string, { median_ms: number; p95_ms: number }>;
  };
  cms_batch_benchmark: {
    cms_der_bytes_median: number;
    duration_ms: { median: number };
  };
  tls_handshake_benchmark: {
    external_tls: { latency_ms: { median: number } };
    internal_mtls: { latency_ms: { median: number; p95: number } };
  };
  artifact_sizes_bytes: {
    internal_cert_der_bytes: number;
    pki_internal_signature_bytes: number;
    jws_signature_bytes: number;
    kms_public_key_bytes: number;
    x25519_public_key_bytes: number;
  };
}

interface RawContinuity {
  total_attempted: number;
  total_failed: number;
  reloads_summary?: {
    total_reloads: number;
    reloads_with_in_flight_traffic: number;
  };
  cms_settlement: { orders_count: number; cms_alg: string };
  reconciliation: { max_discrepancy_eur: string };
}

export function loadQBankData(): QBankDashboardData {
  const mCl = loadJson<RawOe4>("2026-12-04-linea-base/medicion-clasica.json");
  const mHi = loadJson<RawOe4>("2026-12-06-oleada2-pki-interna/medicion-hibrida.json");
  const mPq = loadJson<RawOe4>("2026-12-06-oleada4-kms/medicion-poscuantica.json");

  const buildMode = (
    id: "clasico" | "hibrido" | "poscuantico",
    label: string,
    raw: RawOe4,
  ): Oe4ModeSummary => {
    const tpsVals = raw.runs.map((r) => r.transfers_per_second);
    const byOp = raw.pooled_operations.by_operation;
    return {
      id,
      label,
      tpsMedian: raw.summary_across_runs.transfers_per_second.median,
      tpsMean: raw.summary_across_runs.transfers_per_second.mean,
      tpsStdev: raw.summary_across_runs.transfers_per_second.stdev,
      tpsCi95: ci95(tpsVals),
      p50Ms: raw.pooled_operations.global.median_ms,
      p95Ms: raw.pooled_operations.global.p95_ms,
      saldoP50Ms: byOp["consulta_saldo"]!.median_ms,
      internaP50Ms: byOp["transferencia_interna"]!.median_ms,
      interbancariaP50Ms: byOp["transferencia_interbancaria"]!.median_ms,
      cmsP50Ms: raw.cms_batch_benchmark.duration_ms.median,
      cmsDerBytes: raw.cms_batch_benchmark.cms_der_bytes_median,
      tlsExtP50Ms: raw.tls_handshake_benchmark.external_tls.latency_ms.median,
      mtlsIntP50Ms: raw.tls_handshake_benchmark.internal_mtls.latency_ms.median,
      mtlsIntP95Ms: raw.tls_handshake_benchmark.internal_mtls.latency_ms.p95,
      errors: raw.summary_across_runs.total_errors,
      runs: raw.runs.map((r) => ({
        run: r.run,
        tps: r.transfers_per_second,
        p50: r.latency_ms.global.median,
        p95: r.latency_ms.global.p95,
      })),
    };
  };

  const modes = [
    buildMode("clasico", "Clásico", mCl),
    buildMode("hibrido", "Híbrido", mHi),
    buildMode("poscuantico", "Poscuántico", mPq),
  ];

  const cl = modes[0]!;
  const hi = modes[1]!;
  const pq = modes[2]!;

  const rw = loadJson<{
    total_envelopes_rewrapped: number;
    bytes_avg_before: number;
    bytes_avg_after: number;
    storage_growth_ratio: number;
  }>("2026-12-06-oleada4-kms/rewrap-lotes.json");

  const sizeGrowth: SizeGrowthItem[] = [
    {
      id: "sig-es256",
      label: "Firma de pagos y sesión",
      beforeBytes: mCl.artifact_sizes_bytes.jws_signature_bytes,
      afterBytes: mPq.artifact_sizes_bytes.jws_signature_bytes,
      ratio: Number((mPq.artifact_sizes_bytes.jws_signature_bytes / mCl.artifact_sizes_bytes.jws_signature_bytes).toFixed(2)),
    },
    {
      id: "kem-pub",
      label: "Clave de intercambio",
      beforeBytes: mCl.artifact_sizes_bytes.x25519_public_key_bytes,
      afterBytes: mPq.artifact_sizes_bytes.kms_public_key_bytes,
      ratio: Number((mPq.artifact_sizes_bytes.kms_public_key_bytes / mCl.artifact_sizes_bytes.x25519_public_key_bytes).toFixed(2)),
    },
    {
      id: "sig-rsa",
      label: "Firma RSA → ML-DSA",
      beforeBytes: mCl.artifact_sizes_bytes.pki_internal_signature_bytes,
      afterBytes: mPq.artifact_sizes_bytes.pki_internal_signature_bytes,
      ratio: Number((mPq.artifact_sizes_bytes.pki_internal_signature_bytes / mCl.artifact_sizes_bytes.pki_internal_signature_bytes).toFixed(2)),
    },
    {
      id: "cert-leaf",
      label: "Certificado interno",
      beforeBytes: mCl.artifact_sizes_bytes.internal_cert_der_bytes,
      afterBytes: mPq.artifact_sizes_bytes.internal_cert_der_bytes,
      ratio: Number((mPq.artifact_sizes_bytes.internal_cert_der_bytes / mCl.artifact_sizes_bytes.internal_cert_der_bytes).toFixed(2)),
    },
    { id: "mtls-hs", label: "Conexión interna mTLS", beforeBytes: 6135, afterBytes: 26433, ratio: Number((26433 / 6135).toFixed(2)) },
    {
      id: "cms-der",
      label: "Lote interbancario (10)",
      beforeBytes: cl.cmsDerBytes,
      afterBytes: pq.cmsDerBytes,
      ratio: Number((pq.cmsDerBytes / cl.cmsDerBytes).toFixed(2)),
    },
    {
      id: "kms-env",
      label: "Sobre de datos (KMS)",
      beforeBytes: Math.round(rw.bytes_avg_before),
      afterBytes: Math.round(rw.bytes_avg_after),
      ratio: rw.storage_growth_ratio,
    },
  ];

  const operationSlope: OpSlopeItem[] = [
    { key: "saldo", label: "Saldo", start: cl.saldoP50Ms, end: pq.saldoP50Ms },
    { key: "interna", label: "Interna", start: cl.internaP50Ms, end: pq.internaP50Ms },
    { key: "interbancaria", label: "Interbancaria", start: cl.interbancariaP50Ms, end: pq.interbancariaP50Ms },
    { key: "cms", label: "Lote CMS", start: cl.cmsP50Ms, end: pq.cmsP50Ms },
  ];

  const handshakeBars = [
    { key: "ext-cl", label: "Externa clásica", axisLabel: "Ext. Clás.", value: cl.tlsExtP50Ms },
    { key: "ext-pq", label: "Externa poscuántica", axisLabel: "Ext. PQ", value: pq.tlsExtP50Ms },
    { key: "int-cl", label: "Interna clásica", axisLabel: "Int. Clás.", value: cl.mtlsIntP50Ms },
    { key: "int-hi", label: "Interna híbrida", axisLabel: "Int. Híb.", value: hi.mtlsIntP50Ms },
    { key: "int-pq", label: "Interna poscuántica", axisLabel: "Int. PQ", value: pq.mtlsIntP50Ms },
  ];

  const c1 = loadJson<RawContinuity>("2026-12-04-oleada1-tls-hibrido/continuidad-oleada1.json");
  const c2 = loadJson<RawContinuity>("2026-12-06-oleada2-pki-interna/continuidad-oleada2.json");
  const c3 = loadJson<RawContinuity>("2026-12-06-oleada3-firmas/continuidad-oleada3.json");
  const c4 = loadJson<RawContinuity>("2026-12-06-oleada4-kms/continuidad-oleada4.json");

  const waves: WaveRow[] = [
    {
      id: "o1",
      step: "1 · Canales externos",
      shortLabel: "1 · Canales",
      axisLabel: "Canales",
      surface: "TLS · X25519MLKEM768",
      attempted: c1.total_attempted,
      failed: c1.total_failed,
      inFlight: "6 etapas",
      cmsOrders: c1.cms_settlement.orders_count,
      cmsAlg: c1.cms_settlement.cms_alg,
      discrepancyEur: `${c1.reconciliation.max_discrepancy_eur.replace(".", ",")} EUR`,
      negatives: "—",
    },
    {
      id: "o2",
      step: "2 · Identidad interna",
      shortLabel: "2 · Identidad",
      axisLabel: "Identidad",
      surface: "mTLS · ML-DSA-65",
      attempted: c2.total_attempted,
      failed: c2.total_failed,
      inFlight: `${c2.reloads_summary?.reloads_with_in_flight_traffic}/${c2.reloads_summary?.total_reloads}`,
      cmsOrders: c2.cms_settlement.orders_count,
      cmsAlg: c2.cms_settlement.cms_alg,
      discrepancyEur: `${c2.reconciliation.max_discrepancy_eur.replace(".", ",")} EUR`,
      negatives: "2 / 2",
    },
    {
      id: "o3",
      step: "3 · Firmas de pagos",
      shortLabel: "3 · Firmas",
      axisLabel: "Firmas",
      surface: "JWS · pacs.008 · CMS",
      attempted: c3.total_attempted,
      failed: c3.total_failed,
      inFlight: `${c3.reloads_summary?.reloads_with_in_flight_traffic}/${c3.reloads_summary?.total_reloads}`,
      cmsOrders: c3.cms_settlement.orders_count,
      cmsAlg: c3.cms_settlement.cms_alg,
      discrepancyEur: `${c3.reconciliation.max_discrepancy_eur.replace(".", ",")} EUR`,
      negatives: "7 / 7",
    },
    {
      id: "o4",
      step: "4 · Claves de datos",
      shortLabel: "4 · Claves",
      axisLabel: "Claves",
      surface: "KMS · ML-KEM-768",
      attempted: c4.total_attempted,
      failed: c4.total_failed,
      inFlight: `${c4.reloads_summary?.reloads_with_in_flight_traffic}/${c4.reloads_summary?.total_reloads}`,
      cmsOrders: c4.cms_settlement.orders_count,
      cmsAlg: c4.cms_settlement.cms_alg,
      discrepancyEur: `${c4.reconciliation.max_discrepancy_eur.replace(".", ",")} EUR`,
      negatives: "5 / 5",
    },
  ];

  const cotejo = loadJson<{
    by_layer: Record<string, { recall_pct: number; high_priority_detected: string }>;
    primary_metric_raw_strict: { precision_pct: number; recall_pct: number };
    high_priority_recall: { recall_pct: number };
  }>("2026-12-04-cbom-inicial/cotejo-oe2.json");

  const compCbom = loadJson<{
    conserved_quantum_safe_assets: number;
    justified_exceptions_remaining: number;
    latent_oe5_assets_remaining: string[];
    theia_post_migration_finding: {
      theia_unknown_algorithm_errors: number;
      theia_pqc_certificates_detected: number;
      openssl36_internal_mldsa65_certificates_verified: number;
      openssl36_cms_mldsa65_certificates_verified: number;
    };
    pqaudit_external_scores: Record<string, number>;
    comparison_by_asset: Array<{
      bom_ref: string;
      priority: string;
      before: string;
      after: string;
      status: string;
    }>;
  }>("2026-12-06-oleada4-kms/comparativa-cbom.json");

  const discoveryLayers: DiscoveryLayerItem[] = [
    { id: "all", label: "Inventario combinado", recallPct: cotejo.primary_metric_raw_strict.recall_pct, highPriority: "8/8" },
    { id: "custom", label: "Análisis propio", recallPct: cotejo.by_layer["custom_scripts_union"]!.recall_pct, highPriority: cotejo.by_layer["custom_scripts_union"]!.high_priority_detected },
    { id: "third", label: "Escáneres externos", recallPct: cotejo.by_layer["third_party_union"]!.recall_pct, highPriority: cotejo.by_layer["third_party_union"]!.high_priority_detected },
    { id: "theia", label: "CBOMkit-theia", recallPct: cotejo.by_layer["third_party_cbomkit_theia"]!.recall_pct, highPriority: cotejo.by_layer["third_party_cbomkit_theia"]!.high_priority_detected },
    { id: "pqaudit", label: "pqaudit", recallPct: cotejo.by_layer["third_party_pqaudit"]!.recall_pct, highPriority: cotejo.by_layer["third_party_pqaudit"]!.high_priority_detected },
  ];

  const oe5Raw = loadJson<{
    business_code_verification: { servicios_diff_lines: number };
    trials: {
      "1_tls_mlkem1024": { window: { config_apply_seconds: number } };
      "2_kms_mlkem1024": { window: { config_apply_seconds: number } };
      "3a_cms_slhdsa": { window: { config_apply_seconds: number } };
      "3b_pki_slhdsa_root": {
        window: { pki_generation_seconds: number; dual_rotation_21_reloads_seconds: number };
      };
    };
  }>("2026-12-06-oe5-agilidad/ensayos-oe5-qbank.json");

  const hqcRaw = loadJson<{
    window: { sidecar_start_seconds: number };
    comparison_same_isolated_host: Record<
      string,
      {
        wire: {
          server_key_share_hex: string;
          server_key_exchange_bytes: number;
          handshake_bytes_no_tickets: number;
        };
        benchmark_200_mtls: { latency_ms: { median: number; p95: number } };
      }
    >;
  }>("2026-12-06-oe5-agilidad/ensayo-oe5-4-hqc-oqs.json");

  const kemOrder: Array<[string, string, string]> = [
    ["X25519MLKEM768", "ML-KEM-768", "default"],
    ["SecP384r1MLKEM1024", "ML-KEM-1024", "default"],
    ["hqc1", "HQC puro", "oqsprovider"],
    ["x25519_hqc1", "HQC híbrido", "oqsprovider"],
  ];

  const kemComparison: KemComparisonRow[] = kemOrder.map(([group, shortLabel, provider]) => {
    const item = hqcRaw.comparison_same_isolated_host[group]!;
    return {
      id: group,
      group,
      shortLabel,
      provider,
      keyShareHex: item.wire.server_key_share_hex,
      keyShareBytes: item.wire.server_key_exchange_bytes,
      handshakeBytes: item.wire.handshake_bytes_no_tickets,
      p50Ms: item.benchmark_200_mtls.latency_ms.median,
      p95Ms: item.benchmark_200_mtls.latency_ms.p95,
    };
  });

  const trials: Oe5TrialRow[] = [
    {
      id: "t1",
      trial: "Más seguridad en red (TLS)",
      change: "ML-KEM-768 → 1024",
      mechanism: "Recarga en vivo",
      windowSec: oe5Raw.trials["1_tls_mlkem1024"].window.config_apply_seconds,
      flows: "6 / 6",
      businessLines: 0,
      status: "OK",
    },
    {
      id: "t2",
      trial: "Más seguridad en claves (KMS)",
      change: "ML-KEM-768 → 1024",
      mechanism: "Política en vivo",
      windowSec: oe5Raw.trials["2_kms_mlkem1024"].window.config_apply_seconds,
      flows: "6 / 6",
      businessLines: 0,
      status: "OK",
    },
    {
      id: "t3a",
      trial: "Firma por hashes en lotes",
      change: "ML-DSA → SLH-DSA",
      mechanism: "Política en vivo",
      windowSec: oe5Raw.trials["3a_cms_slhdsa"].window.config_apply_seconds,
      flows: "6 / 6",
      businessLines: 0,
      status: "OK",
    },
    {
      id: "t3b",
      trial: "Autoridad raíz por hashes",
      change: "CA ML-DSA → SLH-DSA",
      mechanism: "Rotación dual",
      windowSec: Number(
        (
          oe5Raw.trials["3b_pki_slhdsa_root"].window.pki_generation_seconds +
          oe5Raw.trials["3b_pki_slhdsa_root"].window.dual_rotation_21_reloads_seconds
        ).toFixed(3),
      ),
      flows: "6 / 6",
      businessLines: 0,
      status: "CA OK · Hoja N/D",
    },
    {
      id: "t4",
      trial: "Respaldo por códigos (HQC)",
      change: "ML-KEM → HQC",
      mechanism: "Reinicio sidecar",
      windowSec: hqcRaw.window.sidecar_start_seconds,
      flows: "mTLS 200",
      businessLines: 0,
      status: "Aislado",
    },
  ];

  const prioRank: Record<string, number> = { alta: 0, media: 1, baja: 2, excepcion: 3, respaldo: 4 };

  const latentRows: CbomAssetRow[] = [
    {
      id: "oe5-mlkem-1024",
      area: "Respaldo nivel 5 (TLS y KMS)",
      priority: "respaldo",
      before: "Inactivo",
      after: "ML-KEM-1024 · SecP384r1",
      status: "latente_oe5",
    },
    {
      id: "oe5-slh-dsa",
      area: "Respaldo por hashes (CMS y CA)",
      priority: "respaldo",
      before: "Inactivo",
      after: "SLH-DSA-SHA2-128f",
      status: "latente_oe5",
    },
    {
      id: "oe5-hqc-128",
      area: "Respaldo por códigos (aislado)",
      priority: "respaldo",
      before: "Inactivo",
      after: "HQC-128 · oqs-provider",
      status: "latente_oe5",
    },
  ];

  const tpsWelch = welchDiffCi95Pct(cl.runs.map((r) => r.tps), pq.runs.map((r) => r.tps));

  return {
    oe4: {
      modes,
      welchTpsP: Number(tpsWelch.p.toFixed(3)),
      welchP50P: Number(welchPValue(cl.runs.map((r) => r.p50), pq.runs.map((r) => r.p50)).toFixed(3)),
      welchP95P: Number(welchPValue(cl.runs.map((r) => r.p95), pq.runs.map((r) => r.p95)).toFixed(3)),
      tpsCi95MaxDropPct: tpsWelch.maxDropPct,
      tpsDeltaPct: Number((((pq.tpsMean - cl.tpsMean) / cl.tpsMean) * 100).toFixed(1)),
      p50DeltaPct: Number((((pq.p50Ms - cl.p50Ms) / cl.p50Ms) * 100).toFixed(1)),
      mtlsDeltaPct: Number((((pq.mtlsIntP50Ms - cl.mtlsIntP50Ms) / cl.mtlsIntP50Ms) * 100).toFixed(1)),
      sizeGrowth,
      operationSlope,
      handshakeBars,
    },
    oe3: {
      totalAttempted: waves.reduce((s, w) => s + w.attempted, 0),
      totalFailed: waves.reduce((s, w) => s + w.failed, 0),
      totalCmsOrders: waves.reduce((s, w) => s + w.cmsOrders, 0),
      totalNegatives: 14,
      kmsRewrapped: rw.total_envelopes_rewrapped,
      kmsNativeMlKem: 992 - rw.total_envelopes_rewrapped,
      kmsTotalMlKem: 992,
      kmsRemainingRsa: 0,
      kmsGrowthRatio: rw.storage_growth_ratio,
      waves,
    },
    oe2: {
      migrated: compCbom.comparison_by_asset.filter((a) => a.status.startsWith("migrado")).length,
      prioritizedTotal: 9,
      conserved: compCbom.conserved_quantum_safe_assets,
      exceptions: compCbom.justified_exceptions_remaining,
      latentCount: compCbom.latent_oe5_assets_remaining.length,
      recallGlobalPct: cotejo.primary_metric_raw_strict.recall_pct,
      recallHighPct: cotejo.high_priority_recall.recall_pct,
      thirdPartyRecallPct: cotejo.by_layer["third_party_union"]!.recall_pct,
      precisionStrictPct: cotejo.primary_metric_raw_strict.precision_pct,
      pqauditBefore: 30,
      pqauditAfter: compCbom.pqaudit_external_scores["pasarela-a:8443"] ?? 80,
      theiaErrors: compCbom.theia_post_migration_finding.theia_unknown_algorithm_errors,
      theiaPqcCerts: compCbom.theia_post_migration_finding.theia_pqc_certificates_detected,
      opensslPqcCerts:
        compCbom.theia_post_migration_finding.openssl36_internal_mldsa65_certificates_verified +
        compCbom.theia_post_migration_finding.openssl36_cms_mldsa65_certificates_verified,
      discoveryLayers,
      assets: [
        ...compCbom.comparison_by_asset.map((a) => {
          const meta = HUMAN_ASSET_META[a.bom_ref];
          return {
            id: a.bom_ref,
            area: meta?.area ?? a.bom_ref,
            priority: a.priority,
            before: meta?.beforeShort ?? a.before,
            after: meta?.afterShort ?? a.after,
            status: a.status,
          };
        }),
        ...latentRows,
      ].sort((a, b) => (prioRank[a.priority] ?? 9) - (prioRank[b.priority] ?? 9)),
    },
    oe5: {
      businessDiffLines: oe5Raw.business_code_verification.servicios_diff_lines,
      trials,
      kemComparison,
    },
  };
}
