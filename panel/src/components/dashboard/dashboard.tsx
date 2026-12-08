"use client";

import { useMemo, useState } from "react";
import { ShieldCheck } from "lucide-react";
import type {
  CbomAssetRow,
  Oe5TrialRow,
  QBankDashboardData,
} from "@/lib/qbank-data";
import { applyTheme, type Theme } from "@/lib/theme";
import { MetricCard } from "@/components/ui/metric-card/metric-card";
import { Badge, type BadgeTone } from "@/components/ui/badge/badge";
import SegmentedControl from "@/components/ui/segmented-control/segmented-control";
import { ThemeSwitch } from "@/components/ui/theme-switch/theme-switch";
import { Surface } from "@/components/ui/surface/surface";
import { LineChart } from "@/components/ui/line-chart/line-chart";
import { SlopeChart } from "@/components/ui/slope-chart/slope-chart";
import { BarChart } from "@/components/ui/bar-chart/bar-chart";
import { DonutChart } from "@/components/ui/donut-chart/donut-chart";
import { Gauge } from "@/components/ui/gauge/gauge";
import { SplitBar } from "@/components/ui/split-bar/split-bar";
import { BarList } from "@/components/ui/bar-list/bar-list";
import {
  SortableDataTable,
  type DataColumn,
} from "@/components/ui/sortable-data-table/sortable-data-table";
import styles from "./dashboard.module.css";

type TabId = "perf" | "transition" | "security" | "flex";
type PerfMetric = "tps" | "p50" | "p95";
type CbomFilter = "all" | "migrado" | "conservado" | "excepcion" | "respaldo";

const fmtDec = (n: number, digits = 2) =>
  new Intl.NumberFormat("es-ES", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  }).format(n);

const fmtInt = (n: number) =>
  new Intl.NumberFormat("es-ES", { maximumFractionDigits: 0, useGrouping: "always" }).format(n);

const statusBadge = (status: string): { label: string; tone: BadgeTone } => {
  if (status.startsWith("migrado_oleada_")) {
    return { label: `Etapa ${status.slice(-1)}`, tone: "success" };
  }
  if (status === "excepcion_justificada") {
    return { label: "Excepción", tone: "warning" };
  }
  if (status === "latente_oe5") {
    return { label: "Respaldo", tone: "neutral" };
  }
  return { label: "Ya seguro", tone: "info" };
};

const prioMeta = (prio: string): { label: string; tone: BadgeTone } => {
  if (prio === "alta") return { label: "Alto", tone: "danger" };
  if (prio === "media") return { label: "Medio", tone: "warning" };
  if (prio === "excepcion") return { label: "Acotado", tone: "neutral" };
  if (prio === "respaldo") return { label: "Futuro", tone: "info" };
  return { label: "Bajo", tone: "info" };
};

export function Dashboard({ data }: { data: QBankDashboardData }) {
  const [theme, setTheme] = useState<Theme>("light");
  const [tab, setTab] = useState<TabId>("perf");
  const [perfMetric, setPerfMetric] = useState<PerfMetric>("tps");
  const [cbomFilter, setCbomFilter] = useState<CbomFilter>("all");

  const handleThemeChange = (next: Theme) => {
    setTheme(next);
    applyTheme(next, "neutral");
  };

  // Multi-series line chart: 5 runs × 3 states (Clásico vs Híbrido vs Poscuántico)
  const lineData = useMemo(() => {
    const cl = data.oe4.modes[0]!;
    const hi = data.oe4.modes[1]!;
    const pq = data.oe4.modes[2]!;
    const pick = (r: { tps: number; p50: number; p95: number }) =>
      perfMetric === "tps" ? r.tps : perfMetric === "p50" ? r.p50 : r.p95;
    return [0, 1, 2, 3, 4].map((idx) => ({
      key: `run-${idx + 1}`,
      label: `Prueba ${idx + 1}`,
      axisLabel: `P${idx + 1}`,
      values: {
        poscuantico: pick(pq.runs[idx]!),
        clasico: pick(cl.runs[idx]!),
        hibrido: pick(hi.runs[idx]!),
      },
    }));
  }, [data.oe4.modes, perfMetric]);

  const lineSeries = useMemo(
    () => [
      { key: "poscuantico", label: "Poscuántico", color: "var(--series-4)", area: true },
      { key: "clasico", label: "Clásico", color: "var(--series-1)", dashed: true, area: false },
      { key: "hibrido", label: "Híbrido", color: "var(--series-3)", area: false },
    ],
    [],
  );

  const filteredCbom = useMemo(() => {
    if (cbomFilter === "all") return data.oe2.assets;
    if (cbomFilter === "migrado") return data.oe2.assets.filter((a) => a.status.startsWith("migrado"));
    if (cbomFilter === "conservado") return data.oe2.assets.filter((a) => a.status === "conservado_resistente");
    if (cbomFilter === "respaldo") return data.oe2.assets.filter((a) => a.status === "latente_oe5");
    return data.oe2.assets.filter((a) => a.status === "excepcion_justificada");
  }, [data.oe2.assets, cbomFilter]);

  const kpis = useMemo(() => {
    if (tab === "perf") {
      const cl = data.oe4.modes[0]!;
      const pq = data.oe4.modes[2]!;
      return [
        {
          label: "Velocidad",
          value: pq.tpsMean,
          suffix: " TPS",
          context: `Media · antes ${fmtDec(cl.tpsMean)} TPS`,
          change: `Δ ${fmtDec(data.oe4.tpsDeltaPct, 1)} %`,
        },
        {
          label: "Tiempo típico",
          value: pq.p50Ms,
          suffix: " ms",
          context: `Mediana · 95 % bajo ${fmtDec(pq.p95Ms, 0)} ms`,
          change: `Δ ${fmtDec(data.oe4.p50DeltaPct, 1)} %`,
        },
        {
          label: "Conexión interna",
          value: pq.mtlsIntP50Ms,
          suffix: " ms",
          context: `Antes ${fmtDec(cl.mtlsIntP50Ms, 3)} ms`,
          change: `Δ +${fmtDec(data.oe4.mtlsDeltaPct, 1)} %`,
        },
        {
          label: "Errores",
          value: pq.errors,
          suffix: " fallos",
          context: `15.000 ops · IC 95 % ≤ ${fmtDec(data.oe4.tpsCi95MaxDropPct, 1)} %`,
          change: `p = ${fmtDec(data.oe4.welchTpsP, 3)}`,
        },
      ];
    }
    if (tab === "transition") {
      return [
        {
          label: "Sin cortes",
          value: data.oe3.totalAttempted,
          suffix: " ops",
          context: `4 etapas + reversión`,
          change: `${data.oe3.totalFailed} fallos`,
        },
        {
          label: "Descuadre",
          value: 0,
          suffix: " EUR",
          context: `${fmtInt(data.oe3.totalCmsOrders)} pagos liquidados`,
          change: "Exacto",
        },
        {
          label: "Ataques",
          value: data.oe3.totalNegatives,
          suffix: " / 14",
          context: `Rebaja y suplantación`,
          change: "Bloqueados",
        },
        {
          label: "Cliente antiguo",
          value: 100,
          suffix: " %",
          context: `OpenSSL 3.0 · X25519`,
          change: "Compatible",
        },
      ];
    }
    if (tab === "security") {
      return [
        {
          label: "Protegidos",
          value: data.oe2.migrated,
          suffix: ` / ${data.oe2.prioritizedTotal}`,
          context: `8 críticos · 1 medio`,
          change: "100 %",
        },
        {
          label: "Índice NIST",
          value: data.oe2.pqauditAfter,
          suffix: " / 100",
          context: `Antes ${data.oe2.pqauditBefore} / 100`,
          change: `+${data.oe2.pqauditAfter - data.oe2.pqauditBefore}`,
        },
        {
          label: "Visibilidad",
          value: data.oe2.recallGlobalPct,
          suffix: " %",
          context: `Escáneres solos ${fmtDec(data.oe2.thirdPartyRecallPct, 1)} %`,
          change: "Críticos 100 %",
        },
        {
          label: "Certs PQC",
          value: data.oe2.opensslPqcCerts,
          suffix: " / 10",
          context: `theia ${data.oe2.theiaPqcCerts}/10 (${data.oe2.theiaErrors} err.)`,
          change: "OpenSSL",
        },
      ];
    }
    return [
      {
        label: "Código tocado",
        value: data.oe5.businessDiffLines,
        suffix: " líneas",
        context: `Solo configuración`,
        change: `${data.oe5.trials.length} ensayos`,
      },
      {
        label: "Cambio KMS",
        value: data.oe5.trials[1]!.windowSec,
        suffix: " s",
        context: `ML-KEM-768 → 1024`,
        change: "Sin reinicio",
      },
      {
        label: "Cambio lotes",
        value: data.oe5.trials[2]!.windowSec,
        suffix: " s",
        context: `ML-DSA → SLH-DSA`,
        change: "6 / 6 OK",
      },
      {
        label: "Respaldo HQC",
        value: data.oe5.kemComparison[3]!.p50Ms,
        suffix: " ms",
        context: `4.465 B · códigos`,
        change: "Aislado",
      },
    ];
  }, [tab, data]);

  const cbomColumns: DataColumn<CbomAssetRow & Record<string, unknown>>[] = useMemo(
    () => [
      { key: "area", label: "Parte del banco", sortable: true },
      {
        key: "priority",
        label: "Riesgo",
        sortable: true,
        render: (_v, row) => {
          const m = prioMeta(row.priority);
          return (
            <Badge tone={m.tone} outline pill size="sm">
              {m.label}
            </Badge>
          );
        },
      },
      {
        key: "before",
        label: "Antes",
        render: (_v, row) => <span className={styles.mono}>{row.before}</span>,
      },
      {
        key: "after",
        label: "Ahora",
        render: (_v, row) => <span className={styles.mono}>{row.after}</span>,
      },
      {
        key: "status",
        label: "Estado",
        sortable: true,
        render: (_v, row) => {
          const m = statusBadge(row.status);
          return (
            <Badge tone={m.tone} dot pill size="sm">
              {m.label}
            </Badge>
          );
        },
      },
    ],
    [],
  );

  const oe5Columns: DataColumn<Oe5TrialRow & Record<string, unknown>>[] = useMemo(
    () => [
      { key: "trial", label: "Cambio probado", sortable: true },
      {
        key: "change",
        label: "Algoritmo",
        render: (_v, row) => <span className={`${styles.mono} ${styles.nowrap}`}>{row.change}</span>,
      },
      { key: "mechanism", label: "Cómo se aplica" },
      {
        key: "windowSec",
        label: "Tiempo",
        sortable: true,
        numeric: true,
        render: (_v, row) => <span className={styles.num}>{fmtDec(row.windowSec, 3)} s</span>,
      },
      {
        key: "flows",
        label: "Pruebas",
        numeric: true,
        render: (_v, row) => <span className={styles.num}>{row.flows}</span>,
      },
      {
        key: "businessLines",
        label: "Código",
        numeric: true,
        render: (_v, row) => (
          <Badge tone="success" pill size="sm">
            {row.businessLines} líneas
          </Badge>
        ),
      },
      {
        key: "status",
        label: "Resultado",
        render: (_v, row) => (
          <Badge tone={row.status === "OK" ? "success" : "info"} dot pill size="sm">
            {row.status}
          </Badge>
        ),
      },
    ],
    [],
  );

  return (
    <div className={styles.page}>
      <main className={styles.container}>
        <header className={styles.header}>
          <div className={styles.brand}>
            <span className={styles.brandMark} aria-hidden="true">
              <ShieldCheck size={18} strokeWidth={1.75} />
            </span>
            <h1 className={styles.brandTitle}>QBank</h1>
            <Badge tone="success" dot pill size="sm">
              Migrado · Poscuántico
            </Badge>
          </div>

          <div className={styles.headerControls}>
            <SegmentedControl
              label="Sección"
              value={tab}
              onValueChange={(v) => setTab(v as TabId)}
              options={[
                { value: "perf", label: "Rendimiento" },
                { value: "transition", label: "Transición" },
                { value: "security", label: "Seguridad" },
                { value: "flex", label: "Flexibilidad" },
              ]}
            />
            <ThemeSwitch theme={theme} onThemeChange={handleThemeChange} iconOnly />
          </div>
        </header>

        <section className={styles.metricsGrid} aria-label="Resumen">
          {kpis.map((item) => (
            <MetricCard
              key={item.label}
              label={item.label}
              value={item.value}
              suffix={item.suffix}
              context={item.context}
              change={item.change}
            />
          ))}
        </section>

        {tab === "perf" && (
          <>
            <div className={styles.twoCol}>
              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>3 estados · 5 pruebas de 1.000 ops</h2>
                  <SegmentedControl
                    label="Métrica"
                    value={perfMetric}
                    onValueChange={(v) => setPerfMetric(v as PerfMetric)}
                    options={[
                      { value: "tps", label: "TPS" },
                      { value: "p50", label: "p50" },
                      { value: "p95", label: "p95" },
                    ]}
                  />
                </div>
                <LineChart
                  data={lineData}
                  series={lineSeries}
                  label="Comparativa entre estados"
                  unit={perfMetric === "tps" ? "TPS" : "ms"}
                  height={224}
                  categoryLabel="Prueba"
                  formatValue={(v) => fmtDec(v, 2)}
                  formatTick={(v) => fmtDec(v, 0)}
                />
              </Surface>

              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Tiempo por operación bancaria</h2>
                  <Badge tone="neutral" outline pill size="sm">
                    Mediana · ms
                  </Badge>
                </div>
                <SlopeChart
                  data={data.oe4.operationSlope}
                  label="Latencia antes y después"
                  startLabel="Clásico"
                  endLabel="Poscuántico"
                  ranks={false}
                  height={224}
                  highlightKey="interbancaria"
                  formatValue={(v) => `${fmtDec(v, 1)} ms`}
                  formatChange={(d) => `${d >= 0 ? "+" : ""}${fmtDec(d, 1)} ms`}
                />
              </Surface>
            </div>

            <div className={styles.twoCol}>
              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Aumento de tamaño de datos y firmas</h2>
                  <Badge tone="neutral" outline pill size="sm">
                    Múltiplo sobre clásico
                  </Badge>
                </div>
                <BarList
                  label="Aumento de tamaño"
                  maxValue={55}
                  items={data.oe4.sizeGrowth.map((item) => ({
                    id: item.id,
                    label: item.label,
                    value: item.ratio,
                    displayValue: `${fmtDec(item.ratio)}×`,
                    meta: `${fmtInt(item.beforeBytes)}→${fmtInt(item.afterBytes)} B`,
                  }))}
                />
              </Surface>

              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Establecimiento de conexión (1.000 hs)</h2>
                  <Badge tone="neutral" outline pill size="sm">
                    TLS / mTLS · p50
                  </Badge>
                </div>
                <BarChart
                  data={data.oe4.handshakeBars}
                  label="Tiempo de conexión"
                  period="Mediana por canal (1.000 hs)"
                  unit="ms"
                  averageLabel="Interna PQ"
                  headlineValue={data.oe4.modes[2]!.mtlsIntP50Ms}
                  valueLabel="Canal"
                  categoryLabel="Canal"
                  showAverage={false}
                  height={196}
                  formatValue={(v) => fmtDec(v, 2)}
                />
              </Surface>
            </div>
          </>
        )}

        {tab === "transition" && (
          <>
            <div className={styles.twoCol}>
              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Objetivos de continuidad</h2>
                  <Badge tone="success" dot pill size="sm">
                    0 fallos
                  </Badge>
                </div>
                <div className={styles.gaugePair}>
                  <Gauge
                    value={100}
                    label="Disponibilidad"
                    detail="7.081 / 7.081 ops"
                    tone="success"
                  />
                  <Gauge
                    value={100}
                    label="Claves migradas"
                    detail="992 ML-KEM · 0 RSA"
                    tone="success"
                  />
                </div>
              </Surface>

              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Operaciones procesadas por etapa</h2>
                  <Badge tone="neutral" outline pill size="sm">
                    4 etapas + reversión
                  </Badge>
                </div>
                <BarChart
                  data={data.oe3.waves.map((w) => ({
                    key: w.id,
                    label: w.step,
                    axisLabel: w.axisLabel,
                    value: w.attempted,
                  }))}
                  label="Operaciones por etapa"
                  period="4 etapas · 0 fallos"
                  unit="ops"
                  averageLabel="Total"
                  headlineValue={data.oe3.totalAttempted}
                  valueLabel="Etapa"
                  categoryLabel="Etapa"
                  showAverage={false}
                  height={186}
                  formatValue={(v) => fmtInt(Math.round(v))}
                />
              </Surface>
            </div>

            <div className={styles.twoCol}>
              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Etapas ejecutadas en vivo</h2>
                  <Badge tone="neutral" outline pill size="sm">
                    Cliente clásico OK
                  </Badge>
                </div>
                <ul className={styles.stageList}>
                  {data.oe3.waves.map((w) => (
                    <li key={w.id} className={styles.stageRow}>
                      <div>
                        <div className={styles.stageTitle}>{w.step}</div>
                        <div className={styles.stageMeta}>
                          {w.surface} · {fmtInt(w.attempted)} ops · {fmtInt(w.cmsOrders)} órdenes
                        </div>
                      </div>
                      <div className={styles.stageBadges}>
                        <Badge tone="success" outline pill size="sm">
                          {w.discrepancyEur}
                        </Badge>
                        <Badge tone="success" dot pill size="sm">
                          {w.failed} fallos
                        </Badge>
                      </div>
                    </li>
                  ))}
                </ul>
              </Surface>

              <Surface>
                <SplitBar
                  title="Sobres de clientes en base de datos"
                  unit="sobres"
                  totalLabel="ML-KEM-768"
                  locale="es-ES"
                  segments={[
                    { id: "native", label: "Creados ya en ML-KEM", value: data.oe3.kmsNativeMlKem },
                    { id: "rewrapped", label: "Migrados sin recifrar", value: data.oe3.kmsRewrapped },
                  ]}
                />
                <div className={styles.chipRow}>
                  <Badge tone="success" dot pill size="sm">
                    0 sobres RSA
                  </Badge>
                  <Badge tone="neutral" outline pill size="sm">
                    1/1 conflicto CAS resuelto
                  </Badge>
                  <Badge tone="neutral" outline pill size="sm">
                    KEK RSA · custody_disabled
                  </Badge>
                </div>
              </Surface>
            </div>
          </>
        )}

        {tab === "security" && (
          <>
            <div className={styles.twoCol}>
              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Estado de los 21 activos</h2>
                  <Badge tone="success" dot pill size="sm">
                    9 / 9 priorizados
                  </Badge>
                </div>
                <div className={styles.centerWrap}>
                  <DonutChart
                    label="Composición del inventario"
                    unit="activos"
                    totalLabel="Activos"
                    size={212}
                    thickness={28}
                    data={[
                      { key: "mig", label: "Migrados", value: data.oe2.migrated, color: "var(--series-4)" },
                      { key: "cons", label: "Seguros", value: data.oe2.conserved, color: "var(--series-1)" },
                      { key: "exc", label: "Excepciones", value: data.oe2.exceptions, color: "var(--series-3)" },
                      { key: "lat", label: "Respaldos", value: data.oe2.latentCount, color: "var(--series-2)" },
                    ]}
                  />
                </div>
              </Surface>

              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Preparación NIST y cobertura</h2>
                  <Badge tone="neutral" outline pill size="sm">
                    Manual · 18 activos
                  </Badge>
                </div>
                <div className={styles.gaugePair}>
                  <Gauge
                    value={data.oe2.pqauditBefore}
                    label="NIST antes"
                    detail="30 / 100"
                    tone="warning"
                  />
                  <Gauge
                    value={data.oe2.pqauditAfter}
                    label="NIST ahora"
                    detail="80 / 100"
                    tone="success"
                  />
                </div>
                <BarList
                  label="Cobertura por fuente"
                  maxValue={100}
                  items={data.oe2.discoveryLayers.map((l) => ({
                    id: l.id,
                    label: l.label,
                    value: l.recallPct,
                    displayValue: `${fmtDec(l.recallPct, 1)} %`,
                    meta: `críticos ${l.highPriority}`,
                  }))}
                />
              </Surface>
            </div>

            <Surface>
              <div className={styles.surfaceHead}>
                <h2 className={styles.surfaceTitle}>Mapa de componentes del banco</h2>
                <SegmentedControl
                  label="Filtro"
                  value={cbomFilter}
                  onValueChange={(v) => setCbomFilter(v as CbomFilter)}
                  options={[
                    { value: "all", label: `Todos (${data.oe2.assets.length})` },
                    { value: "migrado", label: `Migrados (${data.oe2.migrated})` },
                    { value: "conservado", label: `Seguros (${data.oe2.conserved})` },
                    { value: "excepcion", label: `Excepciones (${data.oe2.exceptions})` },
                    { value: "respaldo", label: `Respaldos (${data.oe2.latentCount})` },
                  ]}
                />
              </div>
              <SortableDataTable
                rows={filteredCbom as Array<CbomAssetRow & Record<string, unknown>>}
                columns={cbomColumns}
                rowKey="id"
                caption="Mapa de seguridad"
              />
            </Surface>
          </>
        )}

        {tab === "flex" && (
          <>
            <div className={styles.twoCol}>
              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Tiempo de conexión por algoritmo</h2>
                  <Badge tone="neutral" outline pill size="sm">
                    200 hs · mTLS
                  </Badge>
                </div>
                <BarChart
                  data={data.oe5.kemComparison.map((k) => ({
                    key: k.id,
                    label: k.shortLabel,
                    axisLabel: k.shortLabel,
                    value: k.p50Ms,
                  }))}
                  label="Latencia por algoritmo KEM"
                  period="Mediana p50 (200 hs)"
                  unit="ms"
                  averageLabel="HQC híbrido"
                  headlineValue={data.oe5.kemComparison[3]!.p50Ms}
                  valueLabel="Algoritmo"
                  categoryLabel="Algoritmo"
                  showAverage={false}
                  height={196}
                  formatValue={(v) => fmtDec(v, 2)}
                />
              </Surface>

              <Surface>
                <div className={styles.surfaceHead}>
                  <h2 className={styles.surfaceTitle}>Tamaño de clave en red por algoritmo</h2>
                  <Badge tone="neutral" outline pill size="sm">
                    TLS 1.3 · bytes
                  </Badge>
                </div>
                <BarChart
                  data={data.oe5.kemComparison.map((k) => ({
                    key: k.id,
                    label: k.shortLabel,
                    axisLabel: k.shortLabel,
                    value: k.keyShareBytes,
                  }))}
                  label="Tamaño de clave por algoritmo"
                  period="Intercambio key_share"
                  unit="B"
                  averageLabel="HQC híbrido"
                  headlineValue={data.oe5.kemComparison[3]!.keyShareBytes}
                  valueLabel="Algoritmo"
                  categoryLabel="Algoritmo"
                  showAverage={false}
                  height={196}
                  formatValue={(v) => fmtInt(Math.round(v))}
                />
              </Surface>
            </div>

            <Surface>
              <div className={styles.surfaceHead}>
                <h2 className={styles.surfaceTitle}>Cambios probados sin reprogramar</h2>
                <Badge tone="success" dot pill size="sm">
                  0 líneas de negocio
                </Badge>
              </div>
              <SortableDataTable
                rows={data.oe5.trials as Array<Oe5TrialRow & Record<string, unknown>>}
                columns={oe5Columns}
                rowKey="id"
                caption="Cambios por configuración"
              />
            </Surface>
          </>
        )}
      </main>
    </div>
  );
}
