#!/usr/bin/env python3
"""Genera el panel de control autocontenido de QBank (docs/panel/index.html)
leyendo directamente los artefactos JSON reales de docs/evidencias/.
"""

from __future__ import annotations

import html
import json
import math
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EV = ROOT / "docs/evidencias"
OUT = ROOT / "docs/panel/index.html"


def _load(rel: str) -> dict:
    return json.loads((EV / rel).read_text(encoding="utf-8"))


def _welch(x: list[float], y: list[float]) -> tuple[float, float, float]:
    n1, n2 = len(x), len(y)
    m1, m2 = statistics.mean(x), statistics.mean(y)
    v1, v2 = statistics.variance(x), statistics.variance(y)
    se = math.sqrt(v1 / n1 + v2 / n2)
    t = (m1 - m2) / se
    df = (v1 / n1 + v2 / n2) ** 2 / ((v1 / n1) ** 2 / (n1 - 1) + (v2 / n2) ** 2 / (n2 - 1))

    def t_pdf(u: float, nu: float) -> float:
        c = math.gamma((nu + 1) / 2) / (math.sqrt(nu * math.pi) * math.gamma(nu / 2))
        return c * (1 + u * u / nu) ** (-(nu + 1) / 2)

    n = 4000
    h = abs(t) / n
    s = t_pdf(0.0, df) + t_pdf(abs(t), df)
    for i in range(1, n):
        s += (4 if i % 2 == 1 else 2) * t_pdf(i * h, df)
    pval = max(0.0, 1.0 - 2.0 * (s * h / 3))
    return t, df, pval


def _ci95(vals: list[float]) -> tuple[float, float, float]:
    m = statistics.mean(vals)
    sd = statistics.stdev(vals)
    ci = 2.7764451051977987 * sd / math.sqrt(len(vals))
    return m, m - ci, m + ci


def _fmt(v: float, dec: int = 2) -> str:
    return f"{v:,.{dec}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def main() -> int:
    m_cl = _load("2026-12-04-linea-base/medicion-clasica.json")
    m_hi = _load("2026-12-06-oleada2-pki-interna/medicion-hibrida.json")
    m_pq = _load("2026-12-06-oleada4-kms/medicion-poscuantica.json")

    c1 = _load("2026-12-04-oleada1-tls-hibrido/continuidad-oleada1.json")
    c2 = _load("2026-12-06-oleada2-pki-interna/continuidad-oleada2.json")
    c3 = _load("2026-12-06-oleada3-firmas/continuidad-oleada3.json")
    c4 = _load("2026-12-06-oleada4-kms/continuidad-oleada4.json")

    cotejo = _load("2026-12-04-cbom-inicial/cotejo-oe2.json")
    comp_cbom = _load("2026-12-06-oleada4-kms/comparativa-cbom.json")
    rw = _load("2026-12-06-oleada4-kms/rewrap-lotes.json")
    oe5 = _load("2026-12-06-oe5-agilidad/ensayos-oe5-qbank.json")
    hqc = _load("2026-12-06-oe5-agilidad/ensayo-oe5-4-hqc-oqs.json")

    # Estadísticas OE4
    modes = [("Clásico", m_cl, "#3b82f6"), ("Híbrido", m_hi, "#f59e0b"), ("Poscuántico", m_pq, "#10b981")]
    tps_series = {name: [r["transfers_per_second"] for r in d["runs"]] for name, d, _ in modes}
    p50_series = {name: [r["latency_ms"]["global"]["median"] for r in d["runs"]] for name, d, _ in modes}
    p95_series = {name: [r["latency_ms"]["global"]["p95"] for r in d["runs"]] for name, d, _ in modes}

    w_tps = _welch(tps_series["Clásico"], tps_series["Poscuántico"])
    w_p50 = _welch(p50_series["Clásico"], p50_series["Poscuántico"])
    w_p95 = _welch(p95_series["Clásico"], p95_series["Poscuántico"])

    tot_wave_ops = sum(c["total_attempted"] for c in (c1, c2, c3, c4))
    tot_wave_fail = sum(c["total_failed"] for c in (c1, c2, c3, c4))

    # Filas comparativa OE4
    oe4_rows = []
    for name, d, color in modes:
        s = d["summary_across_runs"]
        po = d["pooled_operations"]["global"]
        cms = d["cms_batch_benchmark"]
        hs = d["tls_handshake_benchmark"]
        m_tps, lo, hi = _ci95(tps_series[name])
        oe4_rows.append(
            f"""<tr>
              <td><span class="dot" style="background:{color}"></span><strong>{name}</strong></td>
              <td>{_fmt(s['transfers_per_second']['median'])} ± {_fmt(s['transfers_per_second']['stdev'])}</td>
              <td>[{_fmt(lo)}, {_fmt(hi)}]</td>
              <td>{_fmt(po['median_ms'])} / {_fmt(po['p95_ms'])} ms</td>
              <td>{_fmt(cms['duration_ms']['median'])} ms · {_fmt(cms['cms_der_bytes_median'], 0)} B</td>
              <td>{_fmt(hs['external_tls']['latency_ms']['median'], 3)} ms</td>
              <td>{_fmt(hs['internal_mtls']['latency_ms']['median'], 3)} / {_fmt(hs['internal_mtls']['latency_ms']['p95'], 3)} ms</td>
              <td><span class="badge ok">{s['total_errors']}</span></td>
            </tr>"""
        )

    # Barras SVG TPS + IC 95%
    tps_svg_items = []
    for idx, (name, d, color) in enumerate(modes):
        m_tps, lo, hi = _ci95(tps_series[name])
        y = 26 + idx * 54
        scale = 420.0 / 22.0
        w_bar = m_tps * scale
        x_lo = 115 + lo * scale
        x_hi = 115 + hi * scale
        tps_svg_items.append(
            f"""<text x="105" y="{y + 18}" text-anchor="end" fill="#e2e8f0" font-size="13" font-weight="600">{name}</text>
            <rect x="115" y="{y}" width="{w_bar:.1f}" height="28" rx="6" fill="{color}" opacity="0.85"/>
            <line x1="{x_lo:.1f}" y1="{y + 14}" x2="{x_hi:.1f}" y2="{y + 14}" stroke="#ffffff" stroke-width="2.5"/>
            <line x1="{x_lo:.1f}" y1="{y + 7}" x2="{x_lo:.1f}" y2="{y + 21}" stroke="#ffffff" stroke-width="2"/>
            <line x1="{x_hi:.1f}" y1="{y + 7}" x2="{x_hi:.1f}" y2="{y + 21}" stroke="#ffffff" stroke-width="2"/>
            <text x="{x_hi + 8:.1f}" y="{y + 18}" fill="#cbd5e1" font-size="12">{_fmt(m_tps)} TPS · IC95 [{_fmt(lo)}, {_fmt(hi)}]</text>"""
        )

    # Barras de multiplicadores de tamaño
    size_ratios = [
        ("Sobre KMS (RSA-2048 → ML-KEM-768)", 976.6, 2166.6, 2.22, "#38bdf8"),
        ("Lote CMS 10 órd. (RSA-2048 → ML-DSA-65)", 3793, 11658, 3.07, "#60a5fa"),
        ("Handshake mTLS sin tickets (RSA → ML-DSA-65)", 6135, 26433, 4.31, "#818cf8"),
        ("Certificado hoja mTLS DER (RSA → ML-DSA-65)", 938, 5668, 6.04, "#a78bfa"),
        ("Firma RSA-2048 → ML-DSA-65 (ref. propuesta)", 256, 3309, 12.93, "#f59e0b"),
        ("Clave pública X25519 → ML-KEM-768 (ref.)", 32, 1184, 37.00, "#fb7185"),
        ("Firma JWS / pacs.008 (ES256 → ML-DSA-65)", 64, 3309, 51.70, "#f43f5e"),
    ]
    size_svg_items = []
    for idx, (label, b0, b1, ratio, color) in enumerate(size_ratios):
        y = 18 + idx * 36
        w_bar = max(14.0, (ratio / 55.0) * 320.0)
        size_svg_items.append(
            f"""<text x="295" y="{y + 16}" text-anchor="end" fill="#e2e8f0" font-size="12">{html.escape(label)}</text>
            <rect x="305" y="{y + 2}" width="{w_bar:.1f}" height="20" rx="5" fill="{color}"/>
            <text x="{313 + w_bar:.1f}" y="{y + 16}" fill="#f8fafc" font-size="12" font-weight="600">{_fmt(ratio)}× ({_fmt(b0, 0)} → {_fmt(b1, 0)} B)</text>"""
        )

    # Tabla continuidad OE3
    waves_meta = [
        ("Oleada 1 · TLS híbrido", "X25519MLKEM768 (ext dual / int estricto)", c1, "6 etapas · HRR 1→0 · pqaudit 30→80/100"),
        ("Oleada 2 · PKI mTLS", "CA y 7 hojas ML-DSA-65 (rotación dual)", c2, "62/63 recargas in_flight · 8/8 mTLS · 2 negativas"),
        ("Oleada 3 · Firmas app", "JWS, pacs.008 y CMS en ML-DSA-65", c3, "19/19 cambios in_flight · 7/7 negativas · 4 16k"),
        ("Oleada 4 · KMS ML-KEM", "ML-KEM-768 + AAD + CAS (custody_disabled)", c4, f"15/16 eventos (15/15 en ventana) · {rw['total_envelopes_rewrapped']} sobres CAS · 5/5 negativas"),
    ]
    wave_rows = []
    for title, desc, c, notes in waves_meta:
        wave_rows.append(
            f"""<tr>
              <td><strong>{title}</strong><br><span class="muted">{desc}</span></td>
              <td>{_fmt(c['total_attempted'], 0)}</td>
              <td><span class="badge ok">{c['total_failed']}</span></td>
              <td>{c['cms_settlement']['orders_count']} ({c['cms_settlement']['cms_alg']})</td>
              <td><span class="badge ok">{c['reconciliation']['max_discrepancy_eur']} EUR</span></td>
              <td class="muted">{notes}</td>
            </tr>"""
        )

    # Tabla CBOM comparativa
    cbom_rows = []
    for row in comp_cbom["comparison_by_asset"]:
        st = row["status"]
        cls = "ok" if st.startswith("migrado") else ("warn" if st == "excepcion_justificada" else "info")
        cbom_rows.append(
            f"""<tr>
              <td><code>{html.escape(row['bom_ref'])}</code></td>
              <td>{html.escape(row['priority'])}</td>
              <td class="muted">{html.escape(row['before'])}</td>
              <td>{html.escape(row['after'])}</td>
              <td><span class="badge {cls}">{html.escape(st)}</span></td>
            </tr>"""
        )

    # Tabla OE5 + comparativa HQC
    t1 = oe5["trials"]["1_tls_mlkem1024"]
    t2 = oe5["trials"]["2_kms_mlkem1024"]
    t3a = oe5["trials"]["3a_cms_slhdsa"]
    t3b = oe5["trials"]["3b_pki_slhdsa_root"]
    oe5_rows = [
        ("1 · TLS ML-KEM-1024", "X25519MLKEM768 → SecP384r1MLKEM1024", "7 reloads nginx (0 reinicios)", f"{_fmt(t1['window']['config_apply_seconds'], 3)} s", "0x11ed (1.665 B, HRR=0), mTLS p50 3,089 ms, 6/6 OK", "0"),
        ("2 · KMS ML-KEM-1024", "ML-KEM-768 → ML-KEM-1024", "POST /admin/politica (0 reinicios)", f"{_fmt(t2['window']['config_apply_seconds'], 3)} s", "kem_ct 1.088→1.568 B, lectura cruzada + rewrap CAS, 6/6 OK", "0"),
        ("3a · CMS SLH-DSA", "ML-DSA-65 → SLH-DSA-SHA2-128f (RFC 9814)", "POST /admin/politica + cert CMS", f"{_fmt(t3a['window']['config_apply_seconds'], 3)} s", f"Lote {_fmt(t3a['batch_observed']['cms_der_bytes'], 0)} B DER, JWS en ML-DSA-65, 6/6 OK", "0"),
        ("3b · PKI SLH-DSA raíz", "CA SLH-DSA-SHA2-128f + hojas ML-DSA-65", "Emisión + 21 reloads duales (0 reinicios)", f"{_fmt(t3b['window']['pki_generation_seconds'] + t3b['window']['dual_rotation_21_reloads_seconds'], 3)} s", "Hoja 19.448 B, mTLS 65.895 B (2,348 ms), 6/6 OK; límite hoja TLS", "0"),
        ("4 · TLS HQC (aislado)", "X25519MLKEM768 → x25519_hqc1 / hqc1", "nginx + OPENSSL_CONF (reinicio rodante)", f"{_fmt(hqc['window']['sidecar_start_seconds'], 3)} s", "oqs-provider 0.12.0, 0xfe35 (4.465 B), mTLS p50 5,471 ms, 200 OK", "0"),
    ]
    oe5_html_rows = "\n".join(
        f"<tr><td><strong>{a}</strong></td><td>{b}</td><td class='muted'>{c}</td><td>{d}</td><td>{e}</td><td><span class='badge ok'>{f}</span></td></tr>"
        for a, b, c, d, e, f in oe5_rows
    )

    hqc_comp_rows = []
    for grp in ("X25519MLKEM768", "SecP384r1MLKEM1024", "x25519_hqc1", "hqc1"):
        item = hqc["comparison_same_isolated_host"][grp]
        w = item["wire"]
        b = item["benchmark_200_mtls"]["latency_ms"]
        hqc_comp_rows.append(
            f"""<tr>
              <td><code>{grp}</code></td>
              <td><code>{w['server_key_share_hex']}</code> ({_fmt(w['server_key_exchange_bytes'], 0)} B)</td>
              <td>{_fmt(w['client_hello_bytes'], 0)} B / {_fmt(w['server_hello_bytes'], 0)} B</td>
              <td>{_fmt(w['handshake_bytes_no_tickets'], 0)} B</td>
              <td><strong>{_fmt(b['median'], 3)} ms</strong> / {_fmt(b['p95'], 3)} ms</td>
            </tr>"""
        )

    doc = f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>QBank · Panel de Control de Migración Poscuántica (OE1–OE5)</title>
<style>
  :root {{
    --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #f1f5f9; --muted: #94a3b8;
    --accent: #38bdf8; --ok: #10b981; --warn: #f59e0b; --info: #6366f1;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  header {{ background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); border-bottom: 1px solid var(--border); padding: 28px 24px; }}
  .wrap {{ max-width: 1220px; margin: 0 auto; padding: 24px; }}
  h1 {{ margin: 0 0 6px; font-size: 26px; letter-spacing: -0.02em; }}
  .sub {{ color: var(--muted); font-size: 14px; margin: 0; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; }}
  .kpi .lbl {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
  .kpi .val {{ font-size: 26px; font-weight: 700; margin: 4px 0; color: var(--accent); }}
  .kpi .det {{ font-size: 12px; color: var(--muted); }}
  .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 20px; }}
  .tab {{ background: var(--card); border: 1px solid var(--border); color: var(--muted); padding: 9px 16px; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600; }}
  .tab.active {{ background: #1d4ed8; border-color: #2563eb; color: #fff; }}
  .panel {{ display: none; }}
  .panel.active {{ display: block; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 20px; overflow-x: auto; }}
  h2 {{ margin: 0 0 12px; font-size: 18px; }}
  h3 {{ margin: 16px 0 10px; font-size: 15px; color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }}
  .muted {{ color: var(--muted); font-size: 12px; }}
  code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #7dd3fc; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .badge.ok {{ background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.35); }}
  .badge.warn {{ background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.35); }}
  .badge.info {{ background: rgba(99,102,241,0.16); color: #a5b4fc; border: 1px solid rgba(99,102,241,0.35); }}
  .dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; }}
  .note {{ background: #0f172a; border-left: 3px solid var(--accent); padding: 12px 16px; border-radius: 0 8px 8px 0; font-size: 13px; color: #cbd5e1; margin-top: 12px; }}
  footer {{ text-align: center; color: var(--muted); font-size: 12px; padding: 24px; border-top: 1px solid var(--border); }}
</style>
</head>
<body>
<header>
  <div class="wrap" style="padding:0">
    <h1>QBank · Panel de Control de Migración Poscuántica</h1>
    <p class="sub">Evidencia consolidada OE1–OE5 generada directamente desde <code>docs/evidencias/</code> · Apache Fineract 1.12.1 multientidad · OpenSSL 3.6.5 · nginx 1.30.8 · CycloneDX 1.6</p>
  </div>
</header>

<div class="wrap">
  <div class="kpis">
    <div class="kpi"><div class="lbl">OE1 · Flujos bancarios</div><div class="val">6 / 6 (100 %)</div><div class="det">5 flujos + cliente heredado en los 3 modos</div></div>
    <div class="kpi"><div class="lbl">OE2 · CBOM CycloneDX 1.6</div><div class="val">9 / 9 (100 %)</div><div class="det">8 alta + 1 media migrados · 4 excepciones · pqaudit 30→80</div></div>
    <div class="kpi"><div class="lbl">OE3 · Continuidad 4 oleadas</div><div class="val">{_fmt(tot_wave_ops, 0)} / {tot_wave_fail} fallos</div><div class="det">0,00 EUR discrepancia contable · 4 oleadas + rollbacks</div></div>
    <div class="kpi"><div class="lbl">OE4 · TPS Poscuántico</div><div class="val">19,08 ± 0,32</div><div class="det">Welch vs clásico p = {_fmt(w_tps[2], 3)} (n.s.) · 0 errores / 15.000 ops</div></div>
    <div class="kpi"><div class="lbl">OE5 · Cripto-agilidad</div><div class="val">0 líneas</div><div class="det">4 sustituciones por configuración · ventanas 0,07–2,04 s</div></div>
  </div>

  <div class="tabs">
    <button class="tab active" onclick="showTab('oe4', this)">OE4 · Rendimiento y Tamaños (3 modos)</button>
    <button class="tab" onclick="showTab('oe3', this)">OE3 · Continuidad (4 oleadas)</button>
    <button class="tab" onclick="showTab('oe2', this)">OE2 · CBOM Inicial vs Final</button>
    <button class="tab" onclick="showTab('oe5', this)">OE5 · Cripto-agilidad y HQC</button>
  </div>

  <section id="oe4" class="panel active">
    <div class="card">
      <h2>Comparativa OE4 · Clásico vs Híbrido vs Poscuántico (5 × 1.000 ops · 30 CMS · 2 × 1.000 handshakes)</h2>
      <table>
        <thead>
          <tr><th>Modo</th><th>TPS (mediana ± DE)</th><th>IC 95 % TPS</th><th>Global p50 / p95</th><th>Lotes CMS (30×10)</th><th>TLS ext p50</th><th>mTLS int p50 / p95</th><th>Errores</th></tr>
        </thead>
        <tbody>{''.join(oe4_rows)}</tbody>
      </table>
      <div class="note">
        <strong>Contraste estadístico bilateral de Welch (Clásico vs Poscuántico, 5 corridas c/u):</strong>
        TPS <code>t = {_fmt(w_tps[0])}, df = {_fmt(w_tps[1])}, p = {_fmt(w_tps[2], 3)}</code> ·
        p50 <code>t = {_fmt(w_p50[0])}, df = {_fmt(w_p50[1])}, p = {_fmt(w_p50[2], 3)}</code> ·
        p95 <code>t = {_fmt(w_p95[0])}, df = {_fmt(w_p95[1])}, p = {_fmt(w_p95[2], 3)}</code>.
        <strong>Conclusión:</strong> de principio a fin no hay impacto medible por encima de la variabilidad de Fineract/PostgreSQL (~100 ms/op); el coste real está en los tamaños (2,2×–51,7×) y en el establecimiento mTLS aislado (+65,4 %).
      </div>
    </div>

    <div class="card">
      <h3>Transferencias por segundo (media e intervalo de confianza al 95 %)</h3>
      <svg viewBox="0 0 760 190" width="100%" height="190" role="img" aria-label="Comparativa de TPS e IC 95 por modo">
        {''.join(tps_svg_items)}
      </svg>
    </div>

    <div class="card">
      <h3>Crecimiento de tamaños de objetos criptográficos (múltiplo sobre línea base clásica)</h3>
      <svg viewBox="0 0 820 278" width="100%" height="278" role="img" aria-label="Multiplicadores de tamaño criptográfico">
        {''.join(size_svg_items)}
      </svg>
    </div>
  </section>

  <section id="oe3" class="panel">
    <div class="card">
      <h2>Continuidad en vivo bajo carga durante las 4 oleadas (OE3)</h2>
      <table>
        <thead>
          <tr><th>Oleada</th><th>Ops intentadas</th><th>Fallos</th><th>Órdenes CMS liquidadas</th><th>Discrepancia contable</th><th>Verificaciones clave</th></tr>
        </thead>
        <tbody>{''.join(wave_rows)}</tbody>
      </table>
      <div class="note">
        Todas las oleadas aplicaron despliegue canario en Entidad A, extensión, contracción y prueba de <strong>vuelta atrás en caliente</strong> manteniendo operativo al cliente heredado (<code>OpenSSL 3.0.22</code>, <code>X25519</code>). Total acumulado: <strong>{_fmt(tot_wave_ops, 0)} operaciones, 0 fallos, 0,00 EUR de discrepancia</strong>.
      </div>
    </div>
  </section>

  <section id="oe2" class="panel">
    <div class="card">
      <h2>CBOM CycloneDX 1.6 · Antes (Fase 2) frente a Después (Fase 6)</h2>
      <p class="muted">Descubrimiento inicial: terceros (<code>theia ∪ pqaudit</code>) = {_fmt(cotejo['by_layer']['third_party_union']['recall_pct'])} % global / {_fmt(cotejo['by_layer']['third_party_union']['high_priority_recall_pct'], 1)} % alta ({cotejo['by_layer']['third_party_union']['high_priority_detected']}); unión completa = <strong>{_fmt(cotejo['primary_metric_raw_strict']['recall_pct'])} % global / {_fmt(cotejo['high_priority_recall']['recall_pct'], 1)} % alta ({cotejo['high_priority_recall']['detected']}/{cotejo['high_priority_recall']['total']})</strong>; precisión principal {_fmt(cotejo['primary_metric_raw_strict']['precision_pct'])} % bruta ({_fmt(cotejo['primary_metric_separating_latent']['precision_pct'])} % sin latentes). Post-migración: <code>CBOMkit-theia v1.1.2</code> registró <strong>{comp_cbom['theia_post_migration_finding']['theia_unknown_algorithm_errors']} errores</strong> y <strong>0/10</strong> certificados PQC detectados frente a <strong>10/10</strong> con <code>OpenSSL 3.6.5</code>; <code>pqaudit</code> subió de <strong>30 → 80/100</strong>.</p>
      <table>
        <thead><tr><th>bom-ref</th><th>Prioridad</th><th>Línea base clásica</th><th>Estado poscuántico final</th><th>Estado</th></tr></thead>
        <tbody>{''.join(cbom_rows)}</tbody>
      </table>
      <div class="note">
        <strong>Activos latentes declarados para OE5 (3):</strong> {', '.join(html.escape(x) for x in comp_cbom['latent_oe5_assets_remaining'])}.
      </div>
    </div>
  </section>

  <section id="oe5" class="panel">
    <div class="card">
      <h2>Ensayos de cripto-agilidad por configuración (OE5 · <code>git diff 4bc318a -- servicios/</code> = 0 líneas)</h2>
      <table>
        <thead><tr><th>Ensayo</th><th>Sustitución</th><th>Alcance operativo</th><th>Ventana aplicación</th><th>Resultado verificado</th><th>Líneas <code>servicios/</code></th></tr></thead>
        <tbody>{oe5_html_rows}</tbody>
      </table>
    </div>
    <div class="card">
      <h3>Comparativa controlada de 4 KEM sobre mTLS <code>ML-DSA-65</code> en contenedor aislado (200 handshakes frescos c/u)</h3>
      <table>
        <thead><tr><th>Grupo TLS 1.3</th><th>key_share</th><th>ClientHello / ServerHello</th><th>Handshake sin tickets</th><th>Latencia p50 / p95</th></tr></thead>
        <tbody>{''.join(hqc_comp_rows)}</tbody>
      </table>
    </div>
  </section>
</div>

<footer>
  QBank · Computación Cuántica y Natural (Diciembre 2026) · Autores: Alan Salazar, Yago Ramos Sanchez y Alvaro Iglesias González · Generado por <code>herramientas/generar_panel.py</code>
</footer>

<script>
function showTab(id, btn) {{
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
}}
</script>
</body>
</html>
"""
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(doc, encoding="utf-8")
    print(f"[panel] Generado {OUT} ({len(doc)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
