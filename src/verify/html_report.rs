use crate::verify::VerificationReport;

pub fn render_html_dashboard(report: &VerificationReport) -> String {
    let badge_class = if report.passed { "pass" } else { "fail" };
    let badge_text = if report.passed {
        "ZERO-LEAK VERIFIED"
    } else {
        "AUDIT WARNINGS DETECTED"
    };

    let mut table_rows = String::new();
    for tc in &report.table_comparisons {
        table_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><div class=\"bar\"><div class=\"fill\" style=\"width:{:.1}%\"></div></div><span>{:.1}%</span></td><td>{:.1}% &rarr; {:.1}% (Δ {:.1}%)</td></tr>",
            escape_html(&tc.table),
            tc.source_rows,
            tc.target_rows,
            tc.retention_pct.min(100.0),
            tc.retention_pct,
            tc.source_null_pct,
            tc.target_null_pct,
            tc.null_drift_pct
        ));
    }

    let mut target_findings_rows = String::new();
    if report.target_scan.findings.is_empty() {
        target_findings_rows.push_str("<tr><td colspan=\"6\" class=\"empty\">0 PII patterns detected in sanitized target.</td></tr>");
    } else {
        for f in &report.target_scan.findings {
            target_findings_rows.push_str(&format!(
                "<tr><td><span class=\"sev sev-{}\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                f.severity.to_ascii_lowercase(),
                escape_html(&f.severity),
                escape_html(&f.table),
                escape_html(&f.column),
                escape_html(f.json_path.as_deref().unwrap_or("-")),
                escape_html(f.category.as_str()),
                escape_html(&f.signals.join(", "))
            ));
        }
    }

    let mut fk_edges_json = String::from("[");
    for (idx, e) in report.schema_graph.edges.iter().enumerate() {
        if idx > 0 {
            fk_edges_json.push(',');
        }
        fk_edges_json.push_str(&format!(
            "{{\"from\":\"{}\",\"fromCol\":\"{}\",\"to\":\"{}\",\"toCol\":\"{}\"}}",
            escape_js(&e.from_table),
            escape_js(&e.from_column),
            escape_js(&e.to_table),
            escape_js(&e.to_column)
        ));
    }
    fk_edges_json.push(']');

    let mut tables_json = String::from("[");
    for (idx, (name, schema)) in report.schema_graph.tables.iter().enumerate() {
        if idx > 0 {
            tables_json.push(',');
        }
        let cols_list: Vec<String> = schema
            .columns
            .iter()
            .map(|c| format!("\"{}\"", escape_js(&c.name)))
            .collect();
        tables_json.push_str(&format!(
            "{{\"name\":\"{}\",\"rows\":{},\"cols\":{},\"colNames\":[{}]}}",
            escape_js(name),
            schema.row_count,
            schema.columns.len(),
            cols_list.join(",")
        ));
    }
    tables_json.push(']');

    let mut numeric_rows = String::new();
    if report.numeric_fidelity.is_empty() {
        numeric_rows.push_str(
            "<tr><td colspan=\"5\" class=\"empty\">No numeric metrics evaluated.</td></tr>",
        );
    } else {
        for nf in &report.numeric_fidelity {
            numeric_rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{:.2}</td><td>{:.2}</td><td>{:.1}%</td></tr>",
                escape_html(&nf.table),
                escape_html(&nf.column),
                nf.source_mean,
                nf.target_mean,
                nf.mean_drift_pct
            ));
        }
    }

    let mut leak_rows = String::new();
    if report.leaks.is_empty() {
        leak_rows.push_str("<tr><td colspan=\"4\" class=\"empty\">0 raw canary tokens survived in sanitized output.</td></tr>");
    } else {
        for l in &report.leaks {
            leak_rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
                escape_html(&l.table),
                escape_html(&l.column),
                escape_html(&l.redacted_canary),
                escape_html(&l.matched_in_target_table)
            ));
        }
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>VeilSeed Privacy &amp; Lineage Audit Report</title>
<style>
  :root {{
    --bg: #0b1020; --card: #131b31; --border: #233054; --text: #e6ecf8;
    --muted: #8ea0c7; --accent: #38bdf8; --good: #22c55e; --warn: #f59e0b; --bad: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 28px; }}
  .wrap {{ max-width: 1140px; margin: 0 auto; }}
  header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 24px; letter-spacing: -0.02em; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .badge {{ padding: 8px 14px; border-radius: 999px; font-weight: 700; font-size: 12px; letter-spacing: 0.06em; }}
  .badge.pass {{ background: rgba(34,197,94,0.16); color: var(--good); border: 1px solid rgba(34,197,94,0.4); }}
  .badge.fail {{ background: rgba(239,68,68,0.16); color: var(--bad); border: 1px solid rgba(239,68,68,0.4); }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
  .kpi-label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .kpi-val {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
  h2 {{ font-size: 16px; margin: 0 0 12px; color: var(--accent); display: flex; justify-content: space-between; align-items: center; }}
  .hint {{ font-size: 12px; color: var(--muted); font-weight: 400; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  code {{ background: rgba(56,189,248,0.1); padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }}
  .bar {{ display: inline-block; width: 100px; height: 8px; background: #1d2744; border-radius: 999px; overflow: hidden; vertical-align: middle; margin-right: 8px; }}
  .fill {{ height: 100%; background: linear-gradient(90deg, #38bdf8, #22c55e); }}
  .empty {{ text-align: center; color: var(--good); padding: 18px; }}
  .topo-grid {{ display: grid; grid-template-columns: 1fr 290px; gap: 14px; }}
  @media (max-width: 860px) {{ .topo-grid {{ grid-template-columns: 1fr; }} }}
  #fk-svg {{ width: 100%; height: 300px; background: #090e1c; border-radius: 10px; border: 1px solid var(--border); }}
  .inspector {{ background: #090e1c; border: 1px solid var(--border); border-radius: 10px; padding: 14px; font-size: 13px; }}
  .inspector h3 {{ margin: 0 0 8px; font-size: 14px; color: #e6ecf8; }}
  .pill {{ display: inline-block; padding: 2px 7px; margin: 2px; border-radius: 6px; background: #17223e; border: 1px solid var(--border); font-size: 11px; color: #a5b4fc; }}
  .sev {{ padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .sev-high {{ background: rgba(239,68,68,0.16); color: var(--bad); }}
  .sev-medium {{ background: rgba(245,158,11,0.16); color: var(--warn); }}
  .sev-low {{ background: rgba(56,189,248,0.16); color: var(--accent); }}
  .section {{ margin-bottom: 22px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>VeilSeed Privacy &amp; Lineage Audit</h1>
      <div class="sub">Source: <code>{}</code> &rarr; Target: <code>{}</code></div>
    </div>
    <span class="badge {}">{}</span>
  </header>

  <div class="grid">
    <div class="card"><div class="kpi-label">Canaries Checked</div><div class="kpi-val">{}</div></div>
    <div class="card"><div class="kpi-label">Canary Leaks Found</div><div class="kpi-val" style="color:{}">{}</div></div>
    <div class="card"><div class="kpi-label">FK Violations</div><div class="kpi-val" style="color:{}">{}</div></div>
    <div class="card"><div class="kpi-label">Residual High-Risk</div><div class="kpi-val" style="color:{}">{}</div></div>
  </div>

  <div class="card section">
    <h2>Interactive Foreign-Key Topology <span class="hint">Hover or click any table node to trace relationships</span></h2>
    <div class="topo-grid">
      <svg id="fk-svg" viewBox="0 0 740 300"></svg>
      <div class="inspector" id="fk-inspector">
        <h3>Schema Inspector</h3>
        <div style="color:var(--muted)">Select a table node on the graph to inspect columns and foreign-key edges.</div>
      </div>
    </div>
  </div>

  <div class="card section">
    <h2>Table Subsetting &amp; Statistical Null Fidelity</h2>
    <table>
      <thead><tr><th>Table</th><th>Source Rows</th><th>Target Rows</th><th>Retention</th><th>NULL Ratio (Src &rarr; Tgt)</th></tr></thead>
      <tbody>{}</tbody>
    </table>
  </div>

  <div class="card section">
    <h2>Numeric Statistical Fidelity</h2>
    <table>
      <thead><tr><th>Table</th><th>Column</th><th>Source Mean</th><th>Target Mean</th><th>Mean Drift %</th></tr></thead>
      <tbody>{}</tbody>
    </table>
  </div>

  <div class="card section">
    <h2>Canary Leak Verification</h2>
    <table>
      <thead><tr><th>Source Table</th><th>Source Column</th><th>Redacted Canary</th><th>Matched Table</th></tr></thead>
      <tbody>{}</tbody>
    </table>
  </div>

  <div class="card section">
    <h2>Post-Scrub Target Scan Signals</h2>
    <table>
      <thead><tr><th>Severity</th><th>Table</th><th>Column</th><th>JSONPath</th><th>Category</th><th>Signals</th></tr></thead>
      <tbody>{}</tbody>
    </table>
  </div>
</div>
<script>
(function() {{
  const tables = {tables_json};
  const edges = {fk_edges_json};
  const svg = document.getElementById('fk-svg');
  const inspector = document.getElementById('fk-inspector');
  if (!tables.length) return;
  const cx = 370, cy = 150, rx = 260, ry = 100;
  const pos = {{}};
  tables.forEach((t, i) => {{
    const angle = (i / tables.length) * Math.PI * 2 - Math.PI / 2;
    pos[t.name] = {{
      x: tables.length === 1 ? cx : cx + rx * Math.cos(angle),
      y: tables.length === 1 ? cy : cy + ry * Math.sin(angle)
    }};
  }});
  const ns = 'http://www.w3.org/2000/svg';
  const lineEls = [];
  edges.forEach(e => {{
    const a = pos[e.from], b = pos[e.to];
    if (!a || !b) return;
    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', a.x); line.setAttribute('y1', a.y);
    line.setAttribute('x2', b.x); line.setAttribute('y2', b.y);
    line.setAttribute('stroke', '#38bdf8'); line.setAttribute('stroke-opacity', '0.45');
    line.setAttribute('stroke-width', '2');
    svg.appendChild(line);
    lineEls.push({{ el: line, edge: e }});
  }});
  const nodeEls = {{}};
  function selectTable(name) {{
    const t = tables.find(x => x.name === name);
    if (!t) return;
    const relEdges = edges.filter(e => e.from === name || e.to === name);
    const connected = new Set([name]);
    relEdges.forEach(e => {{ connected.add(e.from); connected.add(e.to); }});
    lineEls.forEach(item => {{
      const active = item.edge.from === name || item.edge.to === name;
      item.el.setAttribute('stroke', active ? '#22c55e' : '#38bdf8');
      item.el.setAttribute('stroke-opacity', active ? '0.95' : '0.15');
      item.el.setAttribute('stroke-width', active ? '3' : '1.5');
    }});
    Object.entries(nodeEls).forEach(([k, g]) => {{
      g.setAttribute('opacity', connected.has(k) ? '1' : '0.35');
      g.querySelector('rect').setAttribute('stroke', k === name ? '#22c55e' : '#38bdf8');
    }});
    const edgeHtml = relEdges.length
      ? relEdges.map(e => `<div><code>${{e.from}}.${{e.fromCol}}</code> &rarr; <code>${{e.to}}.${{e.toCol}}</code></div>`).join('')
      : '<div style="color:var(--muted)">Standalone table (no FKs)</div>';
    const colHtml = t.colNames.map(c => `<span class="pill">${{c}}</span>`).join('');
    inspector.innerHTML = `<h3>${{t.name}}</h3><div style="color:var(--muted);margin-bottom:8px">${{t.rows}} rows &middot; ${{t.cols}} columns</div><div style="margin-bottom:8px"><strong>Columns</strong><br>${{colHtml}}</div><div><strong>Relationships</strong>${{edgeHtml}}</div>`;
  }}
  tables.forEach(t => {{
    const p = pos[t.name];
    const g = document.createElementNS(ns, 'g');
    g.style.cursor = 'pointer';
    const rect = document.createElementNS(ns, 'rect');
    rect.setAttribute('x', p.x - 64); rect.setAttribute('y', p.y - 20);
    rect.setAttribute('width', 128); rect.setAttribute('height', 40);
    rect.setAttribute('rx', 8); rect.setAttribute('fill', '#17223e');
    rect.setAttribute('stroke', '#38bdf8'); rect.setAttribute('stroke-width', '1.5');
    const txt = document.createElementNS(ns, 'text');
    txt.setAttribute('x', p.x); txt.setAttribute('y', p.y - 2);
    txt.setAttribute('text-anchor', 'middle'); txt.setAttribute('fill', '#e6ecf8');
    txt.setAttribute('font-size', '12'); txt.setAttribute('font-weight', '600');
    txt.textContent = t.name;
    const sub = document.createElementNS(ns, 'text');
    sub.setAttribute('x', p.x); sub.setAttribute('y', p.y + 13);
    sub.setAttribute('text-anchor', 'middle'); sub.setAttribute('fill', '#8ea0c7');
    sub.setAttribute('font-size', '10');
    sub.textContent = t.rows + ' rows · ' + t.cols + ' cols';
    g.appendChild(rect); g.appendChild(txt); g.appendChild(sub);
    g.addEventListener('mouseenter', () => selectTable(t.name));
    g.addEventListener('click', () => selectTable(t.name));
    svg.appendChild(g);
    nodeEls[t.name] = g;
  }});
  selectTable(tables[0].name);
}})();
</script>
</body>
</html>"#,
        escape_html(&report.source),
        escape_html(&report.target),
        badge_class,
        badge_text,
        report.canaries_checked,
        if report.canary_leaks_found == 0 {
            "var(--good)"
        } else {
            "var(--bad)"
        },
        report.canary_leaks_found,
        if report.foreign_key_violations == 0 {
            "var(--good)"
        } else {
            "var(--bad)"
        },
        report.foreign_key_violations,
        if report.residual_high_risk_findings == 0 {
            "var(--good)"
        } else {
            "var(--bad)"
        },
        report.residual_high_risk_findings,
        table_rows,
        numeric_rows,
        leak_rows,
        target_findings_rows
    )
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn escape_js(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
