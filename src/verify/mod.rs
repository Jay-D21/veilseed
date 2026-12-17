pub mod html_report;

use crate::engines::{detect_format, scan_path, sqldump, sqlite, tabular, DataFormat};
use crate::graph::SchemaGraph;
use crate::pii::{json_scan, redact_preview, PiiCategory, PiiScanner, ScanReport};
use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryLeak {
    pub table: String,
    pub column: String,
    pub redacted_canary: String,
    pub matched_in_target_table: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableComparison {
    pub table: String,
    pub source_rows: usize,
    pub target_rows: usize,
    pub retention_pct: f64,
    #[serde(default)]
    pub source_null_pct: f64,
    #[serde(default)]
    pub target_null_pct: f64,
    #[serde(default)]
    pub null_drift_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NumericFidelity {
    pub table: String,
    pub column: String,
    pub source_mean: f64,
    pub target_mean: f64,
    pub mean_drift_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub passed: bool,
    pub source: String,
    pub target: String,
    pub canaries_checked: usize,
    pub canary_leaks_found: usize,
    pub leaks: Vec<CanaryLeak>,
    pub foreign_key_violations: usize,
    pub residual_high_risk_findings: usize,
    pub table_comparisons: Vec<TableComparison>,
    #[serde(default)]
    pub numeric_fidelity: Vec<NumericFidelity>,
    pub target_scan: ScanReport,
    pub schema_graph: SchemaGraph,
}

pub fn verify_sanitization(
    source: &Path,
    target: &Path,
    sample_rows: usize,
) -> anyhow::Result<VerificationReport> {
    // 1. Scan source WITH values internally (never serialized out raw) to collect PII canaries
    let src_scanner = PiiScanner::new(0.55, true);
    let (src_scan, src_graph) = scan_path(source, sample_rows, &src_scanner)?;

    let mut canaries: Vec<(String, String, String)> = Vec::new();
    let mut seen_canaries: HashSet<String> = HashSet::new();

    // Collect distinct direct-PII / secret strings (excluding overlapping calendar/geo quasi-identifiers)
    let is_direct_canary_category = |cat: crate::pii::PiiCategory| {
        !matches!(
            cat,
            crate::pii::PiiCategory::DateOfBirth
                | crate::pii::PiiCategory::City
                | crate::pii::PiiCategory::PostalCode
                | crate::pii::PiiCategory::GeoCoordinate
        )
    };

    let pii_cols: HashSet<(String, String)> = src_scan
        .findings
        .iter()
        .filter(|f| is_direct_canary_category(f.category))
        .map(|f| (f.table.clone(), f.column.clone()))
        .collect();

    for f in &src_scan.findings {
        if !is_direct_canary_category(f.category) {
            continue;
        }
        for s in &f.sample_values {
            let trimmed = s.trim();
            if trimmed.len() >= 6 && seen_canaries.insert(trimmed.to_string()) {
                canaries.push((f.table.clone(), f.column.clone(), trimmed.to_string()));
            }
        }
    }
    // Also extract broader raw values from PII columns on SQLite/CSV/JSONL up to 1500 canaries
    collect_additional_canaries(source, &pii_cols, &mut seen_canaries, &mut canaries, 1500)?;

    // 2. Scan target (with values omitted in serialized report)
    let tgt_scanner = PiiScanner::new(0.55, false);
    let (tgt_scan, tgt_graph) = scan_path(target, sample_rows, &tgt_scanner)?;

    // 3. Check target corpus for any surviving canary strings
    let leaks = search_canaries_in_target(target, &canaries)?;

    // 4. Foreign key check on target (SQLite or SQL dump)
    let fk_violations = match detect_format(target)? {
        DataFormat::Sqlite => {
            let conn = sqlite::open_readonly(target)?;
            sqlite::count_sqlite_fk_violations(&conn)?
        }
        DataFormat::SqlDump => {
            let dump = sqldump::parse_sqldump(target)?;
            sqldump::count_dump_fk_violations(&dump.graph, &dump.rows)
        }
        _ => 0,
    };

    // 5. Table row comparisons + NULL ratio fidelity
    let src_nulls = compute_table_null_pct(source).unwrap_or_default();
    let tgt_nulls = compute_table_null_pct(target).unwrap_or_default();

    let mut table_comparisons = Vec::new();
    for (tbl, src_schema) in &src_graph.tables {
        let tgt_rows = tgt_graph.tables.get(tbl).map(|t| t.row_count).unwrap_or(0);
        let pct = if src_schema.row_count > 0 {
            ((tgt_rows as f64 / src_schema.row_count as f64) * 1000.0).round() / 10.0
        } else {
            100.0
        };
        let sn = src_nulls.get(tbl).copied().unwrap_or(0.0);
        let tn = tgt_nulls.get(tbl).copied().unwrap_or(0.0);
        let drift = ((tn - sn).abs() * 10.0).round() / 10.0;
        table_comparisons.push(TableComparison {
            table: tbl.clone(),
            source_rows: src_schema.row_count,
            target_rows: tgt_rows,
            retention_pct: pct,
            source_null_pct: (sn * 10.0).round() / 10.0,
            target_null_pct: (tn * 10.0).round() / 10.0,
            null_drift_pct: drift,
        });
    }

    // Residual high-risk findings (real secrets, JWTs, or valid non-900 SSNs validated by content)
    let residual_high_risk = tgt_scan
        .findings
        .iter()
        .filter(|f| {
            f.severity == "HIGH"
                && matches!(
                    f.category,
                    PiiCategory::SecretToken | PiiCategory::Jwt | PiiCategory::Ssn
                )
                && f.signals.iter().any(|s| {
                    s.starts_with("secret:")
                        || s == "jwt_3part_structure"
                        || s == "ssn_area_group_valid"
                        || s == "nested_json_path"
                })
        })
        .count();

    let passed = leaks.is_empty() && fk_violations == 0 && residual_high_risk == 0;
    let numeric_fidelity = compute_numeric_fidelity(source, target, &src_graph).unwrap_or_default();

    Ok(VerificationReport {
        passed,
        source: source.display().to_string(),
        target: target.display().to_string(),
        canaries_checked: canaries.len(),
        canary_leaks_found: leaks.len(),
        leaks,
        foreign_key_violations: fk_violations,
        residual_high_risk_findings: residual_high_risk,
        table_comparisons,
        numeric_fidelity,
        target_scan: tgt_scan,
        schema_graph: if !tgt_graph.tables.is_empty() {
            tgt_graph
        } else {
            src_graph
        },
    })
}

fn compute_numeric_fidelity(
    source: &Path,
    target: &Path,
    graph: &SchemaGraph,
) -> anyhow::Result<Vec<NumericFidelity>> {
    if detect_format(source)? != DataFormat::Sqlite || detect_format(target)? != DataFormat::Sqlite
    {
        return Ok(Vec::new());
    }
    let src_conn = sqlite::open_readonly(source)?;
    let tgt_conn = sqlite::open_readonly(target)?;
    let fk_cols: HashSet<(String, String)> = graph
        .edges
        .iter()
        .map(|e| (e.from_table.clone(), e.from_column.clone()))
        .collect();

    let mut out = Vec::new();
    for (tbl, schema) in &graph.tables {
        for col in &schema.columns {
            if col.is_pk || fk_cols.contains(&(tbl.clone(), col.name.clone())) {
                continue;
            }
            let up = col.col_type.to_ascii_uppercase();
            if !(up.contains("INT")
                || up.contains("REAL")
                || up.contains("NUM")
                || up.contains("DEC")
                || up.contains("FLOAT"))
            {
                continue;
            }
            let sql = format!(
                "SELECT AVG(CAST(\"{}\" AS REAL)) FROM \"{}\" WHERE \"{}\" IS NOT NULL",
                sqlite::escape_ident(&col.name),
                sqlite::escape_ident(tbl),
                sqlite::escape_ident(&col.name)
            );
            let s_mean: Option<f64> = src_conn.query_row(&sql, [], |r| r.get(0)).ok().flatten();
            let t_mean: Option<f64> = tgt_conn.query_row(&sql, [], |r| r.get(0)).ok().flatten();
            if let (Some(sm), Some(tm)) = (s_mean, t_mean) {
                let drift = if sm.abs() > 1e-9 {
                    (((tm - sm).abs() / sm.abs()) * 1000.0).round() / 10.0
                } else {
                    0.0
                };
                out.push(NumericFidelity {
                    table: tbl.clone(),
                    column: col.name.clone(),
                    source_mean: (sm * 100.0).round() / 100.0,
                    target_mean: (tm * 100.0).round() / 100.0,
                    mean_drift_pct: drift,
                });
            }
        }
    }
    Ok(out)
}

fn push_canary_value(
    tbl: &str,
    col: &str,
    raw: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<(String, String, String)>,
    max_total: usize,
) {
    if out.len() >= max_total {
        return;
    }
    let t = raw.trim();
    if t.len() < 6 {
        return;
    }
    if t.starts_with('{') || t.starts_with('[') {
        if let Ok(jv) = serde_json::from_str::<serde_json::Value>(t) {
            for hit in json_scan::scan_json_value(&jv) {
                if out.len() >= max_total {
                    break;
                }
                let s = hit.sample.trim();
                if s.len() >= 6 && seen.insert(s.to_string()) {
                    out.push((tbl.to_string(), col.to_string(), s.to_string()));
                }
            }
        }
    } else if seen.insert(t.to_string()) {
        out.push((tbl.to_string(), col.to_string(), t.to_string()));
    }
}

fn collect_additional_canaries(
    source: &Path,
    pii_cols: &HashSet<(String, String)>,
    seen: &mut HashSet<String>,
    out: &mut Vec<(String, String, String)>,
    max_total: usize,
) -> anyhow::Result<()> {
    if out.len() >= max_total || pii_cols.is_empty() {
        return Ok(());
    }
    match detect_format(source)? {
        DataFormat::Sqlite => {
            let conn = sqlite::open_readonly(source)?;
            for (tbl, col) in pii_cols {
                if out.len() >= max_total {
                    break;
                }
                let sql = format!(
                    "SELECT \"{}\" FROM \"{}\" WHERE \"{}\" IS NOT NULL LIMIT 200",
                    sqlite::escape_ident(col),
                    sqlite::escape_ident(tbl),
                    sqlite::escape_ident(col)
                );
                if let Ok(mut stmt) = conn.prepare(&sql) {
                    if let Ok(mut rows) = stmt.query([]) {
                        while let Ok(Some(row)) = rows.next() {
                            if out.len() >= max_total {
                                break;
                            }
                            if let Ok(vref) = row.get_ref(0) {
                                if let Some(s) = sqlite::value_ref_to_string(vref) {
                                    push_canary_value(tbl, col, &s, seen, out, max_total);
                                }
                            }
                        }
                    }
                }
            }
        }
        DataFormat::SqlDump => {
            let dump = sqldump::parse_sqldump(source)?;
            for (tbl, schema) in &dump.graph.tables {
                let rows = dump.rows.get(tbl).map(|v| v.as_slice()).unwrap_or(&[]);
                for (ci, col) in schema.columns.iter().enumerate() {
                    if !pii_cols.contains(&(tbl.clone(), col.name.clone())) {
                        continue;
                    }
                    for row in rows.iter().take(200) {
                        if let Some(val) = row.get(ci).and_then(|v| v.as_opt_string()) {
                            push_canary_value(tbl, &col.name, &val, seen, out, max_total);
                        }
                    }
                }
            }
        }
        DataFormat::Csv | DataFormat::Tsv => {
            let delim = if detect_format(source)? == DataFormat::Tsv {
                b'\t'
            } else {
                b','
            };
            let tbl = tabular::table_name_from_path(source);
            let mut rdr = csv::ReaderBuilder::new()
                .delimiter(delim)
                .flexible(true)
                .from_path(source)?;
            let hdrs: Vec<String> = rdr.headers()?.iter().map(|s| s.to_string()).collect();
            for rec in rdr.records().take(200) {
                let rec = rec?;
                for (i, h) in hdrs.iter().enumerate() {
                    if pii_cols.contains(&(tbl.clone(), h.clone())) {
                        if let Some(cell) = rec.get(i) {
                            push_canary_value(&tbl, h, cell, seen, out, max_total);
                        }
                    }
                }
            }
        }
        DataFormat::Jsonl => {
            let tbl = tabular::table_name_from_path(source);
            let f = File::open(source)?;
            for line in BufReader::new(f).lines().map_while(Result::ok).take(200) {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                if let Ok(serde_json::Value::Object(map)) =
                    serde_json::from_str::<serde_json::Value>(t)
                {
                    for (k, v) in map {
                        if pii_cols.contains(&(tbl.clone(), k.clone())) {
                            if let Some(s) = tabular::json_scalar_to_string(&v) {
                                push_canary_value(&tbl, &k, &s, seen, out, max_total);
                            }
                        }
                    }
                }
            }
        }
        DataFormat::Directory => {
            for entry in WalkDir::new(source)
                .max_depth(2)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                if entry.file_type().is_file() {
                    if let Ok(fmt) = detect_format(entry.path()) {
                        if fmt != DataFormat::Directory {
                            collect_additional_canaries(
                                entry.path(),
                                pii_cols,
                                seen,
                                out,
                                max_total,
                            )?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn compute_table_null_pct(path: &Path) -> anyhow::Result<BTreeMap<String, f64>> {
    let mut map = BTreeMap::new();
    match detect_format(path)? {
        DataFormat::Sqlite => {
            let conn = sqlite::open_readonly(path)?;
            let graph = sqlite::introspect_schema(&conn)?;
            for (tbl, schema) in &graph.tables {
                if schema.columns.is_empty() || schema.row_count == 0 {
                    map.insert(tbl.clone(), 0.0);
                    continue;
                }
                let cols_sql = schema
                    .columns
                    .iter()
                    .map(|c| format!("\"{}\"", sqlite::escape_ident(&c.name)))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql = format!(
                    "SELECT {cols_sql} FROM \"{}\" LIMIT 1000",
                    sqlite::escape_ident(tbl)
                );
                let mut stmt = conn.prepare(&sql)?;
                let mut rows = stmt.query([])?;
                let mut total_cells = 0usize;
                let mut null_cells = 0usize;
                while let Some(row) = rows.next()? {
                    for i in 0..schema.columns.len() {
                        total_cells += 1;
                        if matches!(row.get_ref(i)?, rusqlite::types::ValueRef::Null) {
                            null_cells += 1;
                        }
                    }
                }
                let pct = if total_cells > 0 {
                    (null_cells as f64 / total_cells as f64) * 100.0
                } else {
                    0.0
                };
                map.insert(tbl.clone(), pct);
            }
        }
        DataFormat::SqlDump => {
            let dump = sqldump::parse_sqldump(path)?;
            for (tbl, rows) in &dump.rows {
                let mut total = 0usize;
                let mut nulls = 0usize;
                for row in rows.iter().take(1000) {
                    for v in row {
                        total += 1;
                        if matches!(v, sqldump::SqlVal::Null) {
                            nulls += 1;
                        }
                    }
                }
                let pct = if total > 0 {
                    (nulls as f64 / total as f64) * 100.0
                } else {
                    0.0
                };
                map.insert(tbl.clone(), pct);
            }
        }
        _ => {}
    }
    Ok(map)
}

fn search_canaries_in_target(
    target: &Path,
    canaries: &[(String, String, String)],
) -> anyhow::Result<Vec<CanaryLeak>> {
    if canaries.is_empty() {
        return Ok(Vec::new());
    }
    let ac = AhoCorasick::new(canaries.iter().map(|(_, _, c)| c.as_str()))?;
    search_canaries_with_ac(target, canaries, &ac)
}

fn search_canaries_with_ac(
    target: &Path,
    canaries: &[(String, String, String)],
    ac: &AhoCorasick,
) -> anyhow::Result<Vec<CanaryLeak>> {
    let mut leaks = Vec::new();
    let fmt = detect_format(target)?;

    match fmt {
        DataFormat::Sqlite => {
            let conn = sqlite::open_readonly(target)?;
            let graph = sqlite::introspect_schema(&conn)?;
            let canary_set: HashSet<&str> = canaries.iter().map(|(_, _, c)| c.as_str()).collect();
            let canary_lookup: BTreeMap<&str, &(String, String, String)> = canaries
                .iter()
                .map(|item| (item.2.as_str(), item))
                .collect();

            for (tbl, schema) in &graph.tables {
                let cols = schema
                    .columns
                    .iter()
                    .map(|c| format!("\"{}\"", sqlite::escape_ident(&c.name)))
                    .collect::<Vec<_>>()
                    .join(", ");
                if cols.is_empty() {
                    continue;
                }
                let sql = format!("SELECT {cols} FROM \"{}\"", sqlite::escape_ident(tbl));
                let mut stmt = conn.prepare(&sql)?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    for i in 0..schema.columns.len() {
                        if let Some(s) = sqlite::value_ref_to_string(row.get_ref(i)?) {
                            let t = s.trim();
                            if canary_set.contains(t) {
                                let (st, sc, _) = canary_lookup[t];
                                leaks.push(CanaryLeak {
                                    table: st.clone(),
                                    column: sc.clone(),
                                    redacted_canary: redact_preview(t),
                                    matched_in_target_table: tbl.clone(),
                                });
                            } else if t.starts_with('{') || t.starts_with('[') {
                                for m in ac.find_iter(t) {
                                    let (st, sc, c) = &canaries[m.pattern().as_usize()];
                                    leaks.push(CanaryLeak {
                                        table: st.clone(),
                                        column: sc.clone(),
                                        redacted_canary: redact_preview(c),
                                        matched_in_target_table: tbl.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        DataFormat::SqlDump => {
            let dump = sqldump::parse_sqldump(target)?;
            let canary_set: HashSet<&str> = canaries.iter().map(|(_, _, c)| c.as_str()).collect();
            let canary_lookup: BTreeMap<&str, &(String, String, String)> = canaries
                .iter()
                .map(|item| (item.2.as_str(), item))
                .collect();
            for (tbl, rows) in &dump.rows {
                for row in rows {
                    for v in row {
                        if let Some(s) = v.as_opt_string() {
                            let t = s.trim();
                            if canary_set.contains(t) {
                                let (st, sc, _) = canary_lookup[t];
                                leaks.push(CanaryLeak {
                                    table: st.clone(),
                                    column: sc.clone(),
                                    redacted_canary: redact_preview(t),
                                    matched_in_target_table: tbl.clone(),
                                });
                            } else if t.starts_with('{') || t.starts_with('[') {
                                for m in ac.find_iter(t) {
                                    let (st, sc, c) = &canaries[m.pattern().as_usize()];
                                    leaks.push(CanaryLeak {
                                        table: st.clone(),
                                        column: sc.clone(),
                                        redacted_canary: redact_preview(c),
                                        matched_in_target_table: tbl.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        DataFormat::Csv | DataFormat::Tsv | DataFormat::Jsonl => {
            let file = File::open(target)?;
            let tbl = tabular::table_name_from_path(target);
            let mut reported: HashSet<usize> = HashSet::new();
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                for m in ac.find_iter(&line) {
                    let pid = m.pattern().as_usize();
                    if reported.insert(pid) {
                        let (st, sc, c) = &canaries[pid];
                        leaks.push(CanaryLeak {
                            table: st.clone(),
                            column: sc.clone(),
                            redacted_canary: redact_preview(c),
                            matched_in_target_table: tbl.clone(),
                        });
                    }
                }
            }
        }
        DataFormat::Directory => {
            for entry in WalkDir::new(target)
                .max_depth(2)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                if entry.file_type().is_file() {
                    if let Ok(fmt_inner) = detect_format(entry.path()) {
                        if fmt_inner != DataFormat::Directory {
                            leaks.extend(search_canaries_with_ac(entry.path(), canaries, ac)?);
                        }
                    }
                }
            }
        }
    }

    Ok(leaks)
}

pub fn scan_report_to_sarif(report: &ScanReport) -> serde_json::Value {
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity.as_str() {
                "HIGH" => "error",
                "MEDIUM" => "warning",
                _ => "note",
            };
            let loc_str = if let Some(jp) = &f.json_path {
                format!("{}.{} ({jp})", f.table, f.column)
            } else {
                format!("{}.{}", f.table, f.column)
            };
            serde_json::json!({
                "ruleId": format!("veilseed/pii/{}", f.category.as_str()),
                "level": level,
                "message": {
                    "text": format!(
                        "Detected {} ({:.0}% confidence) in {} — recommended strategy: {}",
                        f.category.as_str(),
                        f.confidence * 100.0,
                        loc_str,
                        f.recommended_strategy.as_str()
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": report.source },
                        "region": { "startLine": 1 }
                    },
                    "logicalLocations": [{
                        "fullyQualifiedName": loc_str,
                        "kind": "member"
                    }]
                }]
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "VeilSeed",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/Jay-D21/veilseed"
                }
            },
            "results": results
        }]
    })
}

pub fn scan_report_to_markdown(report: &ScanReport, graph: &SchemaGraph) -> String {
    let mut md = String::new();
    md.push_str("# VeilSeed PII & Schema Scan Report\n\n");
    md.push_str(&format!("- **Source:** `{}`\n", report.source));
    md.push_str(&format!("- **Format:** `{}`\n", report.format));
    md.push_str(&format!(
        "- **Tables Scanned:** {}\n",
        report.tables_scanned
    ));
    md.push_str(&format!(
        "- **Rows Sampled:** {}\n",
        report.total_rows_sampled
    ));
    md.push_str(&format!("- **PII Findings:** {}\n", report.findings.len()));
    md.push_str(&format!(
        "- **Nested JSONPaths:** {}\n\n",
        report.json_paths_detected
    ));

    if !report.findings.is_empty() {
        md.push_str("## Detected PII & Secrets\n\n");
        md.push_str(
            "| Severity | Table | Column | JSONPath | Category | Confidence | Strategy |\n",
        );
        md.push_str("|---|---|---|---|---|---|---|\n");
        for f in &report.findings {
            md.push_str(&format!(
                "| {} | `{}` | `{}` | {} | `{}` | {:.0}% | `{}` |\n",
                f.severity,
                f.table,
                f.column,
                f.json_path.as_deref().unwrap_or("-"),
                f.category.as_str(),
                f.confidence * 100.0,
                f.recommended_strategy.as_str()
            ));
        }
        md.push('\n');
    }

    if !graph.edges.is_empty() {
        md.push_str("## Foreign-Key Topology\n\n```mermaid\n");
        md.push_str(&graph.to_mermaid());
        md.push_str("```\n");
    }

    md
}

pub fn verify_report_to_markdown(report: &VerificationReport) -> String {
    let mut md = String::new();
    let badge = if report.passed {
        "PASS — ZERO LEAKS"
    } else {
        "FAIL — AUDIT ISSUES FOUND"
    };
    md.push_str("# VeilSeed Forensic Verification Report\n\n");
    md.push_str(&format!("- **Status:** **{badge}**\n"));
    md.push_str(&format!("- **Source:** `{}`\n", report.source));
    md.push_str(&format!("- **Target:** `{}`\n", report.target));
    md.push_str(&format!(
        "- **Canaries Checked:** {}\n",
        report.canaries_checked
    ));
    md.push_str(&format!(
        "- **Canary Leaks Found:** {}\n",
        report.canary_leaks_found
    ));
    md.push_str(&format!(
        "- **FK Violations:** {}\n",
        report.foreign_key_violations
    ));
    md.push_str(&format!(
        "- **Residual High-Risk Findings:** {}\n\n",
        report.residual_high_risk_findings
    ));
    md.push_str("## Table Subsetting & Null Fidelity\n\n");
    md.push_str("| Table | Source Rows | Target Rows | Retention % | Null Drift % |\n");
    md.push_str("|---|---|---|---|---|\n");
    for tc in &report.table_comparisons {
        md.push_str(&format!(
            "| `{}` | {} | {} | {:.1}% | {:.1}% |\n",
            tc.table, tc.source_rows, tc.target_rows, tc.retention_pct, tc.null_drift_pct
        ));
    }
    if !report.numeric_fidelity.is_empty() {
        md.push_str("\n## Numeric Mean Fidelity\n\n");
        md.push_str("| Table | Column | Source Mean | Target Mean | Drift % |\n");
        md.push_str("|---|---|---|---|---|\n");
        for nf in &report.numeric_fidelity {
            md.push_str(&format!(
                "| `{}` | `{}` | {:.2} | {:.2} | {:.1}% |\n",
                nf.table, nf.column, nf.source_mean, nf.target_mean, nf.mean_drift_pct
            ));
        }
    }
    md
}

pub fn count_lines_quick(path: &Path) -> usize {
    if let Ok(f) = File::open(path) {
        BufReader::new(f).lines().count()
    } else {
        0
    }
}
