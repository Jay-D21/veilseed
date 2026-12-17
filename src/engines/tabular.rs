use crate::config::{ColumnPolicy, MaskStrategy, VeilPolicy};
use crate::engines::{detect_format, DataFormat, RunSummary};
use crate::graph::{ColumnInfo, ForeignKeyEdge, SchemaGraph, TableSchema};
use crate::masking::{DeterministicMasker, MaskMemo};
use crate::pii::{PiiScanner, ScanReport};
use anyhow::Context;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

pub fn scan_csv(
    path: &Path,
    delimiter: u8,
    sample_rows: usize,
    scanner: &PiiScanner,
) -> anyhow::Result<(ScanReport, SchemaGraph)> {
    let tbl_name = table_name_from_path(path);
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .from_path(path)?;

    let headers: Vec<String> = rdr.headers()?.iter().map(|s| s.to_string()).collect();
    let mut col_samples: Vec<Vec<Option<String>>> = vec![Vec::new(); headers.len()];
    let mut total_rows = 0usize;
    let limit = sample_rows.max(1);

    for rec in rdr.records() {
        let rec = rec?;
        total_rows += 1;
        if total_rows <= limit {
            for (idx, col_vec) in col_samples.iter_mut().enumerate() {
                let val = rec
                    .get(idx)
                    .map(|s| s.to_string())
                    .filter(|s| !s.is_empty());
                col_vec.push(val);
            }
        }
    }

    let mut findings = Vec::new();
    let mut columns = Vec::new();
    for (idx, h) in headers.iter().enumerate() {
        columns.push(ColumnInfo {
            name: h.clone(),
            col_type: "TEXT".to_string(),
            not_null: false,
            is_pk: idx == 0 && h.eq_ignore_ascii_case("id"),
        });
        findings.extend(scanner.scan_column(&tbl_name, h, &col_samples[idx]));
    }

    let mut graph = SchemaGraph::default();
    graph.tables.insert(
        tbl_name.clone(),
        TableSchema {
            name: tbl_name,
            columns,
            primary_keys: Vec::new(),
            row_count: total_rows,
        },
    );

    let json_paths_detected = findings.iter().filter(|f| f.json_path.is_some()).count();
    let fmt = if delimiter == b'\t' { "tsv" } else { "csv" };

    Ok((
        ScanReport {
            source: path.display().to_string(),
            format: fmt.to_string(),
            tables_scanned: 1,
            total_rows_sampled: total_rows.min(limit),
            findings,
            json_paths_detected,
        },
        graph,
    ))
}

pub fn scan_jsonl(
    path: &Path,
    sample_rows: usize,
    scanner: &PiiScanner,
) -> anyhow::Result<(ScanReport, SchemaGraph)> {
    let tbl_name = table_name_from_path(path);
    let file = File::open(path)?;
    let reader = BufReader::new(file);

    let mut key_order: BTreeSet<String> = BTreeSet::new();
    let mut parsed_rows: Vec<Map<String, Value>> = Vec::new();
    let mut total_rows = 0usize;
    let limit = sample_rows.max(1);

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        total_rows += 1;
        if total_rows <= limit {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
                for k in map.keys() {
                    key_order.insert(k.clone());
                }
                parsed_rows.push(map);
            }
        }
    }

    let mut findings = Vec::new();
    let mut columns = Vec::new();
    for key in &key_order {
        columns.push(ColumnInfo {
            name: key.clone(),
            col_type: "JSON".to_string(),
            not_null: false,
            is_pk: key.eq_ignore_ascii_case("id"),
        });
        let vals: Vec<Option<String>> = parsed_rows
            .iter()
            .map(|m| m.get(key).and_then(json_scalar_to_string))
            .collect();
        findings.extend(scanner.scan_column(&tbl_name, key, &vals));
    }

    let mut graph = SchemaGraph::default();
    graph.tables.insert(
        tbl_name.clone(),
        TableSchema {
            name: tbl_name,
            columns,
            primary_keys: Vec::new(),
            row_count: total_rows,
        },
    );

    let json_paths_detected = findings.iter().filter(|f| f.json_path.is_some()).count();

    Ok((
        ScanReport {
            source: path.display().to_string(),
            format: "jsonl".to_string(),
            tables_scanned: 1,
            total_rows_sampled: parsed_rows.len(),
            findings,
            json_paths_detected,
        },
        graph,
    ))
}

pub fn scan_directory(
    dir: &Path,
    sample_rows: usize,
    scanner: &PiiScanner,
) -> anyhow::Result<(ScanReport, SchemaGraph)> {
    let mut all_findings = Vec::new();
    let mut combined_graph = SchemaGraph::default();
    let mut total_sampled = 0usize;

    for entry in WalkDir::new(dir)
        .max_depth(2)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if let Ok(fmt) = detect_format(p) {
            let res = match fmt {
                DataFormat::Csv => Some(scan_csv(p, b',', sample_rows, scanner)?),
                DataFormat::Tsv => Some(scan_csv(p, b'\t', sample_rows, scanner)?),
                DataFormat::Jsonl => Some(scan_jsonl(p, sample_rows, scanner)?),
                DataFormat::Sqlite => Some(crate::engines::sqlite::scan_sqlite(
                    p,
                    sample_rows,
                    scanner,
                )?),
                DataFormat::SqlDump => Some(crate::engines::sqldump::scan_sqldump(
                    p,
                    sample_rows,
                    scanner,
                )?),
                DataFormat::Directory => None,
            };
            if let Some((rep, g)) = res {
                total_sampled += rep.total_rows_sampled;
                all_findings.extend(rep.findings);
                combined_graph.tables.extend(g.tables);
                combined_graph.edges.extend(g.edges);
            }
        }
    }

    let json_paths_detected = all_findings
        .iter()
        .filter(|f| f.json_path.is_some())
        .count();

    Ok((
        ScanReport {
            source: dir.display().to_string(),
            format: "directory".to_string(),
            tables_scanned: combined_graph.tables.len(),
            total_rows_sampled: total_sampled,
            findings: all_findings,
            json_paths_detected,
        },
        combined_graph,
    ))
}

pub fn run_csv(
    source: &Path,
    target: &Path,
    delimiter: u8,
    policy: &VeilPolicy,
    masker: &DeterministicMasker,
) -> anyhow::Result<RunSummary> {
    let start = Instant::now();
    let tbl_name = table_name_from_path(source);
    let tpol = policy.tables.get(&tbl_name);
    let auto_scrub_json = policy.global.auto_scrub_json.unwrap_or(true);

    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .from_path(source)?;
    let headers: Vec<String> = rdr.headers()?.iter().map(|s| s.to_string()).collect();

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut wtr = csv::WriterBuilder::new()
        .delimiter(delimiter)
        .from_path(target)?;
    wtr.write_record(&headers)?;

    let col_policies: Vec<Option<ColumnPolicy>> = headers
        .iter()
        .map(|h| tpol.and_then(|tp| tp.columns.get(h).cloned()))
        .collect();
    let columns_masked = col_policies
        .iter()
        .filter(|cp| {
            cp.as_ref()
                .is_some_and(|p| p.strategy != MaskStrategy::Keep || !p.json_paths.is_empty())
        })
        .count();

    let subset_params = policy.subset.as_ref().and_then(|sub| {
        if sub.root == tbl_name && (sub.limit.is_some() || sub.percent.is_some()) {
            Some((sub.limit, sub.percent, sub.seed))
        } else {
            None
        }
    });

    let selected_indices: Option<HashSet<usize>> = if let Some((lim, pct, seed)) = subset_params {
        let mut cnt_rdr = csv::ReaderBuilder::new()
            .delimiter(delimiter)
            .flexible(true)
            .from_path(source)?;
        let _ = cnt_rdr.headers()?;
        let total = cnt_rdr.records().count();
        let target_count = if let Some(l) = lim {
            l.min(total)
        } else if let Some(p) = pct {
            ((total as f64) * (p / 100.0)).ceil() as usize
        } else {
            total
        };
        Some(
            crate::graph::deterministic_sample_indices(total, target_count, seed)
                .into_iter()
                .collect(),
        )
    } else {
        None
    };

    let mut src_rows = 0usize;
    let mut out_rows = 0usize;
    let mut memo = MaskMemo::new();
    let mut out_rec: Vec<String> = Vec::with_capacity(headers.len());
    for (ri, rec_res) in rdr.records().enumerate() {
        let rec = rec_res?;
        src_rows += 1;
        if let Some(ref allow) = selected_indices {
            if !allow.contains(&ri) {
                continue;
            }
        }
        out_rec.clear();
        for (i, cp_opt) in col_policies.iter().enumerate() {
            let cell = rec.get(i).unwrap_or("");
            out_rec.push(mask_tabular_cell_cached(
                cell,
                cp_opt.as_ref(),
                masker,
                &mut memo,
                auto_scrub_json,
            ));
        }
        wtr.write_record(&out_rec)?;
        out_rows += 1;
    }
    wtr.flush()?;

    let fmt = if delimiter == b'\t' { "tsv" } else { "csv" };
    Ok(RunSummary {
        source: source.display().to_string(),
        target: target.display().to_string(),
        source_format: fmt.to_string(),
        target_format: fmt.to_string(),
        tables_processed: 1,
        source_rows: src_rows,
        output_rows: out_rows,
        columns_masked,
        foreign_key_violations: 0,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

pub fn run_jsonl(
    source: &Path,
    target: &Path,
    policy: &VeilPolicy,
    masker: &DeterministicMasker,
) -> anyhow::Result<RunSummary> {
    let start = Instant::now();
    let tbl_name = table_name_from_path(source);
    let tpol = policy.tables.get(&tbl_name);
    let auto_scrub_json = policy.global.auto_scrub_json.unwrap_or(true);

    let subset_params = policy.subset.as_ref().and_then(|sub| {
        if sub.root == tbl_name && (sub.limit.is_some() || sub.percent.is_some()) {
            Some((sub.limit, sub.percent, sub.seed))
        } else {
            None
        }
    });

    let selected_indices: Option<HashSet<usize>> = if let Some((lim, pct, seed)) = subset_params {
        let total = BufReader::new(File::open(source)?)
            .lines()
            .map_while(Result::ok)
            .filter(|l| !l.trim().is_empty())
            .count();
        let target_count = if let Some(l) = lim {
            l.min(total)
        } else if let Some(p) = pct {
            ((total as f64) * (p / 100.0)).ceil() as usize
        } else {
            total
        };
        Some(
            crate::graph::deterministic_sample_indices(total, target_count, seed)
                .into_iter()
                .collect(),
        )
    } else {
        None
    };

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let out_file = File::create(target)?;
    let mut w = BufWriter::new(out_file);

    let mut masked_fields: HashSet<String> = HashSet::new();
    let mut src_rows = 0usize;
    let mut out_rows = 0usize;

    let reader = BufReader::new(File::open(source)?);
    let mut non_empty_idx = 0usize;
    for line_res in reader.lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let ri = non_empty_idx;
        non_empty_idx += 1;
        src_rows += 1;
        if let Some(ref allow) = selected_indices {
            if !allow.contains(&ri) {
                continue;
            }
        }
        let mut val: Value = serde_json::from_str(&line)
            .with_context(|| format!("Invalid JSON line in '{}'", source.display()))?;
        if let Value::Object(ref mut map) = val {
            for (k, v) in map.iter_mut() {
                if let Some(cp) = tpol.and_then(|tp| tp.columns.get(k)) {
                    masked_fields.insert(k.clone());
                    mask_json_field(v, cp, masker, auto_scrub_json);
                } else if auto_scrub_json {
                    masker.auto_scrub_json_value(v);
                }
            }
        }
        writeln!(w, "{}", serde_json::to_string(&val)?)?;
        out_rows += 1;
    }
    w.flush()?;

    Ok(RunSummary {
        source: source.display().to_string(),
        target: target.display().to_string(),
        source_format: "jsonl".to_string(),
        target_format: "jsonl".to_string(),
        tables_processed: 1,
        source_rows: src_rows,
        output_rows: out_rows,
        columns_masked: masked_fields.len(),
        foreign_key_violations: 0,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Processes a directory of mixed datasets (CSV/TSV/JSONL/SQLite) with cross-file FK subsetting!
pub fn run_directory(
    source_dir: &Path,
    target_dir: &Path,
    policy: &VeilPolicy,
    masker: &DeterministicMasker,
) -> anyhow::Result<RunSummary> {
    let start = Instant::now();
    fs::create_dir_all(target_dir)?;

    let mut files: Vec<(String, PathBuf, DataFormat)> = Vec::new();
    for entry in WalkDir::new(source_dir)
        .max_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path().to_path_buf();
        if let Ok(fmt) = detect_format(&p) {
            files.push((table_name_from_path(&p), p, fmt));
        }
    }

    // If policy has cross-file relations and subsetting over CSV/JSONL files, load tabular rows into memory for relational closure
    let tabular_files: Vec<&(String, PathBuf, DataFormat)> = files
        .iter()
        .filter(|(_, _, f)| matches!(f, DataFormat::Csv | DataFormat::Tsv | DataFormat::Jsonl))
        .collect();

    let mut total_src = 0usize;
    let mut total_out = 0usize;
    let mut total_masked = 0usize;
    let mut tables_done = 0usize;
    let mut fk_violations = 0usize;

    if let (Some(sub), true, true) = (
        policy.subset.as_ref(),
        !policy.relations.is_empty(),
        !tabular_files.is_empty(),
    ) {
        // Relational cross-file closure across CSV/TSV/JSONL
        let mut datasets: BTreeMap<String, Vec<BTreeMap<String, String>>> = BTreeMap::new();
        let mut headers_map: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for (name, path, fmt) in &tabular_files {
            match fmt {
                DataFormat::Csv | DataFormat::Tsv => {
                    let delim = if *fmt == DataFormat::Tsv { b'\t' } else { b',' };
                    let mut rdr = csv::ReaderBuilder::new()
                        .delimiter(delim)
                        .flexible(true)
                        .from_path(path)?;
                    let hdrs: Vec<String> = rdr.headers()?.iter().map(|s| s.to_string()).collect();
                    let mut rows = Vec::new();
                    for rec in rdr.records() {
                        let rec = rec?;
                        let mut map = BTreeMap::new();
                        for (i, h) in hdrs.iter().enumerate() {
                            map.insert(h.clone(), rec.get(i).unwrap_or("").to_string());
                        }
                        rows.push(map);
                    }
                    headers_map.insert(name.clone(), hdrs);
                    datasets.insert(name.clone(), rows);
                }
                DataFormat::Jsonl => {
                    let f = File::open(path)?;
                    let mut rows = Vec::new();
                    for l in BufReader::new(f).lines() {
                        let l = l?;
                        let t = l.trim();
                        if t.is_empty() {
                            continue;
                        }
                        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(t) {
                            let mut map = BTreeMap::new();
                            for (k, v) in obj {
                                if let Some(s) = json_scalar_to_string(&v) {
                                    map.insert(k, s);
                                }
                            }
                            rows.push(map);
                        }
                    }
                    datasets.insert(name.clone(), rows);
                }
                _ => {}
            }
        }

        let mut selected: BTreeMap<String, HashSet<usize>> = BTreeMap::new();
        for name in datasets.keys() {
            selected.insert(name.clone(), HashSet::new());
        }
        if let Some(root_rows) = datasets.get(&sub.root) {
            let n = if let Some(l) = sub.limit {
                l.min(root_rows.len())
            } else if let Some(pct) = sub.percent {
                ((root_rows.len() as f64) * (pct / 100.0)).ceil() as usize
            } else {
                root_rows.len()
            };
            let set = selected.get_mut(&sub.root).unwrap();
            for i in crate::graph::deterministic_sample_indices(root_rows.len(), n, sub.seed) {
                set.insert(i);
            }
        }

        let edges: Vec<ForeignKeyEdge> = policy
            .relations
            .iter()
            .map(|r| ForeignKeyEdge {
                from_table: r.from_table.clone(),
                from_column: r.from_column.clone(),
                to_table: r.to_table.clone(),
                to_column: r.to_column.clone(),
            })
            .collect();

        if sub.include_downstream {
            loop {
                let mut added = false;
                for edge in &edges {
                    if !datasets.contains_key(&edge.from_table)
                        || !datasets.contains_key(&edge.to_table)
                    {
                        continue;
                    }
                    let pvals: HashSet<String> = selected[&edge.to_table]
                        .iter()
                        .filter_map(|&ri| {
                            datasets[&edge.to_table][ri]
                                .get(&edge.to_column)
                                .filter(|s| !s.is_empty())
                                .cloned()
                        })
                        .collect();
                    let set = selected.get_mut(&edge.from_table).unwrap();
                    for (ri, row) in datasets[&edge.from_table].iter().enumerate() {
                        if let Some(v) = row.get(&edge.from_column) {
                            if pvals.contains(v) && set.insert(ri) {
                                added = true;
                            }
                        }
                    }
                }
                if !added {
                    break;
                }
            }
        }

        if sub.include_upstream {
            loop {
                let mut added = false;
                for edge in &edges {
                    if !datasets.contains_key(&edge.from_table)
                        || !datasets.contains_key(&edge.to_table)
                    {
                        continue;
                    }
                    let fvals: HashSet<String> = selected[&edge.from_table]
                        .iter()
                        .filter_map(|&ri| {
                            datasets[&edge.from_table][ri]
                                .get(&edge.from_column)
                                .filter(|s| !s.is_empty())
                                .cloned()
                        })
                        .collect();
                    let set = selected.get_mut(&edge.to_table).unwrap();
                    for (ri, row) in datasets[&edge.to_table].iter().enumerate() {
                        if let Some(v) = row.get(&edge.to_column) {
                            if fvals.contains(v) && set.insert(ri) {
                                added = true;
                            }
                        }
                    }
                }
                if !added {
                    break;
                }
            }
        }

        // Check FK integrity on selected subset across configured relations
        for edge in &edges {
            if !datasets.contains_key(&edge.from_table) || !datasets.contains_key(&edge.to_table) {
                continue;
            }
            let parent_vals: HashSet<&str> = selected[&edge.to_table]
                .iter()
                .filter_map(|&ri| {
                    datasets[&edge.to_table][ri]
                        .get(&edge.to_column)
                        .map(|s| s.as_str())
                        .filter(|s| !s.is_empty())
                })
                .collect();
            for &ri in &selected[&edge.from_table] {
                if let Some(fk) = datasets[&edge.from_table][ri]
                    .get(&edge.from_column)
                    .map(|s| s.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if !parent_vals.contains(fk) {
                        fk_violations += 1;
                    }
                }
            }
        }

        // Write filtered & masked tabular files
        let auto_scrub_json = policy.global.auto_scrub_json.unwrap_or(true);
        for (name, path, fmt) in &tabular_files {
            let out_path = target_dir.join(path.file_name().unwrap());
            let allow = &selected[name];
            let tpol = policy.tables.get(name);
            tables_done += 1;

            match fmt {
                DataFormat::Csv | DataFormat::Tsv => {
                    let delim = if *fmt == DataFormat::Tsv { b'\t' } else { b',' };
                    let hdrs = &headers_map[name];
                    let rows = &datasets[name];
                    total_src += rows.len();
                    let mut wtr = csv::WriterBuilder::new()
                        .delimiter(delim)
                        .from_path(out_path)?;
                    wtr.write_record(hdrs)?;
                    for (ri, row) in rows.iter().enumerate() {
                        if !allow.contains(&ri) {
                            continue;
                        }
                        let mut out_rec = Vec::with_capacity(hdrs.len());
                        for h in hdrs {
                            let val = row.get(h).map(|s| s.as_str()).unwrap_or("");
                            out_rec.push(mask_tabular_cell(
                                val,
                                tpol.and_then(|tp| tp.columns.get(h)),
                                masker,
                                auto_scrub_json,
                            ));
                        }
                        wtr.write_record(&out_rec)?;
                        total_out += 1;
                    }
                    wtr.flush()?;
                    total_masked += tpol.map(|tp| tp.columns.len()).unwrap_or(0);
                }
                DataFormat::Jsonl => {
                    let f = File::open(path)?;
                    let mut w = BufWriter::new(File::create(out_path)?);
                    for (ri, line) in BufReader::new(f)
                        .lines()
                        .map_while(Result::ok)
                        .filter(|l| !l.trim().is_empty())
                        .enumerate()
                    {
                        total_src += 1;
                        if !allow.contains(&ri) {
                            continue;
                        }
                        let mut val: Value = serde_json::from_str(&line)?;
                        if let Value::Object(ref mut map) = val {
                            for (k, v) in map.iter_mut() {
                                if let Some(cp) = tpol.and_then(|tp| tp.columns.get(k)) {
                                    mask_json_field(v, cp, masker, auto_scrub_json);
                                } else if auto_scrub_json {
                                    masker.auto_scrub_json_value(v);
                                }
                            }
                        }
                        writeln!(w, "{}", serde_json::to_string(&val)?)?;
                        total_out += 1;
                    }
                    w.flush()?;
                    total_masked += tpol.map(|tp| tp.columns.len()).unwrap_or(0);
                }
                _ => {}
            }
        }
    } else {
        for (_, path, fmt) in &files {
            let out_path = target_dir.join(path.file_name().unwrap());
            let summary = match fmt {
                DataFormat::Csv => Some(run_csv(path, &out_path, b',', policy, masker)?),
                DataFormat::Tsv => Some(run_csv(path, &out_path, b'\t', policy, masker)?),
                DataFormat::Jsonl => Some(run_jsonl(path, &out_path, policy, masker)?),
                DataFormat::Sqlite => Some(crate::engines::sqlite::run_sqlite(
                    path, &out_path, policy, masker,
                )?),
                DataFormat::SqlDump => Some(crate::engines::sqldump::run_sqldump(
                    path, &out_path, policy, masker,
                )?),
                DataFormat::Directory => None,
            };
            if let Some(s) = summary {
                tables_done += s.tables_processed;
                total_src += s.source_rows;
                total_out += s.output_rows;
                total_masked += s.columns_masked;
                fk_violations += s.foreign_key_violations;
            }
        }
    }

    Ok(RunSummary {
        source: source_dir.display().to_string(),
        target: target_dir.display().to_string(),
        source_format: "directory".to_string(),
        target_format: "directory".to_string(),
        tables_processed: tables_done,
        source_rows: total_src,
        output_rows: total_out,
        columns_masked: total_masked,
        foreign_key_violations: fk_violations,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

fn mask_tabular_cell_cached(
    cell: &str,
    cp_opt: Option<&ColumnPolicy>,
    masker: &DeterministicMasker,
    memo: &mut MaskMemo,
    auto_scrub_json: bool,
) -> String {
    if cell.is_empty() {
        return String::new();
    }
    if let Some(cp) = cp_opt {
        return memo
            .mask_cached(masker, cell, cp, auto_scrub_json, false)
            .unwrap_or_default();
    }
    if auto_scrub_json && (cell.trim_start().starts_with('{') || cell.trim_start().starts_with('['))
    {
        if let Ok(mut jv) = serde_json::from_str::<Value>(cell.trim()) {
            masker.auto_scrub_json_value(&mut jv);
            return jv.to_string();
        }
    }
    cell.to_string()
}

fn mask_tabular_cell(
    cell: &str,
    cp_opt: Option<&ColumnPolicy>,
    masker: &DeterministicMasker,
    auto_scrub_json: bool,
) -> String {
    let mut dummy = MaskMemo::new();
    mask_tabular_cell_cached(cell, cp_opt, masker, &mut dummy, auto_scrub_json)
}

pub fn sample_tabular_preview(
    path: &Path,
    fmt: DataFormat,
    limit: usize,
) -> anyhow::Result<crate::engines::TablePreview> {
    match fmt {
        DataFormat::Csv | DataFormat::Tsv => {
            let delim = if fmt == DataFormat::Tsv { b'\t' } else { b',' };
            let mut rdr = csv::ReaderBuilder::new()
                .delimiter(delim)
                .flexible(true)
                .from_path(path)?;
            let headers: Vec<String> = rdr.headers()?.iter().map(|s| s.to_string()).collect();
            let mut out = Vec::new();
            for rec in rdr.records().take(limit) {
                let rec = rec?;
                let row: Vec<Option<String>> = (0..headers.len())
                    .map(|i| rec.get(i).map(|s| s.to_string()).filter(|s| !s.is_empty()))
                    .collect();
                out.push(row);
            }
            Ok((headers, out))
        }
        DataFormat::Jsonl => {
            let file = File::open(path)?;
            let mut key_set: BTreeSet<String> = BTreeSet::new();
            let mut objects: Vec<Map<String, Value>> = Vec::new();
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(t) {
                    for k in map.keys() {
                        key_set.insert(k.clone());
                    }
                    objects.push(map);
                    if objects.len() >= limit {
                        break;
                    }
                }
            }
            let headers: Vec<String> = key_set.into_iter().collect();
            let rows = objects
                .into_iter()
                .map(|m| {
                    headers
                        .iter()
                        .map(|h| m.get(h).and_then(json_scalar_to_string))
                        .collect()
                })
                .collect();
            Ok((headers, rows))
        }
        _ => anyhow::bail!("Unsupported tabular preview format"),
    }
}

fn mask_json_field(
    v: &mut Value,
    cp: &ColumnPolicy,
    masker: &DeterministicMasker,
    auto_scrub_json: bool,
) {
    if !cp.json_paths.is_empty() && (v.is_object() || v.is_array()) {
        masker.apply_json_paths(v, &cp.json_paths);
        return;
    }
    match v {
        Value::Null => {}
        Value::String(s) => {
            if let Some(ms) = masker.mask_value(s, cp, auto_scrub_json) {
                *s = ms;
            } else {
                *v = Value::Null;
            }
        }
        Value::Number(n) => {
            let raw = n.to_string();
            match masker.mask_value(&raw, cp, false) {
                None => *v = Value::Null,
                Some(ms) => {
                    if let Ok(i) = ms.parse::<i64>() {
                        *v = Value::Number(i.into());
                    } else if let Ok(f) = ms.parse::<f64>() {
                        if let Some(num) = serde_json::Number::from_f64(f) {
                            *v = Value::Number(num);
                        }
                    } else {
                        *v = Value::String(ms);
                    }
                }
            }
        }
        Value::Object(_) | Value::Array(_) => {
            if cp.strategy == MaskStrategy::Nullify {
                *v = Value::Null;
            } else if cp.strategy == MaskStrategy::Redact {
                *v = Value::String("[REDACTED]".to_string());
            } else if auto_scrub_json {
                masker.auto_scrub_json_value(v);
            }
        }
        Value::Bool(_) => {
            if cp.strategy == MaskStrategy::Nullify {
                *v = Value::Null;
            }
        }
    }
}

pub fn json_scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Object(_) | Value::Array(_) => Some(v.to_string()),
    }
}

pub fn table_name_from_path(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("dataset")
        .to_string()
}
