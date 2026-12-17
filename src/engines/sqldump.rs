use crate::config::{ColumnPolicy, MaskStrategy, SubsetPolicy, VeilPolicy};
use crate::engines::sqlite::count_sqlite_fk_violations;
use crate::engines::RunSummary;
use crate::graph::{ColumnInfo, ForeignKeyEdge, SchemaGraph, TableSchema};
use crate::masking::DeterministicMasker;
use crate::pii::{PiiScanner, ScanReport};
use anyhow::Context;
use regex::Regex;
use rusqlite::{params_from_iter, Connection};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone)]
pub enum SqlVal {
    Null,
    Raw(String),    // unquoted numeric/boolean literal
    Quoted(String), // unescaped string content
}

impl SqlVal {
    pub fn as_opt_string(&self) -> Option<String> {
        match self {
            SqlVal::Null => None,
            SqlVal::Raw(s) => Some(s.clone()),
            SqlVal::Quoted(s) => Some(s.clone()),
        }
    }

    pub fn to_sql_literal(&self) -> String {
        match self {
            SqlVal::Null => "NULL".to_string(),
            SqlVal::Raw(s) => s.clone(),
            SqlVal::Quoted(s) => format!("'{}'", s.replace('\'', "''")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedDump {
    pub create_statements: BTreeMap<String, String>,
    pub extra_statements: Vec<String>,
    pub graph: SchemaGraph,
    pub rows: BTreeMap<String, Vec<Vec<SqlVal>>>,
}

enum SqlItem {
    Statement(String),
    CopyBlock { header: String, data: String },
}

fn is_copy_from_stdin(stmt: &str) -> bool {
    let up = stmt.trim().to_ascii_uppercase();
    up.starts_with("COPY ") && up.ends_with("FROM STDIN")
}

/// Splits a SQL script into top-level statements and PostgreSQL `COPY ... FROM stdin` blocks
/// without allocating a full `Vec<char>` copy of the input.
pub fn split_sql_statements(sql: &str) -> Vec<String> {
    split_sql_items(sql)
        .into_iter()
        .map(|item| match item {
            SqlItem::Statement(s) => s,
            SqlItem::CopyBlock { header, .. } => header,
        })
        .collect()
}

fn split_sql_items(sql: &str) -> Vec<SqlItem> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut chars = sql.char_indices().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    while let Some((idx, c)) = chars.next() {
        let next = chars.peek().map(|&(_, nc)| nc);

        if in_line_comment {
            if c == '\n' {
                in_line_comment = false;
                cur.push(c);
            }
            continue;
        }
        if in_block_comment {
            if c == '*' && next == Some('/') {
                chars.next();
                in_block_comment = false;
            }
            continue;
        }

        if !in_single && !in_double {
            if c == '-' && next == Some('-') {
                chars.next();
                in_line_comment = true;
                continue;
            }
            if c == '/' && next == Some('*') {
                chars.next();
                in_block_comment = true;
                continue;
            }
            if c == '\'' {
                in_single = true;
                cur.push(c);
                continue;
            }
            if c == '"' {
                in_double = true;
                cur.push(c);
                continue;
            }
            if c == ';' {
                let trimmed = cur.trim().to_string();
                cur.clear();
                if !trimmed.is_empty() {
                    if is_copy_from_stdin(&trimmed) {
                        // Advance to end of current line, then capture lines until `\.`
                        while let Some(&(_, nc)) = chars.peek() {
                            chars.next();
                            if nc == '\n' {
                                break;
                            }
                        }
                        let data_start = chars.peek().map(|&(i, _)| i).unwrap_or(sql.len());
                        let rest = &sql[data_start..];
                        let mut consumed = 0usize;
                        let mut data = String::new();
                        for line in rest.split_inclusive('\n') {
                            consumed += line.len();
                            let line_no_eol = line.trim_end_matches(&['\r', '\n'][..]);
                            if line_no_eol == "\\." {
                                break;
                            }
                            data.push_str(line);
                        }
                        let resume_at = data_start + consumed;
                        while let Some(&(ci, _)) = chars.peek() {
                            if ci < resume_at {
                                chars.next();
                            } else {
                                break;
                            }
                        }
                        items.push(SqlItem::CopyBlock {
                            header: trimmed,
                            data,
                        });
                    } else {
                        items.push(SqlItem::Statement(trimmed));
                    }
                }
                let _ = idx;
                continue;
            }
            cur.push(c);
        } else if in_single {
            cur.push(c);
            if c == '\'' {
                if next == Some('\'') {
                    chars.next();
                    cur.push('\'');
                } else {
                    in_single = false;
                }
            } else if c == '\\' {
                if let Some((_, nc)) = chars.next() {
                    cur.push(nc);
                }
            }
        } else {
            cur.push(c);
            if c == '"' {
                if next == Some('"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_double = false;
                }
            }
        }
    }

    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        items.push(SqlItem::Statement(trimmed.to_string()));
    }
    items
}

fn clean_ident(s: &str) -> String {
    let t = s.trim();
    let t = t
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .or_else(|| t.strip_prefix('`').and_then(|x| x.strip_suffix('`')))
        .or_else(|| t.strip_prefix('[').and_then(|x| x.strip_suffix(']')))
        .unwrap_or(t);
    // Strip schema qualifier like public.users -> users
    if let Some((_, rhs)) = t.rsplit_once('.') {
        rhs.trim_matches('"').trim_matches('`').to_string()
    } else {
        t.to_string()
    }
}

fn extract_create_table_parts(stmt: &str) -> Option<(String, String)> {
    let create_hdr_re =
        Regex::new(r#"(?is)^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)\s*\("#).ok()?;
    let caps = create_hdr_re.captures(stmt)?;
    let full = caps.get(0)?;
    let tbl = clean_ident(&caps[1]);

    // Walk from the opening '(' to its matching ')' while respecting single/double quotes
    let open_idx = full.end() - 1;
    let bytes = stmt.as_bytes();
    let mut i = open_idx + 1;
    let mut depth = 1i32;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() && depth > 0 {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((tbl, stmt[open_idx + 1..i].to_string()));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

pub fn parse_sqldump(path: &Path) -> anyhow::Result<ParsedDump> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read SQL dump '{}'", path.display()))?;
    let items = split_sql_items(&raw);

    let insert_re = Regex::new(
        r#"(?is)^INSERT\s+(?:OR\s+\w+\s+)?INTO\s+([^\s(]+)\s*(?:\(([^)]+)\))?\s*VALUES\s*(.+)$"#,
    )?;
    let copy_re =
        Regex::new(r#"(?is)^COPY\s+(?:ONLY\s+)?([^\s(]+)\s*(?:\(([^)]+)\))?\s+FROM\s+stdin$"#)?;
    let fk_table_re = Regex::new(
        r#"(?is)FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+([^\s(]+)\s*(?:\(([^)]+)\))?"#,
    )?;
    let fk_inline_re = Regex::new(r#"(?is)REFERENCES\s+([^\s(]+)\s*(?:\(([^)]+)\))?"#)?;
    let alter_fk_re = Regex::new(
        r#"(?is)^ALTER\s+TABLE\s+(?:ONLY\s+)?([^\s]+)\s+ADD\s+(?:CONSTRAINT\s+\S+\s+)?FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+([^\s(]+)\s*\(([^)]+)\)"#,
    )?;

    let mut dump = ParsedDump {
        create_statements: BTreeMap::new(),
        extra_statements: Vec::new(),
        graph: SchemaGraph::default(),
        rows: BTreeMap::new(),
    };

    for item in items {
        let stmt = match item {
            SqlItem::CopyBlock { header, data } => {
                if let Some(caps) = copy_re.captures(&header) {
                    let tbl = clean_ident(&caps[1]);
                    let copy_cols: Option<Vec<String>> = caps.get(2).map(|m| {
                        split_top_level_commas(m.as_str())
                            .into_iter()
                            .map(|c| clean_ident(&c))
                            .collect()
                    });
                    let schema_cols: Vec<String> = dump
                        .graph
                        .tables
                        .get(&tbl)
                        .map(|s| s.columns.iter().map(|c| c.name.clone()).collect())
                        .unwrap_or_default();
                    let table_rows = dump.rows.entry(tbl.clone()).or_default();
                    for line in data.lines() {
                        let line = line.trim_end_matches('\r');
                        if line.is_empty() {
                            continue;
                        }
                        let tuple: Vec<SqlVal> =
                            line.split('\t').map(parse_pg_copy_field).collect();
                        if let (Some(ccols), false) = (&copy_cols, schema_cols.is_empty()) {
                            let mut aligned = vec![SqlVal::Null; schema_cols.len()];
                            for (idx, cc) in ccols.iter().enumerate() {
                                if let Some(pos) = schema_cols.iter().position(|sc| sc == cc) {
                                    if let Some(v) = tuple.get(idx) {
                                        aligned[pos] = v.clone();
                                    }
                                }
                            }
                            table_rows.push(aligned);
                        } else {
                            table_rows.push(tuple);
                        }
                    }
                }
                continue;
            }
            SqlItem::Statement(s) => s,
        };
        let upper = stmt.trim_start().to_ascii_uppercase();
        if upper.starts_with("BEGIN")
            || upper.starts_with("COMMIT")
            || upper.starts_with("PRAGMA")
            || upper.starts_with("SET ")
        {
            continue;
        }

        if let Some((tbl, body)) = extract_create_table_parts(&stmt) {
            let items = split_top_level_commas(&body);

            let mut columns = Vec::new();
            let mut primary_keys = Vec::new();
            let mut edges = Vec::new();

            for item in items {
                let it = item.trim();
                let it_up = it.to_ascii_uppercase();
                if it.is_empty() {
                    continue;
                }
                if it_up.starts_with("CONSTRAINT ")
                    || it_up.starts_with("PRIMARY KEY")
                    || it_up.starts_with("UNIQUE")
                    || it_up.starts_with("CHECK")
                    || it_up.starts_with("FOREIGN KEY")
                {
                    if let Some(fkc) = fk_table_re.captures(it) {
                        let from_col = clean_ident(fkc[1].split(',').next().unwrap_or(""));
                        let to_tbl = clean_ident(&fkc[2]);
                        let to_col = fkc
                            .get(3)
                            .map(|m| clean_ident(m.as_str().split(',').next().unwrap_or("")))
                            .unwrap_or_default();
                        edges.push(ForeignKeyEdge {
                            from_table: tbl.clone(),
                            from_column: from_col,
                            to_table: to_tbl,
                            to_column: to_col,
                        });
                    } else if it_up.starts_with("PRIMARY KEY") {
                        if let Some(start) = it.find('(') {
                            if let Some(end) = it.rfind(')') {
                                for pkc in it[start + 1..end].split(',') {
                                    primary_keys.push(clean_ident(pkc));
                                }
                            }
                        }
                    }
                    continue;
                }

                // Column definition
                let mut parts = it.split_whitespace();
                if let Some(raw_col) = parts.next() {
                    let col_name = clean_ident(raw_col);
                    let col_type = parts.next().unwrap_or("TEXT").to_string();
                    let is_pk = it_up.contains("PRIMARY KEY");
                    let not_null = it_up.contains("NOT NULL") || is_pk;
                    if is_pk {
                        primary_keys.push(col_name.clone());
                    }
                    if let Some(fkc) = fk_inline_re.captures(it) {
                        let to_tbl = clean_ident(&fkc[1]);
                        let to_col = fkc
                            .get(2)
                            .map(|m| clean_ident(m.as_str()))
                            .unwrap_or_default();
                        edges.push(ForeignKeyEdge {
                            from_table: tbl.clone(),
                            from_column: col_name.clone(),
                            to_table: to_tbl,
                            to_column: to_col,
                        });
                    }
                    columns.push(ColumnInfo {
                        name: col_name,
                        col_type,
                        not_null,
                        is_pk,
                    });
                }
            }

            // Mark PK flags for table-level PRIMARY KEY(...)
            for c in &mut columns {
                if primary_keys.contains(&c.name) {
                    c.is_pk = true;
                }
            }

            dump.create_statements.insert(tbl.clone(), stmt.clone());
            dump.graph.tables.insert(
                tbl.clone(),
                TableSchema {
                    name: tbl.clone(),
                    columns,
                    primary_keys,
                    row_count: 0,
                },
            );
            dump.rows.entry(tbl).or_default();
            dump.graph.edges.extend(edges);
        } else if let Some(caps) = alter_fk_re.captures(&stmt) {
            let tbl = clean_ident(&caps[1]);
            let from_col = clean_ident(&caps[2]);
            let to_tbl = clean_ident(&caps[3]);
            let to_col = clean_ident(&caps[4]);
            dump.graph.edges.push(ForeignKeyEdge {
                from_table: tbl,
                from_column: from_col,
                to_table: to_tbl,
                to_column: to_col,
            });
            dump.extra_statements.push(stmt);
        } else if let Some(caps) = insert_re.captures(&stmt) {
            let tbl = clean_ident(&caps[1]);
            let insert_cols: Option<Vec<String>> = caps.get(2).map(|m| {
                split_top_level_commas(m.as_str())
                    .into_iter()
                    .map(|c| clean_ident(&c))
                    .collect()
            });
            let values_part = &caps[3];
            let tuples = parse_values_tuples(values_part)?;

            let schema_cols: Vec<String> = dump
                .graph
                .tables
                .get(&tbl)
                .map(|s| s.columns.iter().map(|c| c.name.clone()).collect())
                .unwrap_or_default();

            let table_rows = dump.rows.entry(tbl.clone()).or_default();
            for tuple in tuples {
                if let (Some(icols), false) = (&insert_cols, schema_cols.is_empty()) {
                    // Align tuple to full table column order
                    let mut aligned = vec![SqlVal::Null; schema_cols.len()];
                    for (idx, ic) in icols.iter().enumerate() {
                        if let Some(pos) = schema_cols.iter().position(|sc| sc == ic) {
                            if let Some(v) = tuple.get(idx) {
                                aligned[pos] = v.clone();
                            }
                        }
                    }
                    table_rows.push(aligned);
                } else {
                    table_rows.push(tuple);
                }
            }
        } else {
            dump.extra_statements.push(stmt);
        }
    }

    // Resolve omitted FK parent column names & row counts
    let pk_lookup: BTreeMap<String, String> = dump
        .graph
        .tables
        .iter()
        .filter_map(|(k, v)| v.primary_keys.first().map(|pk| (k.clone(), pk.clone())))
        .collect();
    for edge in &mut dump.graph.edges {
        if edge.to_column.is_empty() {
            if let Some(pk) = pk_lookup.get(&edge.to_table) {
                edge.to_column = pk.clone();
            }
        }
    }
    for (tbl, schema) in &mut dump.graph.tables {
        schema.row_count = dump.rows.get(tbl).map(|r| r.len()).unwrap_or(0);
    }

    Ok(dump)
}

pub fn scan_sqldump(
    path: &Path,
    sample_rows: usize,
    scanner: &PiiScanner,
) -> anyhow::Result<(ScanReport, SchemaGraph)> {
    let dump = parse_sqldump(path)?;
    let mut findings = Vec::new();
    let mut total_sampled = 0usize;

    for (tbl, schema) in &dump.graph.tables {
        let rows = dump.rows.get(tbl).map(|v| v.as_slice()).unwrap_or(&[]);
        let take_n = rows.len().min(sample_rows.max(1));
        total_sampled += take_n;
        for (col_idx, col) in schema.columns.iter().enumerate() {
            let col_vals: Vec<Option<String>> = rows[..take_n]
                .iter()
                .map(|r| r.get(col_idx).and_then(|v| v.as_opt_string()))
                .collect();
            findings.extend(scanner.scan_column(tbl, &col.name, &col_vals));
        }
    }

    let json_paths_detected = findings.iter().filter(|f| f.json_path.is_some()).count();
    Ok((
        ScanReport {
            source: path.display().to_string(),
            format: "sql_dump".to_string(),
            tables_scanned: dump.graph.tables.len(),
            total_rows_sampled: total_sampled,
            findings,
            json_paths_detected,
        },
        dump.graph,
    ))
}

fn compute_dump_subset(
    dump: &ParsedDump,
    subset: &SubsetPolicy,
) -> anyhow::Result<BTreeMap<String, HashSet<usize>>> {
    let mut selected: BTreeMap<String, HashSet<usize>> = BTreeMap::new();
    for tbl in dump.graph.tables.keys() {
        selected.insert(tbl.clone(), HashSet::new());
    }

    let root_rows = dump
        .rows
        .get(&subset.root)
        .with_context(|| format!("Subset root table '{}' not found in SQL dump", subset.root))?;

    let target_count = if let Some(lim) = subset.limit {
        lim.min(root_rows.len())
    } else if let Some(pct) = subset.percent {
        ((root_rows.len() as f64) * (pct / 100.0)).ceil() as usize
    } else {
        root_rows.len()
    };

    let root_set = selected.get_mut(&subset.root).unwrap();
    for idx in
        crate::graph::deterministic_sample_indices(root_rows.len(), target_count, subset.seed)
    {
        root_set.insert(idx);
    }

    // Build column index lookup
    let col_idx_map: BTreeMap<String, BTreeMap<String, usize>> = dump
        .graph
        .tables
        .iter()
        .map(|(t, s)| {
            let m = s
                .columns
                .iter()
                .enumerate()
                .map(|(i, c)| (c.name.clone(), i))
                .collect();
            (t.clone(), m)
        })
        .collect();

    if subset.include_downstream {
        loop {
            let mut added = false;
            for edge in &dump.graph.edges {
                let Some(from_col_idx) = col_idx_map
                    .get(&edge.from_table)
                    .and_then(|m| m.get(&edge.from_column))
                    .copied()
                else {
                    continue;
                };
                let Some(to_col_idx) = col_idx_map
                    .get(&edge.to_table)
                    .and_then(|m| m.get(&edge.to_column))
                    .copied()
                else {
                    continue;
                };
                let parent_vals: HashSet<String> = selected[&edge.to_table]
                    .iter()
                    .filter_map(|&ri| dump.rows[&edge.to_table][ri][to_col_idx].as_opt_string())
                    .collect();
                if !parent_vals.is_empty() {
                    let child_rows = &dump.rows[&edge.from_table];
                    let target = selected.get_mut(&edge.from_table).unwrap();
                    for (ri, row) in child_rows.iter().enumerate() {
                        if let Some(v) = row.get(from_col_idx).and_then(|x| x.as_opt_string()) {
                            if parent_vals.contains(&v) && target.insert(ri) {
                                added = true;
                            }
                        }
                    }
                }
            }
            if !added {
                break;
            }
        }
    }

    if subset.include_upstream {
        loop {
            let mut added = false;
            for edge in &dump.graph.edges {
                let Some(from_col_idx) = col_idx_map
                    .get(&edge.from_table)
                    .and_then(|m| m.get(&edge.from_column))
                    .copied()
                else {
                    continue;
                };
                let Some(to_col_idx) = col_idx_map
                    .get(&edge.to_table)
                    .and_then(|m| m.get(&edge.to_column))
                    .copied()
                else {
                    continue;
                };
                let fk_vals: HashSet<String> = selected[&edge.from_table]
                    .iter()
                    .filter_map(|&ri| dump.rows[&edge.from_table][ri][from_col_idx].as_opt_string())
                    .collect();
                if !fk_vals.is_empty() {
                    let parent_rows = &dump.rows[&edge.to_table];
                    let target = selected.get_mut(&edge.to_table).unwrap();
                    for (ri, row) in parent_rows.iter().enumerate() {
                        if let Some(v) = row.get(to_col_idx).and_then(|x| x.as_opt_string()) {
                            if fk_vals.contains(&v) && target.insert(ri) {
                                added = true;
                            }
                        }
                    }
                }
            }
            if !added {
                break;
            }
        }
    }

    // Preserve standalone tables
    for (tbl, rows) in &dump.rows {
        if tbl == &subset.root {
            continue;
        }
        let has_edge = dump
            .graph
            .edges
            .iter()
            .any(|e| &e.from_table == tbl || &e.to_table == tbl);
        if !has_edge {
            let set = selected.get_mut(tbl).unwrap();
            for i in 0..rows.len() {
                set.insert(i);
            }
        }
    }

    Ok(selected)
}

fn transform_sql_val(
    val: &SqlVal,
    policy: Option<&ColumnPolicy>,
    masker: &DeterministicMasker,
    auto_scrub_json: bool,
) -> SqlVal {
    let Some(raw) = val.as_opt_string() else {
        return SqlVal::Null;
    };
    if let Some(pol) = policy {
        return match masker.mask_value(&raw, pol, auto_scrub_json) {
            None => SqlVal::Null,
            Some(ms) => match val {
                SqlVal::Raw(_) if ms.parse::<f64>().is_ok() => SqlVal::Raw(ms),
                _ => SqlVal::Quoted(ms),
            },
        };
    }
    if auto_scrub_json {
        let t = raw.trim();
        if (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']')) {
            if let Ok(mut jv) = serde_json::from_str::<serde_json::Value>(t) {
                masker.auto_scrub_json_value(&mut jv);
                return SqlVal::Quoted(jv.to_string());
            }
        }
    }
    val.clone()
}

pub fn run_sqldump(
    source: &Path,
    target: &Path,
    policy: &VeilPolicy,
    masker: &DeterministicMasker,
) -> anyhow::Result<RunSummary> {
    let start = Instant::now();
    let dump = parse_sqldump(source)?;
    let subset_map = if let Some(sub) = &policy.subset {
        Some(compute_dump_subset(&dump, sub)?)
    } else {
        None
    };

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file = File::create(target)?;
    let mut w = BufWriter::new(file);

    writeln!(w, "-- Sanitized SQL dump generated by VeilSeed")?;
    writeln!(w, "BEGIN TRANSACTION;")?;

    let topo = dump.graph.topological_order();
    for tbl in &topo {
        if let Some(ddl) = dump.create_statements.get(tbl) {
            writeln!(w, "{};", ddl.trim_end_matches(';'))?;
        }
    }

    let auto_scrub_json = policy.global.auto_scrub_json.unwrap_or(true);
    let mut total_src_rows = 0usize;
    let mut total_out_rows = 0usize;
    let mut columns_masked = 0usize;

    let mut filtered_rows: BTreeMap<String, Vec<Vec<SqlVal>>> = BTreeMap::new();

    for tbl in &topo {
        let schema = &dump.graph.tables[tbl];
        let rows = dump.rows.get(tbl).map(|v| v.as_slice()).unwrap_or(&[]);
        total_src_rows += rows.len();

        let tpol = policy.tables.get(tbl);
        let col_policies: Vec<Option<ColumnPolicy>> = schema
            .columns
            .iter()
            .map(|c| tpol.and_then(|tp| tp.columns.get(&c.name).cloned()))
            .collect();
        columns_masked += col_policies
            .iter()
            .filter(|cp| {
                cp.as_ref()
                    .is_some_and(|p| p.strategy != MaskStrategy::Keep || !p.json_paths.is_empty())
            })
            .count();

        let cols_sql = schema
            .columns
            .iter()
            .map(|c| format!("\"{}\"", c.name))
            .collect::<Vec<_>>()
            .join(", ");

        let allow = subset_map.as_ref().and_then(|m| m.get(tbl));
        let mut out_tbl_rows = Vec::new();
        let mut batch_tuples: Vec<String> = Vec::with_capacity(200);
        for (ri, row) in rows.iter().enumerate() {
            if let Some(a) = allow {
                if !a.contains(&ri) {
                    continue;
                }
            }
            let masked_vals: Vec<SqlVal> = row
                .iter()
                .enumerate()
                .map(|(ci, v)| {
                    let cp = col_policies.get(ci).and_then(|x| x.as_ref());
                    transform_sql_val(v, cp, masker, auto_scrub_json)
                })
                .collect();
            let vals_sql: Vec<String> = masked_vals.iter().map(|v| v.to_sql_literal()).collect();
            out_tbl_rows.push(masked_vals);
            batch_tuples.push(format!("({})", vals_sql.join(", ")));
            total_out_rows += 1;

            if batch_tuples.len() >= 200 {
                writeln!(
                    w,
                    "INSERT INTO \"{tbl}\" ({cols_sql}) VALUES {};",
                    batch_tuples.join(", ")
                )?;
                batch_tuples.clear();
            }
        }
        if !batch_tuples.is_empty() {
            writeln!(
                w,
                "INSERT INTO \"{tbl}\" ({cols_sql}) VALUES {};",
                batch_tuples.join(", ")
            )?;
        }
        filtered_rows.insert(tbl.clone(), out_tbl_rows);
    }

    for extra in &dump.extra_statements {
        writeln!(w, "{};", extra.trim_end_matches(';'))?;
    }
    writeln!(w, "COMMIT;")?;
    w.flush()?;

    let fk_violations = count_dump_fk_violations(&dump.graph, &filtered_rows);

    Ok(RunSummary {
        source: source.display().to_string(),
        target: target.display().to_string(),
        source_format: "sql_dump".to_string(),
        target_format: "sql_dump".to_string(),
        tables_processed: topo.len(),
        source_rows: total_src_rows,
        output_rows: total_out_rows,
        columns_masked,
        foreign_key_violations: fk_violations,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

pub fn count_dump_fk_violations(
    graph: &SchemaGraph,
    rows_map: &BTreeMap<String, Vec<Vec<SqlVal>>>,
) -> usize {
    let mut violations = 0usize;
    for edge in &graph.edges {
        let Some(from_schema) = graph.tables.get(&edge.from_table) else {
            continue;
        };
        let Some(to_schema) = graph.tables.get(&edge.to_table) else {
            continue;
        };
        let Some(from_idx) = from_schema
            .columns
            .iter()
            .position(|c| c.name == edge.from_column)
        else {
            continue;
        };
        let Some(to_idx) = to_schema
            .columns
            .iter()
            .position(|c| c.name == edge.to_column)
        else {
            continue;
        };
        let parent_keys: HashSet<String> = rows_map
            .get(&edge.to_table)
            .into_iter()
            .flatten()
            .filter_map(|r| r.get(to_idx).and_then(|v| v.as_opt_string()))
            .collect();
        if let Some(child_rows) = rows_map.get(&edge.from_table) {
            for r in child_rows {
                if let Some(fk) = r.get(from_idx).and_then(|v| v.as_opt_string()) {
                    if !parent_keys.contains(&fk) {
                        violations += 1;
                    }
                }
            }
        }
    }
    violations
}

pub fn sample_sqldump_preview(
    path: &Path,
    table: &str,
    limit: usize,
) -> anyhow::Result<crate::engines::TablePreview> {
    let dump = parse_sqldump(path)?;
    let schema = dump
        .graph
        .tables
        .get(table)
        .with_context(|| format!("Table '{table}' not found in SQL dump"))?;
    let cols: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
    let rows = dump
        .rows
        .get(table)
        .map(|r| {
            r.iter()
                .take(limit)
                .map(|row| row.iter().map(|v| v.as_opt_string()).collect())
                .collect()
        })
        .unwrap_or_default();
    Ok((cols, rows))
}

pub fn sqldump_to_sqlite(
    source: &Path,
    target: &Path,
    policy: &VeilPolicy,
    masker: &DeterministicMasker,
) -> anyhow::Result<RunSummary> {
    let start = Instant::now();
    let dump = parse_sqldump(source)?;
    let subset_map = if let Some(sub) = &policy.subset {
        Some(compute_dump_subset(&dump, sub)?)
    } else {
        None
    };

    if target.exists() {
        fs::remove_file(target)?;
    }
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut conn = Connection::open(target)?;
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;

    let topo = dump.graph.topological_order();
    for tbl in &topo {
        if let Some(ddl) = dump.create_statements.get(tbl) {
            conn.execute_batch(ddl)?;
        }
    }

    let auto_scrub_json = policy.global.auto_scrub_json.unwrap_or(true);
    let mut total_src_rows = 0usize;
    let mut total_out_rows = 0usize;
    let mut columns_masked = 0usize;

    for tbl in &topo {
        let schema = &dump.graph.tables[tbl];
        let rows = dump.rows.get(tbl).map(|v| v.as_slice()).unwrap_or(&[]);
        total_src_rows += rows.len();
        if schema.columns.is_empty() {
            continue;
        }
        let tpol = policy.tables.get(tbl);
        let col_policies: Vec<Option<ColumnPolicy>> = schema
            .columns
            .iter()
            .map(|c| tpol.and_then(|tp| tp.columns.get(&c.name).cloned()))
            .collect();
        columns_masked += col_policies
            .iter()
            .filter(|cp| {
                cp.as_ref()
                    .is_some_and(|p| p.strategy != MaskStrategy::Keep || !p.json_paths.is_empty())
            })
            .count();

        let cols_sql = schema
            .columns
            .iter()
            .map(|c| format!("\"{}\"", c.name))
            .collect::<Vec<_>>()
            .join(", ");
        let placeholders = vec!["?"; schema.columns.len()].join(", ");
        let insert_sql = format!("INSERT INTO \"{tbl}\" ({cols_sql}) VALUES ({placeholders})");

        let allow = subset_map.as_ref().and_then(|m| m.get(tbl));
        let tx = conn.transaction()?;
        for (ri, row) in rows.iter().enumerate() {
            if let Some(a) = allow {
                if !a.contains(&ri) {
                    continue;
                }
            }
            let params: Vec<rusqlite::types::Value> = row
                .iter()
                .enumerate()
                .map(|(ci, v)| {
                    let cp = col_policies.get(ci).and_then(|x| x.as_ref());
                    match transform_sql_val(v, cp, masker, auto_scrub_json) {
                        SqlVal::Null => rusqlite::types::Value::Null,
                        SqlVal::Raw(r) => {
                            if let Ok(i) = r.parse::<i64>() {
                                rusqlite::types::Value::Integer(i)
                            } else if let Ok(f) = r.parse::<f64>() {
                                rusqlite::types::Value::Real(f)
                            } else {
                                rusqlite::types::Value::Text(r)
                            }
                        }
                        SqlVal::Quoted(s) => rusqlite::types::Value::Text(s),
                    }
                })
                .collect();
            let mut stmt = tx.prepare_cached(&insert_sql)?;
            stmt.execute(params_from_iter(params.iter()))?;
            total_out_rows += 1;
        }
        tx.commit()?;
    }

    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    let fk_violations = count_sqlite_fk_violations(&conn)?;

    Ok(RunSummary {
        source: source.display().to_string(),
        target: target.display().to_string(),
        source_format: "sql_dump".to_string(),
        target_format: "sqlite".to_string(),
        tables_processed: topo.len(),
        source_rows: total_src_rows,
        output_rows: total_out_rows,
        columns_masked,
        foreign_key_violations: fk_violations,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

fn split_top_level_commas(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if in_single {
            cur.push(c);
            if c == '\'' {
                if next == Some('\'') {
                    cur.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            cur.push(c);
            if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                cur.push(c);
            }
            '"' => {
                in_double = true;
                cur.push(c);
            }
            '(' => {
                depth += 1;
                cur.push(c);
            }
            ')' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                parts.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
        i += 1;
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

fn parse_values_tuples(values_str: &str) -> anyhow::Result<Vec<Vec<SqlVal>>> {
    let mut tuples = Vec::new();
    let chars: Vec<char> = values_str.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '(' {
            i += 1;
            let mut tuple_raw = String::new();
            let mut depth = 1i32;
            let mut in_single = false;
            while i < chars.len() && depth > 0 {
                let c = chars[i];
                let next = chars.get(i + 1).copied();
                if in_single {
                    tuple_raw.push(c);
                    if c == '\'' {
                        if next == Some('\'') {
                            tuple_raw.push('\'');
                            i += 2;
                            continue;
                        }
                        in_single = false;
                    } else if c == '\\' {
                        if let Some(nc) = next {
                            tuple_raw.push(nc);
                            i += 2;
                            continue;
                        }
                    }
                    i += 1;
                    continue;
                }
                match c {
                    '\'' => {
                        in_single = true;
                        tuple_raw.push(c);
                    }
                    '(' => {
                        depth += 1;
                        tuple_raw.push(c);
                    }
                    ')' => {
                        depth -= 1;
                        if depth > 0 {
                            tuple_raw.push(c);
                        }
                    }
                    _ => tuple_raw.push(c),
                }
                i += 1;
            }
            let fields = split_top_level_commas(&tuple_raw);
            let vals = fields.into_iter().map(|f| parse_sql_literal(&f)).collect();
            tuples.push(vals);
        } else {
            i += 1;
        }
    }

    Ok(tuples)
}

fn parse_pg_copy_field(raw: &str) -> SqlVal {
    if raw == "\\N" {
        return SqlVal::Null;
    }
    let mut unescaped = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => unescaped.push('\t'),
                Some('n') => unescaped.push('\n'),
                Some('r') => unescaped.push('\r'),
                Some('b') => unescaped.push('\x08'),
                Some('f') => unescaped.push('\x0c'),
                Some('\\') => unescaped.push('\\'),
                Some(other) => unescaped.push(other),
                None => unescaped.push('\\'),
            }
        } else {
            unescaped.push(c);
        }
    }
    let is_leading_zero_code =
        unescaped.len() > 1 && unescaped.starts_with('0') && !unescaped.starts_with("0.");
    if !unescaped.is_empty()
        && !is_leading_zero_code
        && (unescaped.parse::<i64>().is_ok()
            || unescaped.parse::<f64>().is_ok_and(|f| f.is_finite())
            || unescaped.eq_ignore_ascii_case("true")
            || unescaped.eq_ignore_ascii_case("false"))
    {
        SqlVal::Raw(unescaped)
    } else {
        SqlVal::Quoted(unescaped)
    }
}

fn parse_sql_literal(raw: &str) -> SqlVal {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("NULL") {
        return SqlVal::Null;
    }
    if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        let inner = &t[1..t.len() - 1];
        let unescaped = inner.replace("''", "'").replace("\\'", "'");
        return SqlVal::Quoted(unescaped);
    }
    SqlVal::Raw(t.to_string())
}
