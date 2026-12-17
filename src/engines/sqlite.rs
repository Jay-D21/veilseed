use crate::config::{ColumnPolicy, MaskStrategy, SubsetPolicy, VeilPolicy};
use crate::engines::RunSummary;
use crate::graph::{ColumnInfo, ForeignKeyEdge, SchemaGraph, TableSchema};
use crate::masking::{DeterministicMasker, MaskMemo};
use crate::pii::{PiiScanner, ScanReport};
use anyhow::Context;
use rusqlite::types::ValueRef;
use rusqlite::{params_from_iter, Connection, OpenFlags};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

pub fn open_readonly(path: &Path) -> anyhow::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("Failed to open SQLite database '{}'", path.display()))?;
    Ok(conn)
}

pub fn introspect_schema(conn: &Connection) -> anyhow::Result<SchemaGraph> {
    let mut table_names = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        for r in rows {
            table_names.push(r?);
        }
    }

    let mut graph = SchemaGraph::default();
    for tbl in &table_names {
        let mut columns = Vec::new();
        let mut primary_keys = Vec::new();

        {
            let sql = format!("PRAGMA table_info(\"{}\")", escape_ident(tbl));
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map([], |row| {
                let name: String = row.get(1)?;
                let col_type: String = row.get(2)?;
                let not_null: i64 = row.get(3)?;
                let pk: i64 = row.get(5)?;
                Ok(ColumnInfo {
                    name,
                    col_type,
                    not_null: not_null != 0,
                    is_pk: pk != 0,
                })
            })?;
            for c in rows {
                let col = c?;
                if col.is_pk {
                    primary_keys.push(col.name.clone());
                }
                columns.push(col);
            }
        }

        let count_sql = format!("SELECT COUNT(*) FROM \"{}\"", escape_ident(tbl));
        let row_count: usize = conn.query_row(&count_sql, [], |r| r.get::<_, i64>(0))? as usize;

        graph.tables.insert(
            tbl.clone(),
            TableSchema {
                name: tbl.clone(),
                columns,
                primary_keys,
                row_count,
            },
        );

        let fk_sql = format!("PRAGMA foreign_key_list(\"{}\")", escape_ident(tbl));
        let mut fk_stmt = conn.prepare(&fk_sql)?;
        let fks = fk_stmt.query_map([], |row| {
            let to_table: String = row.get(2)?;
            let from_column: String = row.get(3)?;
            let to_column: String = row.get(4)?;
            Ok(ForeignKeyEdge {
                from_table: tbl.clone(),
                from_column,
                to_table,
                to_column,
            })
        })?;
        for fk in fks {
            let mut edge = fk?;
            // SQLite allows omitting referenced column if it's the parent's PK
            if edge.to_column.is_empty() {
                if let Some(parent) = graph.tables.get(&edge.to_table) {
                    if let Some(pk) = parent.primary_keys.first() {
                        edge.to_column = pk.clone();
                    }
                }
            }
            graph.edges.push(edge);
        }
    }

    Ok(graph)
}

pub fn scan_sqlite(
    path: &Path,
    sample_rows: usize,
    scanner: &PiiScanner,
) -> anyhow::Result<(ScanReport, SchemaGraph)> {
    let conn = open_readonly(path)?;
    let graph = introspect_schema(&conn)?;

    let mut findings = Vec::new();
    let mut total_sampled = 0usize;

    for (tbl, schema) in &graph.tables {
        let limit = sample_rows.max(1);
        let col_names: Vec<&str> = schema.columns.iter().map(|c| c.name.as_str()).collect();
        if col_names.is_empty() {
            continue;
        }
        let select_cols = col_names
            .iter()
            .map(|c| format!("\"{}\"", escape_ident(c)))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {select_cols} FROM \"{}\" LIMIT {limit}",
            escape_ident(tbl)
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut col_samples: Vec<Vec<Option<String>>> = vec![Vec::new(); col_names.len()];

        let mut rows = stmt.query([])?;
        let mut tbl_sampled = 0usize;
        while let Some(row) = rows.next()? {
            tbl_sampled += 1;
            for (idx, col_vec) in col_samples.iter_mut().enumerate() {
                let val_ref = row.get_ref(idx)?;
                col_vec.push(value_ref_to_string(val_ref));
            }
        }
        total_sampled += tbl_sampled;

        for (idx, col) in schema.columns.iter().enumerate() {
            let col_findings = scanner.scan_column(tbl, &col.name, &col_samples[idx]);
            findings.extend(col_findings);
        }
    }

    let json_paths_detected = findings.iter().filter(|f| f.json_path.is_some()).count();

    let report = ScanReport {
        source: path.display().to_string(),
        format: "sqlite".to_string(),
        tables_scanned: graph.tables.len(),
        total_rows_sampled: total_sampled,
        findings,
        json_paths_detected,
    };
    Ok((report, graph))
}

/// Computes exact rowid sets for every table using bidirectional fixed-point FK closure.
pub fn compute_subset_rowids(
    conn: &Connection,
    graph: &SchemaGraph,
    subset: &SubsetPolicy,
) -> anyhow::Result<BTreeMap<String, HashSet<i64>>> {
    let mut selected: BTreeMap<String, HashSet<i64>> = BTreeMap::new();
    for tbl in graph.tables.keys() {
        selected.insert(tbl.clone(), HashSet::new());
    }

    let root_schema = graph
        .tables
        .get(&subset.root)
        .with_context(|| format!("Subset root table '{}' not found in database", subset.root))?;

    // 1. Seed root rowids
    let mut all_root_ids = Vec::new();
    {
        let sql = if let Some(where_cl) = &subset.where_clause {
            format!(
                "SELECT rowid FROM \"{}\" WHERE ({where_cl}) ORDER BY rowid",
                escape_ident(&subset.root)
            )
        } else {
            format!(
                "SELECT rowid FROM \"{}\" ORDER BY rowid",
                escape_ident(&subset.root)
            )
        };
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
        for r in rows {
            all_root_ids.push(r?);
        }
    }

    let target_count = if let Some(lim) = subset.limit {
        lim.min(all_root_ids.len())
    } else if let Some(pct) = subset.percent {
        ((root_schema.row_count as f64) * (pct / 100.0)).ceil() as usize
    } else {
        all_root_ids.len()
    };

    let seed_ids = deterministic_sample_i64(&all_root_ids, target_count, subset.seed);
    let mut frontier: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    {
        let root_set = selected.get_mut(&subset.root).unwrap();
        let mut root_frontier = Vec::with_capacity(seed_ids.len());
        for rid in seed_ids {
            if root_set.insert(rid) {
                root_frontier.push(rid);
            }
        }
        if !root_frontier.is_empty() {
            frontier.insert(subset.root.clone(), root_frontier);
        }
    }

    // 2. Two-phase directed frontier closure (Phase A: Downstream descendants, Phase B: Upstream ancestors/lookups).
    //    Running Downstream first then Upstream prevents fanout explosion (e.g. users -> org -> ALL users).
    if subset.include_downstream {
        let mut down_frontier = frontier.clone();
        while !down_frontier.is_empty() {
            let mut next_frontier: BTreeMap<String, Vec<i64>> = BTreeMap::new();
            for edge in &graph.edges {
                if !graph.tables.contains_key(&edge.from_table)
                    || !graph.tables.contains_key(&edge.to_table)
                {
                    continue;
                }
                if let Some(parent_rowids) = down_frontier.get(&edge.to_table) {
                    if !parent_rowids.is_empty() {
                        let parent_vals = fetch_column_values_by_rowids(
                            conn,
                            &edge.to_table,
                            &edge.to_column,
                            parent_rowids,
                        )?;
                        if !parent_vals.is_empty() {
                            let child_rowids = fetch_rowids_matching_values(
                                conn,
                                &edge.from_table,
                                &edge.from_column,
                                &parent_vals,
                            )?;
                            let target_set = selected.get_mut(&edge.from_table).unwrap();
                            let nf = next_frontier.entry(edge.from_table.clone()).or_default();
                            for rid in child_rowids {
                                if target_set.insert(rid) {
                                    nf.push(rid);
                                }
                            }
                        }
                    }
                }
            }
            down_frontier = next_frontier;
        }
    }

    if subset.include_upstream {
        let mut up_frontier: BTreeMap<String, Vec<i64>> = selected
            .iter()
            .filter(|(_, set)| !set.is_empty())
            .map(|(k, set)| (k.clone(), set.iter().copied().collect()))
            .collect();
        while !up_frontier.is_empty() {
            let mut next_frontier: BTreeMap<String, Vec<i64>> = BTreeMap::new();
            for edge in &graph.edges {
                if !graph.tables.contains_key(&edge.from_table)
                    || !graph.tables.contains_key(&edge.to_table)
                {
                    continue;
                }
                if let Some(child_rowids) = up_frontier.get(&edge.from_table) {
                    if !child_rowids.is_empty() {
                        let fk_vals = fetch_column_values_by_rowids(
                            conn,
                            &edge.from_table,
                            &edge.from_column,
                            child_rowids,
                        )?;
                        if !fk_vals.is_empty() {
                            let parent_rowids = fetch_rowids_matching_values(
                                conn,
                                &edge.to_table,
                                &edge.to_column,
                                &fk_vals,
                            )?;
                            let target_set = selected.get_mut(&edge.to_table).unwrap();
                            let nf = next_frontier.entry(edge.to_table.clone()).or_default();
                            for rid in parent_rowids {
                                if target_set.insert(rid) {
                                    nf.push(rid);
                                }
                            }
                        }
                    }
                }
            }
            up_frontier = next_frontier;
        }
    }

    // Also keep any completely disconnected small lookup tables if they have no FKs at all?
    // Actually if a table has no incoming or outgoing FKs, keep all its rows if no subset limit targets it,
    // OR only keep rows when connected. Wait: keeping standalone lookup/config tables intact is super helpful,
    // unless the user explicitly rooted on that table. Let's preserve standalone tables (0 edges) completely!
    for tbl in graph.tables.keys() {
        if tbl == &subset.root {
            continue;
        }
        let has_edge = graph
            .edges
            .iter()
            .any(|e| &e.from_table == tbl || &e.to_table == tbl);
        if !has_edge {
            let sql = format!("SELECT rowid FROM \"{}\"", escape_ident(tbl));
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
            let set = selected.get_mut(tbl).unwrap();
            for r in rows {
                set.insert(r?);
            }
        }
    }

    Ok(selected)
}

pub fn run_sqlite(
    source: &Path,
    target: &Path,
    policy: &VeilPolicy,
    masker: &DeterministicMasker,
) -> anyhow::Result<RunSummary> {
    let start = Instant::now();
    let src_conn = open_readonly(source)?;
    let graph = introspect_schema(&src_conn)?;

    if target.exists() {
        fs::remove_file(target)?;
    }
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut dst_conn = Connection::open(target)?;
    dst_conn.execute_batch(
        "PRAGMA journal_mode = MEMORY; PRAGMA synchronous = OFF; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -65536; PRAGMA foreign_keys = OFF;",
    )?;

    // Copy table DDLs first
    {
        let mut stmt = src_conn.prepare(
            "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 WHEN 'view' THEN 2 WHEN 'trigger' THEN 3 ELSE 4 END, name",
        )?;
        let ddls: Vec<(String, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;

        // Create tables first, defer indexes/triggers until after data load for speed
        for (typ, _, sql) in &ddls {
            if typ == "table" {
                dst_conn.execute_batch(sql)?;
            }
        }

        let subset_map = if let Some(sub) = &policy.subset {
            Some(compute_subset_rowids(&src_conn, &graph, sub)?)
        } else {
            None
        };

        let topo_order = graph.topological_order();
        let auto_scrub_json = policy.global.auto_scrub_json.unwrap_or(true);
        let batch_size = policy.global.batch_size.unwrap_or(25000).max(100);
        let mut memo = MaskMemo::new();

        let mut total_src_rows = 0usize;
        let mut total_out_rows = 0usize;
        let mut columns_masked = 0usize;

        for tbl in &topo_order {
            let schema = &graph.tables[tbl];
            total_src_rows += schema.row_count;
            let col_names: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
            if col_names.is_empty() {
                continue;
            }

            let unique_cols = collect_unique_columns(&src_conn, tbl)?;
            let col_is_unique: Vec<bool> =
                col_names.iter().map(|c| unique_cols.contains(c)).collect();

            let tpol = policy.tables.get(tbl);
            let mut col_policies: Vec<Option<ColumnPolicy>> = Vec::with_capacity(col_names.len());
            for c in &col_names {
                if let Some(tp) = tpol {
                    if let Some(cp) = tp.columns.get(c) {
                        if cp.strategy != MaskStrategy::Keep || !cp.json_paths.is_empty() {
                            columns_masked += 1;
                        }
                        col_policies.push(Some(cp.clone()));
                        continue;
                    }
                }
                col_policies.push(None);
            }

            let allowed_rowids: Option<&HashSet<i64>> =
                subset_map.as_ref().and_then(|m| m.get(tbl));

            let quoted_cols = col_names
                .iter()
                .map(|c| format!("\"{}\"", escape_ident(c)))
                .collect::<Vec<_>>()
                .join(", ");
            let placeholders = vec!["?"; col_names.len()].join(", ");
            let select_sql = format!(
                "SELECT rowid, {quoted_cols} FROM \"{}\" ORDER BY rowid",
                escape_ident(tbl)
            );
            let insert_sql = format!(
                "INSERT INTO \"{}\" ({quoted_cols}) VALUES ({placeholders})",
                escape_ident(tbl)
            );

            let mut params: Vec<rusqlite::types::Value> = Vec::with_capacity(col_names.len());

            if let Some(allow) = allowed_rowids {
                if allow.is_empty() {
                    continue;
                }
                if allow.len() * 2 <= schema.row_count {
                    // Sparse subset fast-path: fetch directly by sorted rowid chunks via B-tree rowid index
                    let mut sorted_ids: Vec<i64> = allow.iter().copied().collect();
                    sorted_ids.sort_unstable();
                    for batch_ids in sorted_ids.chunks(batch_size) {
                        let tx = dst_conn.transaction()?;
                        {
                            let mut ins_stmt = tx.prepare(&insert_sql)?;
                            for chunk in batch_ids.chunks(800) {
                                let ph = vec!["?"; chunk.len()].join(", ");
                                let chunk_sql = format!(
                                    "SELECT {quoted_cols} FROM \"{}\" WHERE rowid IN ({ph}) ORDER BY rowid",
                                    escape_ident(tbl)
                                );
                                let mut cstmt = src_conn.prepare_cached(&chunk_sql)?;
                                let mut crows = cstmt.query(params_from_iter(chunk.iter()))?;
                                while let Some(row) = crows.next()? {
                                    params.clear();
                                    for (i, cp_opt) in col_policies.iter().enumerate() {
                                        let val_ref = row.get_ref(i)?;
                                        params.push(transform_sqlite_value_cached(
                                            val_ref,
                                            cp_opt.as_ref(),
                                            masker,
                                            &mut memo,
                                            auto_scrub_json,
                                            col_is_unique[i],
                                        ));
                                    }
                                    ins_stmt.execute(params_from_iter(params.iter()))?;
                                    total_out_rows += 1;
                                }
                            }
                        }
                        tx.commit()?;
                    }
                    continue;
                }
            }

            let mut sel_stmt = src_conn.prepare(&select_sql)?;
            let mut rows = sel_stmt.query([])?;
            let mut done = false;
            while !done {
                let tx = dst_conn.transaction()?;
                {
                    let mut ins_stmt = tx.prepare(&insert_sql)?;
                    let mut batch_count = 0usize;
                    while batch_count < batch_size {
                        let Some(row) = rows.next()? else {
                            done = true;
                            break;
                        };
                        let rowid: i64 = row.get(0)?;
                        if let Some(allow) = allowed_rowids {
                            if !allow.contains(&rowid) {
                                continue;
                            }
                        }

                        params.clear();
                        for (i, cp_opt) in col_policies.iter().enumerate() {
                            let val_ref = row.get_ref(i + 1)?;
                            let converted = transform_sqlite_value_cached(
                                val_ref,
                                cp_opt.as_ref(),
                                masker,
                                &mut memo,
                                auto_scrub_json,
                                col_is_unique[i],
                            );
                            params.push(converted);
                        }

                        ins_stmt.execute(params_from_iter(params.iter()))?;
                        total_out_rows += 1;
                        batch_count += 1;
                    }
                }
                tx.commit()?;
            }
        }

        // Recreate indexes, views, triggers
        for (typ, _, sql) in &ddls {
            if typ != "table" {
                dst_conn.execute_batch(sql)?;
            }
        }

        dst_conn.execute_batch(
            "PRAGMA journal_mode = DELETE; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
        )?;
        let fk_violations = count_sqlite_fk_violations(&dst_conn)?;

        Ok(RunSummary {
            source: source.display().to_string(),
            target: target.display().to_string(),
            source_format: "sqlite".to_string(),
            target_format: "sqlite".to_string(),
            tables_processed: topo_order.len(),
            source_rows: total_src_rows,
            output_rows: total_out_rows,
            columns_masked,
            foreign_key_violations: fk_violations,
            elapsed_ms: start.elapsed().as_millis(),
        })
    }
}

pub fn sqlite_to_sqldump(
    source: &Path,
    target: &Path,
    policy: &VeilPolicy,
    masker: &DeterministicMasker,
) -> anyhow::Result<RunSummary> {
    let start = Instant::now();
    let src_conn = open_readonly(source)?;
    let graph = introspect_schema(&src_conn)?;
    let subset_map = if let Some(sub) = &policy.subset {
        Some(compute_subset_rowids(&src_conn, &graph, sub)?)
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
    writeln!(w, "PRAGMA foreign_keys = OFF;")?;
    writeln!(w, "BEGIN TRANSACTION;")?;

    let mut stmt = src_conn.prepare(
        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, name",
    )?;
    let ddls: Vec<(String, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;

    for (typ, _, sql) in &ddls {
        if typ == "table" {
            writeln!(w, "{};", sql.trim_end_matches(';'))?;
        }
    }

    let topo_order = graph.topological_order();
    let auto_scrub_json = policy.global.auto_scrub_json.unwrap_or(true);
    let mut total_src_rows = 0usize;
    let mut total_out_rows = 0usize;
    let mut columns_masked = 0usize;

    for tbl in &topo_order {
        let schema = &graph.tables[tbl];
        total_src_rows += schema.row_count;
        let col_names: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
        if col_names.is_empty() {
            continue;
        }
        let tpol = policy.tables.get(tbl);
        let col_policies: Vec<Option<ColumnPolicy>> = col_names
            .iter()
            .map(|c| tpol.and_then(|tp| tp.columns.get(c).cloned()))
            .collect();
        columns_masked += col_policies
            .iter()
            .filter(|cp| {
                cp.as_ref()
                    .is_some_and(|p| p.strategy != MaskStrategy::Keep || !p.json_paths.is_empty())
            })
            .count();

        let allow = subset_map.as_ref().and_then(|m| m.get(tbl));
        let quoted_cols = col_names
            .iter()
            .map(|c| format!("\"{}\"", escape_ident(c)))
            .collect::<Vec<_>>()
            .join(", ");
        let select_sql = format!(
            "SELECT rowid, {quoted_cols} FROM \"{}\" ORDER BY rowid",
            escape_ident(tbl)
        );
        let mut sel_stmt = src_conn.prepare(&select_sql)?;
        let mut rows = sel_stmt.query([])?;
        let mut memo = MaskMemo::new();
        let mut batch_tuples: Vec<String> = Vec::with_capacity(200);

        while let Some(row) = rows.next()? {
            let rowid: i64 = row.get(0)?;
            if let Some(a) = allow {
                if !a.contains(&rowid) {
                    continue;
                }
            }
            let mut vals_sql = Vec::with_capacity(col_names.len());
            for (i, cp_opt) in col_policies.iter().enumerate() {
                let val_ref = row.get_ref(i + 1)?;
                let v = transform_sqlite_value_cached(
                    val_ref,
                    cp_opt.as_ref(),
                    masker,
                    &mut memo,
                    auto_scrub_json,
                    false,
                );
                vals_sql.push(sqlite_val_to_sql_literal(&v));
            }
            batch_tuples.push(format!("({})", vals_sql.join(", ")));
            total_out_rows += 1;
            if batch_tuples.len() >= 200 {
                writeln!(
                    w,
                    "INSERT INTO \"{}\" ({quoted_cols}) VALUES {};",
                    escape_ident(tbl),
                    batch_tuples.join(", ")
                )?;
                batch_tuples.clear();
            }
        }
        if !batch_tuples.is_empty() {
            writeln!(
                w,
                "INSERT INTO \"{}\" ({quoted_cols}) VALUES {};",
                escape_ident(tbl),
                batch_tuples.join(", ")
            )?;
        }
    }

    for (typ, _, sql) in &ddls {
        if typ != "table" {
            writeln!(w, "{};", sql.trim_end_matches(';'))?;
        }
    }
    writeln!(w, "COMMIT;")?;
    writeln!(w, "PRAGMA foreign_keys = ON;")?;
    w.flush()?;

    Ok(RunSummary {
        source: source.display().to_string(),
        target: target.display().to_string(),
        source_format: "sqlite".to_string(),
        target_format: "sql_dump".to_string(),
        tables_processed: topo_order.len(),
        source_rows: total_src_rows,
        output_rows: total_out_rows,
        columns_masked,
        foreign_key_violations: 0,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

pub fn count_sqlite_fk_violations(conn: &Connection) -> anyhow::Result<usize> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
    let mut rows = stmt.query([])?;
    let mut count = 0usize;
    while rows.next()?.is_some() {
        count += 1;
    }
    Ok(count)
}

fn collect_unique_columns(conn: &Connection, table: &str) -> anyhow::Result<HashSet<String>> {
    let mut unique_cols = HashSet::new();
    let idx_sql = format!("PRAGMA index_list(\"{}\")", escape_ident(table));
    let mut stmt = conn.prepare(&idx_sql)?;
    let idx_names: Vec<(String, i64)> = stmt
        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for (idx_name, is_unique) in idx_names {
        if is_unique == 0 {
            continue;
        }
        let info_sql = format!("PRAGMA index_info(\"{}\")", escape_ident(&idx_name));
        let mut istmt = conn.prepare(&info_sql)?;
        let cols: Vec<String> = istmt
            .query_map([], |r| r.get::<_, String>(2))?
            .collect::<Result<Vec<_>, _>>()?;
        if cols.len() == 1 {
            unique_cols.insert(cols.into_iter().next().unwrap());
        }
    }
    Ok(unique_cols)
}

fn transform_sqlite_value_cached(
    val_ref: ValueRef<'_>,
    policy: Option<&ColumnPolicy>,
    masker: &DeterministicMasker,
    memo: &mut MaskMemo,
    auto_scrub_json: bool,
    enforce_unique: bool,
) -> rusqlite::types::Value {
    use rusqlite::types::Value;

    // Zero-allocation fast path for unconfigured non-JSON columns
    if policy.is_none() {
        return match val_ref {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(i) => Value::Integer(i),
            ValueRef::Real(f) => Value::Real(f),
            ValueRef::Blob(b) => Value::Blob(b.to_vec()),
            ValueRef::Text(bytes) => {
                if auto_scrub_json {
                    let trimmed = bytes.trim_ascii();
                    if (trimmed.starts_with(b"{") && trimmed.ends_with(b"}"))
                        || (trimmed.starts_with(b"[") && trimmed.ends_with(b"]"))
                    {
                        if let Ok(mut jv) = serde_json::from_slice::<serde_json::Value>(trimmed) {
                            masker.auto_scrub_json_value(&mut jv);
                            return Value::Text(jv.to_string());
                        }
                    }
                }
                Value::Text(String::from_utf8_lossy(bytes).into_owned())
            }
        };
    }

    let raw_str_opt = value_ref_to_string(val_ref);
    let Some(raw_str) = raw_str_opt else {
        return Value::Null;
    };

    let pol = policy.unwrap();
    let masked_opt = memo.mask_cached(masker, &raw_str, pol, auto_scrub_json, enforce_unique);
    match masked_opt {
        None => Value::Null,
        Some(ms) => match val_ref {
            ValueRef::Integer(_) => {
                if let Ok(i) = ms.parse::<i64>() {
                    Value::Integer(i)
                } else {
                    Value::Text(ms)
                }
            }
            ValueRef::Real(_) => {
                if let Ok(f) = ms.parse::<f64>() {
                    Value::Real(f)
                } else {
                    Value::Text(ms)
                }
            }
            ValueRef::Blob(b) => {
                if pol.strategy == MaskStrategy::Keep {
                    Value::Blob(b.to_vec())
                } else {
                    Value::Text(ms)
                }
            }
            _ => Value::Text(ms),
        },
    }
}

fn sqlite_val_to_sql_literal(v: &rusqlite::types::Value) -> String {
    match v {
        rusqlite::types::Value::Null => "NULL".to_string(),
        rusqlite::types::Value::Integer(i) => i.to_string(),
        rusqlite::types::Value::Real(f) => {
            if f.is_finite() {
                f.to_string()
            } else {
                "NULL".to_string()
            }
        }
        rusqlite::types::Value::Text(s) => format!("'{}'", s.replace('\'', "''")),
        rusqlite::types::Value::Blob(b) => format!("X'{}'", hex::encode(b)),
    }
}

pub fn value_ref_to_string(v: ValueRef<'_>) -> Option<String> {
    match v {
        ValueRef::Null => None,
        ValueRef::Integer(i) => Some(i.to_string()),
        ValueRef::Real(f) => Some(f.to_string()),
        ValueRef::Text(t) => Some(String::from_utf8_lossy(t).to_string()),
        ValueRef::Blob(b) => Some(format!("<blob:{} bytes>", b.len())),
    }
}

fn fetch_column_values_by_rowids(
    conn: &Connection,
    table: &str,
    column: &str,
    rowids: &[i64],
) -> anyhow::Result<Vec<rusqlite::types::Value>> {
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut vals = Vec::new();
    for chunk in rowids.chunks(800) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT \"{}\" FROM \"{}\" WHERE rowid IN ({placeholders}) AND \"{}\" IS NOT NULL",
            escape_ident(column),
            escape_ident(table),
            escape_ident(column)
        );
        let mut stmt = conn.prepare_cached(&sql)?;
        let rows = stmt.query_map(params_from_iter(chunk.iter()), |r| {
            let v = r.get_ref(0)?;
            Ok(match v {
                ValueRef::Null => None,
                ValueRef::Integer(i) => {
                    Some((format!("i:{i}"), rusqlite::types::Value::Integer(i)))
                }
                ValueRef::Real(f) => Some((format!("r:{f}"), rusqlite::types::Value::Real(f))),
                ValueRef::Text(t) => {
                    let s = String::from_utf8_lossy(t).to_string();
                    Some((format!("t:{s}"), rusqlite::types::Value::Text(s)))
                }
                ValueRef::Blob(b) => Some((
                    format!("b:{}", b.len()),
                    rusqlite::types::Value::Blob(b.to_vec()),
                )),
            })
        })?;
        for r in rows {
            if let Some((dedup_key, val)) = r? {
                if seen_keys.insert(dedup_key) {
                    vals.push(val);
                }
            }
        }
    }
    Ok(vals)
}

fn fetch_rowids_matching_values(
    conn: &Connection,
    table: &str,
    column: &str,
    values: &[rusqlite::types::Value],
) -> anyhow::Result<Vec<i64>> {
    let mut out = Vec::new();
    for chunk in values.chunks(800) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT rowid FROM \"{}\" WHERE \"{}\" IN ({placeholders})",
            escape_ident(table),
            escape_ident(column)
        );
        let mut stmt = conn.prepare_cached(&sql)?;
        let rows = stmt.query_map(params_from_iter(chunk.iter()), |r| r.get::<_, i64>(0))?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

fn deterministic_sample_i64(items: &[i64], target: usize, seed: u64) -> Vec<i64> {
    if target >= items.len() {
        return items.to_vec();
    }
    if target == 0 {
        return Vec::new();
    }
    let mut scored: Vec<(u64, i64)> = items
        .iter()
        .map(|&id| {
            let mut x = (id as u64) ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^= x >> 31;
            (x, id)
        })
        .collect();
    scored.sort_by_key(|(h, _)| *h);
    scored.into_iter().take(target).map(|(_, id)| id).collect()
}

pub fn escape_ident(s: &str) -> String {
    s.replace('"', "\"\"")
}

pub fn sample_rows_preview(
    path: &Path,
    table: &str,
    limit: usize,
) -> anyhow::Result<crate::engines::TablePreview> {
    let conn = open_readonly(path)?;
    let graph = introspect_schema(&conn)?;
    let schema = graph
        .tables
        .get(table)
        .with_context(|| format!("Table '{table}' not found"))?;
    let col_names: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
    let quoted = col_names
        .iter()
        .map(|c| format!("\"{}\"", escape_ident(c)))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT {quoted} FROM \"{}\" ORDER BY rowid LIMIT {limit}",
        escape_ident(table)
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let mut r = Vec::with_capacity(col_names.len());
        for i in 0..col_names.len() {
            r.push(value_ref_to_string(row.get_ref(i)?));
        }
        out.push(r);
    }
    Ok((col_names, out))
}
