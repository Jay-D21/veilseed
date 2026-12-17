use clap::Parser;
use colored::Colorize;
use comfy_table::{presets::UTF8_FULL, Table};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::process;
use veilseed::cli::{Cli, Commands, GraphOutputFormat, ScanOutputFormat, VerifyOutputFormat};
use veilseed::config::{SubsetPolicy, VeilPolicy};
use veilseed::demo::create_demo_database;
use veilseed::doctor::run_doctor;
use veilseed::engines::{
    detect_format, execute_run, execute_run_in_place, generate_policy, scan_path, sqldump, sqlite,
    tabular, DataFormat,
};
use veilseed::masking::DeterministicMasker;
use veilseed::mcp;
use veilseed::pii::{redact_preview, PiiScanner};
use veilseed::verify::html_report::render_html_dashboard;
use veilseed::verify::{
    scan_report_to_markdown, scan_report_to_sarif, verify_report_to_markdown, verify_sanitization,
};

fn main() {
    if let Err(err) = run() {
        eprintln!("{} {err:#}", "error:".red().bold());
        process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            input,
            sample_rows,
            min_confidence,
            format,
            output,
            fail_on_pii,
            include_values,
            config,
        } => {
            let mut scanner = PiiScanner::new(min_confidence, include_values);
            if let Some(cfg_path) = config {
                let pol = VeilPolicy::from_file(&cfg_path)?;
                scanner = scanner.with_custom_rules(&pol.custom_rules)?;
            }
            let (report, graph) = scan_path(&input, sample_rows, &scanner)?;

            let rendered = match format {
                ScanOutputFormat::Json => serde_json::to_string_pretty(&report)?,
                ScanOutputFormat::Markdown => scan_report_to_markdown(&report, &graph),
                ScanOutputFormat::Sarif => {
                    serde_json::to_string_pretty(&scan_report_to_sarif(&report))?
                }
                ScanOutputFormat::Table => {
                    println!(
                        "{} {} ({}, {} tables, {} rows sampled)",
                        "VeilSeed Scan:".bold().cyan(),
                        report.source,
                        report.format,
                        report.tables_scanned,
                        report.total_rows_sampled
                    );
                    if report.findings.is_empty() {
                        println!("{}", "No PII or secrets detected above threshold.".green());
                    } else {
                        let mut tbl = Table::new();
                        tbl.load_preset(UTF8_FULL);
                        tbl.set_header(vec![
                            "Severity",
                            "Table",
                            "Column",
                            "JSONPath",
                            "Category",
                            "Conf",
                            "Recommended",
                        ]);
                        for f in &report.findings {
                            tbl.add_row(vec![
                                f.severity.clone(),
                                f.table.clone(),
                                f.column.clone(),
                                f.json_path.clone().unwrap_or_else(|| "-".to_string()),
                                f.category.as_str().to_string(),
                                format!("{:.0}%", f.confidence * 100.0),
                                f.recommended_strategy.as_str().to_string(),
                            ]);
                        }
                        println!("{tbl}");
                        println!(
                            "Found {} PII/secret signals ({} nested JSONPaths).",
                            report.findings.len().to_string().yellow().bold(),
                            report.json_paths_detected
                        );
                    }
                    String::new()
                }
            };

            if !rendered.is_empty() {
                if let Some(out_path) = output {
                    fs::write(&out_path, &rendered)?;
                    println!("Wrote scan report to {}", out_path.display());
                } else {
                    println!("{rendered}");
                }
            }

            if fail_on_pii && !report.findings.is_empty() {
                process::exit(2);
            }
        }

        Commands::Init {
            input,
            output,
            sample_rows,
        } => {
            let policy = generate_policy(&input, sample_rows)?;
            let toml_str = policy.to_toml_string()?;
            let header = format!(
                "# VeilSeed Policy Configuration\n# Generated automatically from: {}\n\n",
                input.display()
            );
            fs::write(&output, format!("{header}{toml_str}"))?;
            println!(
                "{} Wrote policy to {} ({} table configs).",
                "OK".green().bold(),
                output.display(),
                policy.tables.len()
            );
        }

        Commands::Run {
            source,
            target,
            config,
            key,
            root,
            percent,
            limit,
            where_clause,
            seed,
            mask_overrides,
            in_place,
            yes_i_am_sure,
            json,
        } => {
            if in_place && !yes_i_am_sure {
                anyhow::bail!(
                    "--in-place mutates source data permanently; pass --yes-i-am-sure to confirm."
                );
            }

            let has_config = config.is_some();
            let mut policy = if let Some(cfg) = config {
                VeilPolicy::from_file(&cfg)?
            } else {
                generate_policy(&source, 500)?
            };

            if let Some(r) = root {
                policy.subset = Some(SubsetPolicy {
                    root: r,
                    percent,
                    limit,
                    where_clause,
                    include_upstream: true,
                    include_downstream: true,
                    seed: seed.unwrap_or(42),
                });
            } else if percent.is_some()
                || limit.is_some()
                || where_clause.is_some()
                || seed.is_some()
            {
                if let Some(ref mut sub) = policy.subset {
                    if let Some(p) = percent {
                        sub.percent = Some(p);
                    }
                    if let Some(l) = limit {
                        sub.limit = Some(l);
                    }
                    if let Some(w) = where_clause {
                        sub.where_clause = Some(w);
                    }
                    if let Some(s) = seed {
                        sub.seed = s;
                    }
                }
            } else if !has_config {
                // Without --config or explicit subset flags, scrub 100% of rows
                policy.subset = None;
            }

            for spec in &mask_overrides {
                policy.apply_mask_override(spec)?;
            }

            policy.validate()?;
            let effective_key = key.unwrap_or_else(|| "veilseed-default-session-key".to_string());
            let masker =
                DeterministicMasker::new(effective_key, policy.global.default_email_domain.clone());
            let summary = if in_place {
                execute_run_in_place(&source, &policy, &masker)?
            } else {
                let tgt = target.expect("target required when --in-place is false");
                execute_run(&source, &tgt, &policy, &masker)?
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "{} {} -> {} ({} -> {} rows, {} masked cols, {} FK violations, {} ms)",
                    "VeilSeed Complete:".green().bold(),
                    summary.source,
                    summary.target,
                    summary.source_rows,
                    summary.output_rows,
                    summary.columns_masked,
                    summary.foreign_key_violations,
                    summary.elapsed_ms
                );
            }
        }

        Commands::Verify {
            source,
            target,
            format,
            output,
            sample_rows,
            strict,
        } => {
            let mut report = verify_sanitization(&source, &target, sample_rows)?;
            if strict {
                let has_residual_pii = report
                    .target_scan
                    .findings
                    .iter()
                    .any(|f| f.severity == "HIGH" || f.severity == "MEDIUM");
                let high_null_drift = report
                    .table_comparisons
                    .iter()
                    .any(|tc| tc.null_drift_pct > 25.0);
                if has_residual_pii || high_null_drift {
                    report.passed = false;
                }
            }
            let rendered = match format {
                VerifyOutputFormat::Json => serde_json::to_string_pretty(&report)?,
                VerifyOutputFormat::Markdown => verify_report_to_markdown(&report),
                VerifyOutputFormat::Html => render_html_dashboard(&report),
                VerifyOutputFormat::Table => {
                    let status = if report.passed {
                        "PASS — ZERO LEAKS".green().bold()
                    } else {
                        "FAIL — AUDIT ISSUES FOUND".red().bold()
                    };
                    println!("{} {status}", "VeilSeed Verify:".bold().cyan());
                    println!("  Canaries Checked     : {}", report.canaries_checked);
                    println!("  Canary Leaks Found   : {}", report.canary_leaks_found);
                    println!("  FK Violations        : {}", report.foreign_key_violations);
                    println!(
                        "  Residual High-Risk   : {}",
                        report.residual_high_risk_findings
                    );

                    let mut tbl = Table::new();
                    tbl.load_preset(UTF8_FULL);
                    tbl.set_header(vec![
                        "Table",
                        "Source Rows",
                        "Target Rows",
                        "Retention %",
                        "Null Drift %",
                    ]);
                    for tc in &report.table_comparisons {
                        tbl.add_row(vec![
                            tc.table.clone(),
                            tc.source_rows.to_string(),
                            tc.target_rows.to_string(),
                            format!("{:.1}%", tc.retention_pct),
                            format!("{:.1}%", tc.null_drift_pct),
                        ]);
                    }
                    println!("{tbl}");

                    if !report.numeric_fidelity.is_empty() {
                        let mut ntbl = Table::new();
                        ntbl.load_preset(UTF8_FULL);
                        ntbl.set_header(vec![
                            "Table",
                            "Numeric Column",
                            "Source Mean",
                            "Target Mean",
                            "Mean Drift %",
                        ]);
                        for nf in &report.numeric_fidelity {
                            ntbl.add_row(vec![
                                nf.table.clone(),
                                nf.column.clone(),
                                format!("{:.2}", nf.source_mean),
                                format!("{:.2}", nf.target_mean),
                                format!("{:.1}%", nf.mean_drift_pct),
                            ]);
                        }
                        println!("{ntbl}");
                    }
                    String::new()
                }
            };

            if !rendered.is_empty() {
                if let Some(out_path) = output {
                    fs::write(&out_path, &rendered)?;
                    println!("Wrote verification report to {}", out_path.display());
                } else {
                    println!("{rendered}");
                }
            }

            if !report.passed {
                process::exit(2);
            }
        }

        Commands::Diff {
            source,
            target,
            json,
            samples,
        } => {
            let scanner = PiiScanner::new(0.45, false);
            let (_, src_g) = scan_path(&source, 100, &scanner)?;
            let (_, tgt_g) = scan_path(&target, 100, &scanner)?;

            let mut all_tables: BTreeSet<String> = src_g.tables.keys().cloned().collect();
            all_tables.extend(tgt_g.tables.keys().cloned());

            let mut table_diffs = Vec::new();
            for name in &all_tables {
                let s_rows = src_g.tables.get(name).map(|t| t.row_count).unwrap_or(0);
                let t_rows = tgt_g.tables.get(name).map(|t| t.row_count).unwrap_or(0);
                let s_cols: BTreeSet<String> = src_g
                    .tables
                    .get(name)
                    .map(|t| t.columns.iter().map(|c| c.name.clone()).collect())
                    .unwrap_or_default();
                let t_cols: BTreeSet<String> = tgt_g
                    .tables
                    .get(name)
                    .map(|t| t.columns.iter().map(|c| c.name.clone()).collect())
                    .unwrap_or_default();
                let added_cols: Vec<String> = t_cols.difference(&s_cols).cloned().collect();
                let removed_cols: Vec<String> = s_cols.difference(&t_cols).cloned().collect();
                table_diffs.push(json!({
                    "table": name,
                    "source_rows": s_rows,
                    "target_rows": t_rows,
                    "delta_rows": t_rows as isize - s_rows as isize,
                    "source_cols": s_cols.len(),
                    "target_cols": t_cols.len(),
                    "added_cols": added_cols,
                    "removed_cols": removed_cols
                }));
            }

            let src_edges: BTreeSet<String> = src_g
                .edges
                .iter()
                .map(|e| {
                    format!(
                        "{}.{}->{}.{}",
                        e.from_table, e.from_column, e.to_table, e.to_column
                    )
                })
                .collect();
            let tgt_edges: BTreeSet<String> = tgt_g
                .edges
                .iter()
                .map(|e| {
                    format!(
                        "{}.{}->{}.{}",
                        e.from_table, e.from_column, e.to_table, e.to_column
                    )
                })
                .collect();

            let mut sample_diffs = Vec::new();
            if samples {
                let src_fmt = detect_format(&source)?;
                let tgt_fmt = detect_format(&target)?;
                for name in &all_tables {
                    let src_preview = match src_fmt {
                        DataFormat::Sqlite => sqlite::sample_rows_preview(&source, name, 2).ok(),
                        DataFormat::SqlDump => {
                            sqldump::sample_sqldump_preview(&source, name, 2).ok()
                        }
                        DataFormat::Csv | DataFormat::Tsv | DataFormat::Jsonl => {
                            tabular::sample_tabular_preview(&source, src_fmt, 2).ok()
                        }
                        DataFormat::Directory => None,
                    };
                    let tgt_preview = match tgt_fmt {
                        DataFormat::Sqlite => sqlite::sample_rows_preview(&target, name, 2).ok(),
                        DataFormat::SqlDump => {
                            sqldump::sample_sqldump_preview(&target, name, 2).ok()
                        }
                        DataFormat::Csv | DataFormat::Tsv | DataFormat::Jsonl => {
                            tabular::sample_tabular_preview(&target, tgt_fmt, 2).ok()
                        }
                        DataFormat::Directory => None,
                    };
                    if let (Some((scols, srows)), Some((tcols, trows))) = (src_preview, tgt_preview)
                    {
                        if let (Some(sr), Some(tr)) = (srows.first(), trows.first()) {
                            for (ci, col) in scols.iter().enumerate() {
                                if let Some(ti) = tcols.iter().position(|c| c == col) {
                                    let sv =
                                        sr.get(ci).and_then(|o| o.as_deref()).unwrap_or("NULL");
                                    let tv =
                                        tr.get(ti).and_then(|o| o.as_deref()).unwrap_or("NULL");
                                    if sv != tv {
                                        sample_diffs.push(json!({
                                            "table": name,
                                            "column": col,
                                            "source_redacted": redact_preview(sv),
                                            "target_sample": tv
                                        }));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "tables": table_diffs,
                        "foreign_keys": {
                            "source_count": src_edges.len(),
                            "target_count": tgt_edges.len(),
                            "missing_in_target": src_edges.difference(&tgt_edges).collect::<Vec<_>>()
                        },
                        "sample_changes": sample_diffs
                    }))?
                );
            } else {
                let mut tbl = Table::new();
                tbl.load_preset(UTF8_FULL);
                tbl.set_header(vec!["Table", "Source Rows", "Target Rows", "Delta", "Cols"]);
                for td in &table_diffs {
                    let d = td["delta_rows"].as_i64().unwrap_or(0);
                    tbl.add_row(vec![
                        td["table"].as_str().unwrap_or("").to_string(),
                        td["source_rows"].to_string(),
                        td["target_rows"].to_string(),
                        format!("{d:+}"),
                        td["target_cols"].to_string(),
                    ]);
                }
                println!("{tbl}");
                println!(
                    "FK Edges: source={}, target={}",
                    src_edges.len(),
                    tgt_edges.len()
                );
                if samples && !sample_diffs.is_empty() {
                    let mut stbl = Table::new();
                    stbl.load_preset(UTF8_FULL);
                    stbl.set_header(vec![
                        "Table",
                        "Column",
                        "Source (Redacted)",
                        "Target Sample",
                    ]);
                    for sd in &sample_diffs {
                        stbl.add_row(vec![
                            sd["table"].as_str().unwrap_or("").to_string(),
                            sd["column"].as_str().unwrap_or("").to_string(),
                            sd["source_redacted"].as_str().unwrap_or("").to_string(),
                            sd["target_sample"].as_str().unwrap_or("").to_string(),
                        ]);
                    }
                    println!("{stbl}");
                }
            }
        }

        Commands::Graph {
            input,
            format,
            output,
        } => {
            let scanner = PiiScanner::new(0.45, false);
            let (_, graph) = scan_path(&input, 50, &scanner)?;
            let topo = graph.topological_order();
            let cycles = graph.has_cycles();

            let rendered = match format {
                GraphOutputFormat::Mermaid => graph.to_mermaid(),
                GraphOutputFormat::Dot => graph.to_dot(),
                GraphOutputFormat::Json => serde_json::to_string_pretty(&json!({
                    "tables": graph.tables,
                    "edges": graph.edges,
                    "topological_order": topo,
                    "has_cycles": cycles,
                }))?,
                GraphOutputFormat::Table => {
                    println!("{} {}", "VeilSeed Topology:".bold().cyan(), input.display());
                    println!("  Tables            : {}", graph.tables.len());
                    println!("  Foreign-Key Edges : {}", graph.edges.len());
                    println!(
                        "  Cycles Detected   : {}",
                        if cycles {
                            "YES (handled via FK-off load + fixed-point closure)".yellow()
                        } else {
                            "NO (DAG)".green()
                        }
                    );
                    println!("  Emission Order    : {}", topo.join(" -> "));

                    let mut tbl = Table::new();
                    tbl.load_preset(UTF8_FULL);
                    tbl.set_header(vec!["From Table", "Column", "References", "Target Col"]);
                    for e in &graph.edges {
                        tbl.add_row(vec![
                            e.from_table.clone(),
                            e.from_column.clone(),
                            e.to_table.clone(),
                            e.to_column.clone(),
                        ]);
                    }
                    println!("{tbl}");
                    String::new()
                }
            };

            if !rendered.is_empty() {
                if let Some(out_path) = output {
                    fs::write(&out_path, &rendered)?;
                    println!("Wrote graph to {}", out_path.display());
                } else {
                    println!("{rendered}");
                }
            }
        }

        Commands::Mcp => {
            mcp::serve_stdio()?;
        }

        Commands::Demo { output, users } => {
            create_demo_database(&output, users)?;
            println!(
                "{} Created realistic multi-table demo DB at {} ({users} users, {} orders, {} tickets, orgs, employees, products).",
                "OK".green().bold(),
                output.display(),
                users * 2,
                users
            );
            println!("Try next:");
            println!("  veilseed scan {}", output.display());
            println!("  veilseed init {} -o veilseed.toml", output.display());
            println!(
                "  veilseed run {} safe_dev.db --root users --percent 20 --key my-secret",
                output.display()
            );
            println!(
                "  veilseed verify {} safe_dev.db --format html -o audit.html",
                output.display()
            );
        }

        Commands::Doctor { config } => {
            run_doctor(config.as_deref())?;
        }
    }

    Ok(())
}
