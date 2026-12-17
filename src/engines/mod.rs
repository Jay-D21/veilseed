pub mod sqldump;
pub mod sqlite;
pub mod tabular;

use crate::config::{
    ColumnPolicy, GlobalPolicy, MaskStrategy, SubsetPolicy, TablePolicy, VeilPolicy,
};
use crate::graph::SchemaGraph;
use crate::masking::DeterministicMasker;
use crate::pii::{PiiScanner, ScanReport};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataFormat {
    Sqlite,
    SqlDump,
    Csv,
    Tsv,
    Jsonl,
    Directory,
}

impl DataFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            DataFormat::Sqlite => "sqlite",
            DataFormat::SqlDump => "sql_dump",
            DataFormat::Csv => "csv",
            DataFormat::Tsv => "tsv",
            DataFormat::Jsonl => "jsonl",
            DataFormat::Directory => "directory",
        }
    }
}

pub fn detect_format(path: &Path) -> anyhow::Result<DataFormat> {
    if !path.exists() {
        anyhow::bail!("Input path does not exist: {}", path.display());
    }
    if path.is_dir() {
        return Ok(DataFormat::Directory);
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "db" | "sqlite" | "sqlite3" => return Ok(DataFormat::Sqlite),
            "sql" => return Ok(DataFormat::SqlDump),
            "csv" => return Ok(DataFormat::Csv),
            "tsv" => return Ok(DataFormat::Tsv),
            "jsonl" | "ndjson" => return Ok(DataFormat::Jsonl),
            _ => {}
        }
    }
    // Check SQLite magic header
    let mut f = File::open(path)?;
    let mut magic = [0u8; 16];
    let n = f.read(&mut magic)?;
    if n == 16 && &magic == b"SQLite format 3\0" {
        return Ok(DataFormat::Sqlite);
    }
    anyhow::bail!(
        "Could not determine format for '{}'. Supported extensions: .db, .sqlite, .sqlite3, .sql, .csv, .tsv, .jsonl, .ndjson, or directory.",
        path.display()
    );
}

pub type TablePreview = (Vec<String>, Vec<Vec<Option<String>>>);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    pub source: String,
    pub target: String,
    pub source_format: String,
    pub target_format: String,
    pub tables_processed: usize,
    pub source_rows: usize,
    pub output_rows: usize,
    pub columns_masked: usize,
    pub foreign_key_violations: usize,
    pub elapsed_ms: u128,
}

pub fn scan_path(
    path: &Path,
    sample_rows: usize,
    scanner: &PiiScanner,
) -> anyhow::Result<(ScanReport, SchemaGraph)> {
    let fmt = detect_format(path)?;
    match fmt {
        DataFormat::Sqlite => sqlite::scan_sqlite(path, sample_rows, scanner),
        DataFormat::SqlDump => sqldump::scan_sqldump(path, sample_rows, scanner),
        DataFormat::Csv => tabular::scan_csv(path, b',', sample_rows, scanner),
        DataFormat::Tsv => tabular::scan_csv(path, b'\t', sample_rows, scanner),
        DataFormat::Jsonl => tabular::scan_jsonl(path, sample_rows, scanner),
        DataFormat::Directory => tabular::scan_directory(path, sample_rows, scanner),
    }
}

pub fn generate_policy(path: &Path, sample_rows: usize) -> anyhow::Result<VeilPolicy> {
    let scanner = PiiScanner::new(0.45, false);
    generate_policy_with_scanner(path, sample_rows, &scanner)
}

pub fn generate_policy_with_scanner(
    path: &Path,
    sample_rows: usize,
    scanner: &PiiScanner,
) -> anyhow::Result<VeilPolicy> {
    let (report, graph) = scan_path(path, sample_rows, scanner)?;

    let mut tables: BTreeMap<String, TablePolicy> = BTreeMap::new();
    for finding in &report.findings {
        let tpol = tables.entry(finding.table.clone()).or_default();
        if let Some(jpath) = &finding.json_path {
            let cpol = tpol
                .columns
                .entry(finding.column.clone())
                .or_insert(ColumnPolicy {
                    strategy: MaskStrategy::Keep,
                    domain: None,
                    preserve_domain: None,
                    shift_days: None,
                    noise_pct: None,
                    replacement: None,
                    json_paths: BTreeMap::new(),
                });
            cpol.json_paths
                .insert(jpath.clone(), finding.recommended_strategy.clone());
        } else {
            let existing = tpol
                .columns
                .entry(finding.column.clone())
                .or_insert(ColumnPolicy {
                    strategy: finding.recommended_strategy.clone(),
                    domain: Some(finding.category.as_str().to_string()),
                    preserve_domain: if finding.recommended_strategy == MaskStrategy::FakeEmail {
                        Some(false)
                    } else {
                        None
                    },
                    shift_days: if finding.recommended_strategy == MaskStrategy::DateShift {
                        Some(90)
                    } else {
                        None
                    },
                    noise_pct: if finding.recommended_strategy == MaskStrategy::NumericNoise {
                        Some(0.15)
                    } else {
                        None
                    },
                    replacement: None,
                    json_paths: BTreeMap::new(),
                });
            // Keep non-Keep strategy if already inserted for json_paths
            if existing.strategy == MaskStrategy::Keep {
                existing.strategy = finding.recommended_strategy.clone();
                existing.domain = Some(finding.category.as_str().to_string());
            }
        }
    }

    // Pick likely root table for subsetting (most incoming FKs or largest table)
    let mut incoming_counts: BTreeMap<String, usize> = BTreeMap::new();
    for edge in &graph.edges {
        *incoming_counts.entry(edge.to_table.clone()).or_insert(0) += 1;
    }
    let suggested_root = incoming_counts
        .into_iter()
        .max_by_key(|(_, cnt)| *cnt)
        .map(|(name, _)| name)
        .or_else(|| graph.tables.keys().next().cloned());

    let subset = suggested_root.map(|root| SubsetPolicy {
        root,
        percent: Some(25.0),
        limit: None,
        where_clause: None,
        include_upstream: true,
        include_downstream: true,
        seed: 42,
    });

    Ok(VeilPolicy {
        version: 1,
        global: GlobalPolicy {
            default_email_domain: Some("example.test".to_string()),
            preserve_nulls: Some(true),
            batch_size: Some(5000),
            auto_scrub_json: Some(true),
        },
        subset,
        relations: Vec::new(),
        custom_rules: Vec::new(),
        tables,
    })
}

/// Scans `source` for `policy.custom_rules` and inserts matching column rules if not already overridden.
pub fn populate_custom_rules_into_policy(
    source: &Path,
    policy: &mut VeilPolicy,
) -> anyhow::Result<()> {
    if policy.custom_rules.is_empty() {
        return Ok(());
    }
    let scanner = PiiScanner::new(0.45, false).with_custom_rules(&policy.custom_rules)?;
    let (report, _) = scan_path(source, 500, &scanner)?;
    for finding in report.findings {
        if finding.category != crate::pii::PiiCategory::Custom {
            continue;
        }
        let tpol = policy.tables.entry(finding.table).or_default();
        tpol.columns.entry(finding.column).or_insert(ColumnPolicy {
            strategy: finding.recommended_strategy,
            domain: Some("custom_rule".to_string()),
            preserve_domain: None,
            shift_days: None,
            noise_pct: None,
            replacement: None,
            json_paths: BTreeMap::new(),
        });
    }
    Ok(())
}

pub fn execute_run(
    source: &Path,
    target: &Path,
    policy: &VeilPolicy,
    masker: &DeterministicMasker,
) -> anyhow::Result<RunSummary> {
    if source.canonicalize().ok() == target.canonicalize().ok() && source.exists() {
        anyhow::bail!("Refusing to overwrite source in place. Choose a separate target path.");
    }

    let src_fmt = detect_format(source)?;
    let tgt_ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    match src_fmt {
        DataFormat::Sqlite => {
            if tgt_ext.as_deref() == Some("sql") {
                sqlite::sqlite_to_sqldump(source, target, policy, masker)
            } else {
                sqlite::run_sqlite(source, target, policy, masker)
            }
        }
        DataFormat::SqlDump => {
            if matches!(tgt_ext.as_deref(), Some("db" | "sqlite" | "sqlite3")) {
                sqldump::sqldump_to_sqlite(source, target, policy, masker)
            } else {
                sqldump::run_sqldump(source, target, policy, masker)
            }
        }
        DataFormat::Csv => tabular::run_csv(source, target, b',', policy, masker),
        DataFormat::Tsv => tabular::run_csv(source, target, b'\t', policy, masker),
        DataFormat::Jsonl => tabular::run_jsonl(source, target, policy, masker),
        DataFormat::Directory => tabular::run_directory(source, target, policy, masker),
    }
}

pub fn execute_run_in_place(
    source: &Path,
    policy: &VeilPolicy,
    masker: &DeterministicMasker,
) -> anyhow::Result<RunSummary> {
    if !source.exists() {
        anyhow::bail!("Source path does not exist: {}", source.display());
    }
    let parent = source
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = source
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("dataset");
    let tmp_path = parent.join(format!(".veilseed_tmp_{fname}"));
    if tmp_path.exists() {
        if tmp_path.is_dir() {
            std::fs::remove_dir_all(&tmp_path)?;
        } else {
            std::fs::remove_file(&tmp_path)?;
        }
    }

    let mut summary = execute_run(source, &tmp_path, policy, masker)?;
    if source.is_dir() {
        std::fs::remove_dir_all(source)?;
    } else {
        std::fs::remove_file(source)?;
    }
    std::fs::rename(&tmp_path, source)?;
    summary.target = source.display().to_string();
    Ok(summary)
}
